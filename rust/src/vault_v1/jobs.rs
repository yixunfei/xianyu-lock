//! Bounded native jobs. Dart polls an opaque job id on its original isolate;
//! credentials and sessions never move to another Dart isolate.
use super::{format::KdfParams, session, suite::CryptoSuite};
use crate::{
    error::{NativeError, NativeResult},
    handle_table::HandleTable,
};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroize;

struct Output {
    bytes: Vec<u8>,
    session: Option<u64>,
    import: Option<u64>,
}
impl Drop for Output {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if let Some(handle) = self.session {
            let _ = session::destroy(handle);
        }
        if let Some(handle) = self.import {
            let _ = super::import::destroy(handle);
        }
    }
}
struct Job {
    result: Mutex<Option<NativeResult<Output>>>,
}
static JOBS: OnceLock<Mutex<HandleTable<Job>>> = OnceLock::new();
static RUNNING: AtomicUsize = AtomicUsize::new(0);
fn table() -> &'static Mutex<HandleTable<Job>> {
    JOBS.get_or_init(|| Mutex::new(HandleTable::new(8)))
}
struct Running;
impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::AcqRel);
    }
}

fn start(operation: impl FnOnce() -> NativeResult<Output> + Send + 'static) -> NativeResult<u64> {
    if RUNNING
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < 2).then_some(n + 1)
        })
        .is_err()
    {
        return Err(NativeError::ThreadPoolFailure);
    }
    let running = Running;
    let job = Arc::new(Job {
        result: Mutex::new(None),
    });
    let handle = super::lock_unpoisoned(table()).insert(job.clone())?;
    let spawned = std::thread::Builder::new()
        .name("vault-crypto".into())
        .spawn(move || {
            let _running = running;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation))
                .unwrap_or(Err(NativeError::InternalPanic));
            let mut slot = super::lock_unpoisoned(&job.result);
            *slot = Some(result);
        });
    if spawned.is_err() {
        let _ = super::lock_unpoisoned(table()).destroy(handle);
        return Err(NativeError::ThreadPoolFailure);
    }
    Ok(handle)
}

fn opened(result: session::OpenResult) -> Output {
    let mut bytes = result.session_handle.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[
        result.view_index,
        result.key_protection.code(),
        result.workspace_protection.code(),
    ]);
    Output {
        bytes,
        session: Some(result.session_handle),
        import: None,
    }
}

/// Input is copied before returning. Credential leases remain owned by the
/// caller until completion; the handle table protects concurrent disposal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_vault1_job_start(
    kind: u8,
    first: u64,
    second: u64,
    input: *const u8,
    length: usize,
    memory: u32,
    iterations: u32,
    parallelism: u32,
    output: *mut u64,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if output.is_null() || (length > 0 && input.is_null()) {
            return Err(NativeError::NullPointer);
        }
        if length > super::envelope::FILE_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let bytes = if length == 0 {
            vec![]
        } else {
            unsafe { std::slice::from_raw_parts(input, length) }.to_vec()
        };
        let job = start(move || match kind {
            1 => session::create(
                first,
                second,
                KdfParams {
                    memory_kib: memory,
                    iterations,
                    parallelism,
                },
                CryptoSuite::from_wire_ids(&bytes)?,
            )
            .map(opened),
            2 => session::unlock(&bytes, first).map(opened),
            3 => session::serialize(first).map(|bytes| Output {
                bytes,
                session: None,
                import: None,
            }),
            4 => session::rewrap(first, second).map(|p| Output {
                bytes: vec![p.code()],
                session: None,
                import: None,
            }),
            5 => {
                let path = super::import::input_path(bytes.as_ptr(), bytes.len())?;
                let handle = super::import::create_from_path(&path)?;
                Ok(Output {
                    bytes: handle.to_le_bytes().to_vec(),
                    session: None,
                    import: Some(handle),
                })
            }
            6 => super::import::preview(first, mapping(&bytes)?).map(|bytes| Output {
                bytes,
                session: None,
                import: None,
            }),
            7 => {
                let result = session::apply_import_plan(first, second, mapping(&bytes)?)?;
                let mut bytes = (result.imported as u32).to_le_bytes().to_vec();
                bytes.extend_from_slice(&(result.duplicates as u32).to_le_bytes());
                bytes.extend_from_slice(&(result.invalid as u32).to_le_bytes());
                Ok(Output {
                    bytes,
                    session: None,
                    import: None,
                })
            }
            _ => Err(NativeError::InvalidParameter),
        })?;
        unsafe {
            output.write(job);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_vault1_job_poll(
    handle: u64,
    output: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if length.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe {
            length.write(0);
        }
        let job = super::lock_unpoisoned(table()).get(handle)?;
        let mut result = super::lock_unpoisoned(&job.result);
        let Some(value) = result.as_mut() else {
            return Ok(());
        };
        let value = value.as_mut().map_err(|error| *error)?;
        unsafe {
            length.write(value.bytes.len());
        }
        if output.is_null() || capacity < value.bytes.len() {
            return Err(NativeError::BufferTooSmall);
        }
        unsafe {
            output.copy_from_nonoverlapping(value.bytes.as_ptr(), value.bytes.len());
        }
        value.session = None;
        value.import = None;
        *result = Some(Err(NativeError::InvalidHandle));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_job_destroy(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| super::lock_unpoisoned(table()).destroy(handle))
}

fn mapping(bytes: &[u8]) -> NativeResult<super::import::ImportMapping> {
    if bytes.len() != 24 {
        return Err(NativeError::InvalidLength);
    }
    let field = |index| i32::from_le_bytes(bytes[index..index + 4].try_into().unwrap());
    Ok(super::import::ImportMapping {
        title: field(0),
        username: field(4),
        url: field(8),
        hint: field(12),
        notes: field(16),
        password: field(20),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };

    #[test]
    fn discarded_jobs_hold_capacity_until_workers_exit() {
        let mut release = Vec::new();
        for _ in 0..2 {
            let (send, recv) = mpsc::channel();
            let handle = start(move || {
                recv.recv_timeout(Duration::from_secs(5)).unwrap();
                Err(NativeError::InvalidParameter)
            })
            .unwrap();
            assert_eq!(cvt_vault1_job_destroy(handle), 0);
            release.push(send);
        }
        assert!(matches!(
            start(|| Err(NativeError::InvalidParameter)),
            Err(NativeError::ThreadPoolFailure)
        ));
        for sender in release {
            sender.send(()).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while RUNNING.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
}
