use super::{
    config::{Config, MAX_BATCH, MAX_CONFIG_BYTES, decode_salt},
    engine,
    ffi::PendingHandles,
    mapping, sampling,
};
use crate::{
    error::{NativeError, NativeResult},
    ffi_support::catch_result,
    handle_table::HandleTable,
    protected_secret,
    secure_memory::SecureRegion,
};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

static JOBS: OnceLock<Mutex<HandleTable<Job>>> = OnceLock::new();
static RUNNING: AtomicBool = AtomicBool::new(false);

// The production queue deliberately admits only one job. Serialize the sync
// and async generation tests and let any destroyed worker finish releasing its slot.
#[cfg(test)]
pub(super) fn test_job_slot() -> std::sync::MutexGuard<'static, ()> {
    static TEST_SLOT: Mutex<()> = Mutex::new(());
    let guard = TEST_SLOT.lock().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while RUNNING.load(Ordering::Acquire) {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    guard
}

struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}
struct Inputs(Vec<u64>);
impl Drop for Inputs {
    fn drop(&mut self) {
        for handle in self.0.drain(..) {
            if handle != 0 {
                let _ = protected_secret::destroy(handle);
            }
        }
    }
}
struct Job {
    cancelled: AtomicBool,
    state: Mutex<State>,
}
enum State {
    Running,
    Ready(NativeResult<Output>),
    Taken,
}
enum Output {
    Passwords(PendingHandles),
    KeyFile(SecureRegion),
}

fn table() -> &'static Mutex<HandleTable<Job>> {
    JOBS.get_or_init(|| Mutex::new(HandleTable::new(4)))
}

fn acquire_inputs(handles: [u64; 3]) -> NativeResult<Inputs> {
    let mut result = Inputs(Vec::with_capacity(3));
    for handle in handles {
        let mut duplicate = 0;
        let mut protection = 0;
        if handle != 0 {
            protected_secret::duplicate(handle, &mut duplicate, &mut protection)?;
        }
        result.0.push(duplicate);
    }
    Ok(result)
}

fn execute(
    job: &Job,
    config: &Config,
    inputs: &Inputs,
    count: usize,
) -> NativeResult<PendingHandles> {
    let root = engine::derive_root(config, inputs.0[0], inputs.0[1], inputs.0[2])?;
    let mut outputs = PendingHandles(Vec::with_capacity(count));
    for index in 0..count {
        if job.cancelled.load(Ordering::Acquire) {
            return Err(NativeError::Unavailable);
        }
        let seed = engine::item_seed(&root, config, index as u32)?;
        let output = sampling::password(&seed, config)?;
        outputs
            .0
            .push(protected_secret::insert_credential_region(output)?.0);
    }
    Ok(outputs)
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_job_start(
    config: *const u8,
    config_len: usize,
    short: u64,
    master: u64,
    factor: u64,
    count: u32,
    output_job: *mut u64,
) -> i32 {
    catch_result(|| {
        if output_job.is_null() || config.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe {
            output_job.write(0);
        }
        if config_len == 0
            || config_len > MAX_CONFIG_BYTES
            || count == 0
            || count as usize > MAX_BATCH
        {
            return Err(NativeError::InvalidLength);
        }
        let config = Config::parse(unsafe { std::slice::from_raw_parts(config, config_len) })?;
        if short == 0 || config.use_master != (master != 0) || config.use_biometric != (factor != 0)
        {
            return Err(NativeError::InvalidParameter);
        }
        start([short, master, factor], output_job, move |job, inputs| {
            execute(job, &config, inputs, count as usize).map(Output::Passwords)
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_fingerprint_mapping_start(
    salt: *const u8,
    salt_len: usize,
    mode: u8,
    short: u64,
    factor: u64,
    output_job: *mut u64,
) -> i32 {
    catch_result(|| {
        if output_job.is_null() || salt.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe { output_job.write(0) };
        if salt_len != 43 {
            return Err(NativeError::InvalidLength);
        }
        let mode = mapping::Mode::parse(mode, short, factor)?;
        let salt = std::str::from_utf8(unsafe { std::slice::from_raw_parts(salt, salt_len) })
            .map_err(|_| NativeError::InvalidParameter)?;
        let salt = decode_salt(salt)?;
        start([short, 0, factor], output_job, move |_, inputs| {
            mode.derive(&salt, inputs.0[0], inputs.0[2])
                .map(Output::KeyFile)
        })
    })
}

fn start(
    handles: [u64; 3],
    output_job: *mut u64,
    run: impl FnOnce(&Job, &Inputs) -> NativeResult<Output> + Send + 'static,
) -> NativeResult {
    RUNNING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| NativeError::Conflict)?;
    let permit = Permit;
    let inputs = acquire_inputs(handles)?;
    let job = Arc::new(Job {
        cancelled: AtomicBool::new(false),
        state: Mutex::new(State::Running),
    });
    let id = table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(job.clone())?;
    let spawned = std::thread::Builder::new()
        .name("password-derivation".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _work = super::WORK.try_lock().map_err(|_| NativeError::Conflict)?;
                if job.cancelled.load(Ordering::Acquire) {
                    return Err(NativeError::Unavailable);
                }
                run(&job, &inputs)
            }))
            .unwrap_or(Err(NativeError::InternalPanic));
            drop(inputs);
            drop(permit);
            if let Ok(mut state) = job.state.lock() {
                if !job.cancelled.load(Ordering::Acquire) {
                    *state = State::Ready(result);
                }
            }
        });
    if spawned.is_err() {
        table()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .destroy(id)?;
        return Err(NativeError::ThreadPoolFailure);
    }
    unsafe {
        output_job.write(id);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_job_poll(
    job: u64,
    status: *mut u8,
    output: *mut u64,
    capacity: usize,
    count: *mut usize,
) -> i32 {
    catch_result(|| {
        if status.is_null() || output.is_null() || count.is_null() {
            return Err(NativeError::NullPointer);
        }
        if capacity > MAX_BATCH {
            return Err(NativeError::InvalidLength);
        }
        unsafe {
            status.write(0);
            count.write(0);
        }
        let job = table()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .get(job)?;
        if job.cancelled.load(Ordering::Acquire) {
            return Err(NativeError::Unavailable);
        }
        let mut state = job
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if matches!(*state, State::Running) {
            return Ok(());
        }
        if let State::Ready(Ok(Output::Passwords(handles))) = &*state {
            if capacity < handles.0.len() {
                return Err(NativeError::BufferTooSmall);
            }
        }
        if matches!(*state, State::Ready(Ok(Output::KeyFile(_)))) {
            return Err(NativeError::InvalidHandle);
        }
        let State::Ready(result) = std::mem::replace(&mut *state, State::Taken) else {
            return Err(NativeError::InvalidHandle);
        };
        let Output::Passwords(mut handles) = result? else {
            return Err(NativeError::InvalidHandle);
        };
        unsafe {
            std::ptr::copy_nonoverlapping(handles.0.as_ptr(), output, handles.0.len());
            count.write(handles.0.len());
            status.write(1);
        }
        handles.0.clear();
        Ok(())
    })
}

/// Only the key-file job can release raw output. Password handles cannot be
/// converted to bytes through this API. On success ownership is consumed once.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_fingerprint_mapping_poll(
    job: u64,
    status: *mut u8,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    catch_result(|| {
        if status.is_null() || output.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe { status.write(0) };
        if capacity != mapping::KEY_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let job = table()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .get(job)?;
        let mut state = job
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if job.cancelled.load(Ordering::Acquire) {
            return Err(NativeError::Unavailable);
        }
        match &*state {
            State::Running => return Ok(()),
            State::Ready(Ok(Output::Passwords(_))) | State::Taken => {
                return Err(NativeError::InvalidHandle);
            }
            _ => {}
        }
        let State::Ready(result) = std::mem::replace(&mut *state, State::Taken) else {
            return Err(NativeError::InvalidHandle);
        };
        let Output::KeyFile(key) = result? else {
            return Err(NativeError::InvalidHandle);
        };
        key.with_bytes(|bytes| {
            if bytes.len() != capacity {
                return Err(NativeError::InvalidLength);
            }
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
                status.write(1);
            }
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_job_destroy(id: u64) -> i32 {
    catch_result(|| {
        let mut table = table().lock().map_err(|_| NativeError::ThreadPoolFailure)?;
        if let Ok(job) = table.get(id) {
            job.cancelled.store(true, Ordering::Release);
            if let Ok(mut state) = job.state.lock() {
                *state = State::Taken;
            }
        }
        table.destroy(id)
    })
}
