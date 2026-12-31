//! Stable-handle container creation; publishing never replaces a destination.
use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

#[path = "veracrypt_create_file_platform.rs"]
mod platform;

#[cfg(windows)]
#[path = "selected_file_windows.rs"]
mod selected_file;

struct Transaction {
    file: File,
    pending: PathBuf,
    destination: PathBuf,
    ephemeral: bool,
    sealed: bool,
    published: bool,
}
static FILES: LazyLock<Mutex<HandleTable<Mutex<Transaction>>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new(16)));

fn input_path(pointer: *const u8, length: usize) -> NativeResult<PathBuf> {
    if pointer.is_null() || length == 0 || length > 32768 {
        return Err(NativeError::InvalidParameter);
    }
    // SAFETY: the caller keeps the bounded UTF-8 path alive throughout the call.
    let bytes = unsafe { std::slice::from_raw_parts(pointer, length) };
    let text = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    let path = PathBuf::from(text);
    if text.contains('\0') || !path.is_absolute() {
        return Err(NativeError::InvalidParameter);
    }
    Ok(path)
}

/// Publish an ordinary file through its open handle, preserving any competing destination.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_publish_file_no_replace(
    pending: *const u8,
    pending_len: usize,
    target: *const u8,
    target_len: usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        let pending = input_path(pending, pending_len)?;
        let target = input_path(target, target_len)?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options
                .access_mode(0x8001_0000)
                .share_mode(0)
                .custom_flags(0x0020_0000);
        }
        let file = options.open(&pending).map_err(io_error)?;
        if !file.metadata().map_err(io_error)?.is_file() {
            return Err(NativeError::InvalidParameter);
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        platform::publish_named(&file, &pending, &target)?;
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            platform::publish(&file, &pending, &target)?;
            #[cfg(unix)]
            platform::discard(&file, &pending);
        }
        Ok(())
    })
}

fn with_file<T>(
    handle: u64,
    body: impl FnOnce(&mut Transaction) -> NativeResult<T>,
) -> NativeResult<T> {
    let file = FILES
        .lock()
        .map_err(|_| NativeError::CryptoFailure)?
        .get(handle)?;
    let mut guard = file.lock().map_err(|_| NativeError::CryptoFailure)?;
    body(&mut guard)
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_create_file_open(
    pending: *const u8,
    pending_len: usize,
    destination: *const u8,
    destination_len: usize,
    output: *mut u64,
) -> i32 {
    open_transaction(
        pending,
        pending_len,
        destination,
        destination_len,
        output,
        false,
    )
}

/// A plaintext export must not leave a named temporary file after process exit.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_export_file_open(
    pending: *const u8,
    pending_len: usize,
    destination: *const u8,
    destination_len: usize,
    output: *mut u64,
) -> i32 {
    open_transaction(
        pending,
        pending_len,
        destination,
        destination_len,
        output,
        true,
    )
}

fn open_transaction(
    pending: *const u8,
    pending_len: usize,
    destination: *const u8,
    destination_len: usize,
    output: *mut u64,
    ephemeral: bool,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        let pending = input_path(pending, pending_len)?;
        let destination = input_path(destination, destination_len)?;
        let file = if ephemeral {
            if pending.parent() != destination.parent() || pending == destination {
                return Err(NativeError::InvalidParameter);
            }
            platform::create_export(&pending)?
        } else {
            platform::create(&pending)?
        };
        let transaction = Transaction {
            file,
            pending,
            destination,
            ephemeral,
            sealed: false,
            published: false,
        };
        let handle = FILES
            .lock()
            .map_err(|_| NativeError::CryptoFailure)?
            .insert(Arc::new(Mutex::new(transaction)))?;
        // SAFETY: caller provides one writable u64.
        unsafe {
            *output = handle;
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_create_file_write(
    handle: u64,
    bytes: *const u8,
    length: usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if bytes.is_null() || length > 8 * 1024 * 1024 {
            return Err(NativeError::InvalidLength);
        }
        // SAFETY: the caller owns the bounded buffer until this call returns.
        let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
        with_file(handle, |tx| {
            if tx.sealed || tx.published {
                return Err(NativeError::InvalidParameter);
            }
            tx.file.write_all(bytes).map_err(io_error)
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_create_file_read(
    handle: u64,
    offset: u64,
    bytes: *mut u8,
    length: usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if bytes.is_null() || length > 8 * 1024 * 1024 {
            return Err(NativeError::InvalidLength);
        }
        // SAFETY: caller owns a writable buffer of the checked length.
        let bytes = unsafe { std::slice::from_raw_parts_mut(bytes, length) };
        with_file(handle, |tx| {
            if !tx.sealed || tx.published {
                return Err(NativeError::InvalidParameter);
            }
            tx.file
                .seek(SeekFrom::Start(offset))
                .and_then(|_| tx.file.read_exact(bytes))
                .map_err(|_| NativeError::CryptoFailure)
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_create_file_seal(handle: u64, length: u64) -> i32 {
    crate::ffi_support::catch_result(|| {
        with_file(handle, |tx| {
            if tx.published
                || tx
                    .file
                    .metadata()
                    .map_err(|_| NativeError::CryptoFailure)?
                    .len()
                    != length
            {
                return Err(NativeError::InvalidLength);
            }
            tx.file.sync_all().map_err(io_error)?;
            tx.sealed = true;
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_create_file_publish(handle: u64, length: u64) -> i32 {
    crate::ffi_support::catch_result(|| {
        with_file(handle, |tx| {
            if !tx.sealed
                || tx.published
                || tx
                    .file
                    .metadata()
                    .map_err(|_| NativeError::CryptoFailure)?
                    .len()
                    != length
            {
                return Err(NativeError::InvalidParameter);
            }
            platform::publish(&tx.file, &tx.pending, &tx.destination)?;
            #[cfg(windows)]
            if tx.ephemeral {
                // Rename while deletion is still armed. Only the complete,
                // validated destination ever becomes durable.
                platform::keep_export(&tx.file)?;
            }
            // No failure after this point can authorize retrying or deleting target.
            tx.published = true;
            platform::sync_parent(&tx.destination).map_err(|_| NativeError::RecoveryRequired)
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_veracrypt_create_file_close(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| {
        FILES
            .lock()
            .map_err(|_| NativeError::CryptoFailure)?
            .destroy(handle)
    })
}

impl Drop for Transaction {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.published {
            platform::discard(&self.file, &self.pending);
        }
        #[cfg(unix)]
        if !self.ephemeral {
            platform::discard(&self.file, &self.pending);
        }
    }
}

fn io_error(error: std::io::Error) -> NativeError {
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => NativeError::Conflict,
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => {
            NativeError::CapacityExceeded
        }
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem => {
            NativeError::Unavailable
        }
        _ => NativeError::CryptoFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn ephemeral_export_survives_only_after_commit() {
        const CHILD_ROOT: &str = "CVT_TEST_EPHEMERAL_EXPORT_DIRECTORY";
        let child = std::env::var_os(CHILD_ROOT);
        let root = child.as_ref().map(PathBuf::from).unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "cvt-export-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
        });
        let pending = root.join("pending");
        let destination = root.join("completed");
        if child.is_none() {
            std::fs::create_dir(&root).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "veracrypt_create_file::tests::ephemeral_export_survives_only_after_commit",
                ])
                .env(CHILD_ROOT, &root)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73));
            assert!(!pending.exists());
            assert!(!destination.exists());
        }
        let from = pending.to_str().unwrap().as_bytes();
        let to = destination.to_str().unwrap().as_bytes();
        let mut handle = 0;
        assert_eq!(
            cvt_veracrypt_export_file_open(
                from.as_ptr(),
                from.len(),
                to.as_ptr(),
                to.len(),
                &mut handle
            ),
            0
        );
        assert_eq!(
            cvt_veracrypt_create_file_write(handle, b"sample".as_ptr(), 6),
            0
        );
        assert_eq!(cvt_veracrypt_create_file_seal(handle, 6), 0);
        if child.is_some() {
            // No Drop handlers run, just like termination in the middle of an export.
            std::process::exit(73);
        }
        assert_eq!(cvt_veracrypt_create_file_publish(handle, 6), 0);
        assert_eq!(cvt_veracrypt_create_file_close(handle), 0);
        assert!(!pending.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), b"sample");
        std::fs::remove_file(destination).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn two_file_publishers_preserve_the_winner_and_the_rejected_source() {
        for name in ["saved", "saved0", "saved00", "saved000", "文件"] {
            publish_competitors(name);
        }
        publish_competitors(&"a".repeat(220));
    }

    fn publish_competitors(name: &str) {
        let directory = std::env::temp_dir().join(format!(
            "cvt-publish-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let target = directory.join(name);
        let pending = [directory.join("first"), directory.join("second")];
        let payloads: [&[u8]; 2] = [b"first sample", b"second sample"];
        for (path, data) in pending.iter().zip(payloads) {
            std::fs::write(path, data).unwrap();
        }
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let target = &target;
            let barrier = &barrier;
            let workers = pending.each_ref().map(|path| {
                scope.spawn(move || {
                    let source = path.to_str().unwrap().as_bytes();
                    let dest = target.to_str().unwrap().as_bytes();
                    barrier.wait();
                    cvt_publish_file_no_replace(
                        source.as_ptr(),
                        source.len(),
                        dest.as_ptr(),
                        dest.len(),
                    )
                })
            });
            workers.map(|worker| worker.join().unwrap())
        });
        assert_eq!(results.iter().filter(|status| **status == 0).count(), 1);
        let winner = results.iter().position(|v| *v == 0).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), payloads[winner]);
        assert_eq!(
            std::fs::read(&pending[1 - winner]).unwrap(),
            payloads[1 - winner]
        );
        assert!(!pending[winner].exists());
        std::fs::remove_file(&pending[1 - winner]).unwrap();
        std::fs::remove_file(&target).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn veracrypt_publish_never_replaces_a_competing_destination() {
        let root = std::env::temp_dir().join(format!("cvt-create-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let pending = root.join("pending");
        let destination = root.join("container");
        let mut file = platform::create(&pending).unwrap();
        file.write_all(b"new container").unwrap();
        std::fs::write(&destination, b"existing container").unwrap();
        assert_eq!(
            platform::publish(&file, &pending, &destination),
            Err(NativeError::Conflict)
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing container");
        platform::discard(&file, &pending);
        drop(file);
        std::fs::remove_dir_all(root).unwrap();
    }
}
