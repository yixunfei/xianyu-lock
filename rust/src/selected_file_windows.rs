//! Bind both the digest and no-replace rename to one non-writable file.
use super::*;
use crate::ffi_support::catch_result;
use sha2::{Digest, Sha256};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use zeroize::Zeroizing;

struct Selection {
    file: File,
    path: PathBuf,
    backup: Option<PathBuf>,
    remaining: u64,
    hash: Sha256,
    displaced: bool,
}

static SELECTIONS: LazyLock<Mutex<HandleTable<Mutex<Selection>>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new(16)));

fn selections() -> NativeResult<std::sync::MutexGuard<'static, HandleTable<Mutex<Selection>>>> {
    SELECTIONS.lock().map_err(|_| NativeError::CryptoFailure)
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_workspace_remove_committed_stage(
    path: *const u8,
    path_len: usize,
    size: u64,
    expected_sha256: *const u8,
    digest_len: usize,
) -> i32 {
    catch_result(|| {
        let path = input_path(path, path_len)?;
        if expected_sha256.is_null() || digest_len != 64 {
            return Err(NativeError::InvalidParameter);
        }
        // SAFETY: the caller keeps the 64-byte hexadecimal digest alive for this call.
        let expected = unsafe { std::slice::from_raw_parts(expected_sha256, digest_len) };
        crate::secure_cleanup::remove_committed_stage(&path, size, expected)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_selection_open(
    path: *const u8,
    path_len: usize,
    backup: *const u8,
    backup_len: usize,
    size: u64,
    output: *mut u64,
) -> i32 {
    catch_result(|| {
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        let path = input_path(path, path_len)?;
        let backup = if backup_len == 0 {
            None
        } else {
            let sibling = input_path(backup, backup_len)?;
            if sibling.parent() != path.parent() || sibling == path {
                return Err(NativeError::InvalidParameter);
            }
            Some(sibling)
        };
        // A queued selection needs only GENERIC_READ. Request DELETE only
        // for the final verification. Share reads, deny writes and renames.
        let file = OpenOptions::new()
            .read(true)
            .access_mode(if backup.is_some() {
                0x8001_0000
            } else {
                0x8000_0000
            })
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(&path)
            .map_err(io_error)?;
        let info = file.metadata().map_err(io_error)?;
        if !info.is_file() || info.file_attributes() & 0x400 != 0 || info.len() != size {
            return Err(NativeError::Conflict);
        }
        let handle = selections()?.insert(Arc::new(Mutex::new(Selection {
            file,
            path,
            backup,
            remaining: size,
            hash: Sha256::new(),
            displaced: false,
        })))?;
        // SAFETY: the caller supplies one writable handle slot.
        unsafe { *output = handle };
        Ok(())
    })
}

/// One bounded read per call so the scheduler can observe cancellation.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_selection_hash_step(handle: u64, output: *mut u8, done: *mut u8) -> i32 {
    catch_result(|| {
        if output.is_null() || done.is_null() {
            return Err(NativeError::NullPointer);
        }
        let selected = selections()?.get(handle)?;
        let mut s = selected.lock().map_err(|_| NativeError::CryptoFailure)?;
        let count = s.remaining.min(512 * 1024) as usize;
        if count > 0 {
            let mut buffer = Zeroizing::new(vec![0u8; count]);
            s.file.read_exact(&mut buffer).map_err(io_error)?;
            s.hash.update(&*buffer);
            s.remaining -= count as u64;
        }
        // SAFETY: the caller provides a 32-byte digest and one flag byte.
        unsafe {
            *done = u8::from(s.remaining == 0);
            if s.remaining == 0 {
                std::ptr::copy_nonoverlapping(s.hash.clone().finalize().as_ptr(), output, 32);
            }
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_selection_displace(handle: u64) -> i32 {
    catch_result(|| {
        let selected = selections()?.get(handle)?;
        let mut s = selected.lock().map_err(|_| NativeError::CryptoFailure)?;
        let backup = s.backup.as_ref().ok_or(NativeError::InvalidParameter)?;
        if s.displaced || s.remaining != 0 {
            return Err(NativeError::Conflict);
        }
        platform::publish(&s.file, &s.path, backup)?;
        s.displaced = true;
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_selection_close(handle: u64, committed: u8) -> i32 {
    catch_result(|| {
        let selected = {
            let mut table = selections()?;
            let selected = table.get(handle)?;
            table.destroy(handle)?;
            selected
        };
        let s = selected.lock().map_err(|_| NativeError::CryptoFailure)?;
        if s.displaced {
            let backup = s.backup.as_ref().ok_or(NativeError::InvalidParameter)?;
            if committed == 1 {
                platform::discard_selected(&s.file)?;
            } else {
                // The original name may have been reclaimed. Preserve both files.
                platform::publish(&s.file, backup, &s.path)?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_pins_the_verified_file_and_respects_a_new_occupant() {
        let dir = std::env::temp_dir().join(format!("cvt-pin-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("target");
        let backup = dir.join("backup");
        let original = vec![7u8; 512 * 1024 + 1];
        std::fs::write(&target, &original).unwrap();
        let mut handle = 0;
        let from = target.to_str().unwrap().as_bytes();
        let to = backup.to_str().unwrap().as_bytes();
        assert_eq!(
            cvt_selection_open(
                from.as_ptr(),
                from.len(),
                to.as_ptr(),
                to.len(),
                original.len() as u64,
                &mut handle
            ),
            0
        );
        let mut digest = [0; 32];
        let mut done = 0;
        assert_eq!(
            cvt_selection_hash_step(handle, digest.as_mut_ptr(), &mut done),
            0
        );
        assert_eq!(done, 0);
        assert_ne!(cvt_selection_displace(handle), 0);
        assert_eq!(std::fs::read(&target).unwrap(), original);
        assert!(std::fs::write(&target, b"other").is_err());
        assert_eq!(
            cvt_selection_hash_step(handle, digest.as_mut_ptr(), &mut done),
            0
        );
        assert_eq!(done, 1);
        assert_eq!(digest[..], Sha256::digest(&original)[..]);
        assert_eq!(cvt_selection_displace(handle), 0);
        std::fs::write(&target, b"new").unwrap();
        assert_ne!(cvt_selection_close(handle, 0), 0);
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(std::fs::read(&backup).unwrap(), original);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
