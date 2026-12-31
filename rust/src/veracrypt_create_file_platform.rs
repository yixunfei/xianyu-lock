use super::*;

#[cfg(windows)]
pub(super) fn create(path: &Path) -> NativeResult<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Deny all other opens, renames and deletion while this handle is retained.
    OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(0xc001_0000)
        .share_mode(0)
        .custom_flags(0x0020_0000)
        .create_new(true)
        .open(path)
        .map_err(io_error)
}

#[cfg(windows)]
pub(super) fn publish(file: &File, _pending: &Path, destination: &Path) -> NativeResult {
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    #[repr(C)]
    struct RenameInfo {
        replace: u32,
        root: *mut std::ffi::c_void,
        length: u32,
        name: [u16; 1],
    }
    // The Win32 rename wrapper resolves ordinary DOS paths under MAX_PATH.
    // Canonicalizing the existing parent gives an extended-length drive or UNC
    // path while leaving the uncreated destination leaf untouched.
    let parent = destination.parent().ok_or(NativeError::InvalidParameter)?;
    let leaf = destination
        .file_name()
        .ok_or(NativeError::InvalidParameter)?;
    let absolute = parent.canonicalize().map_err(io_error)?.join(leaf);
    let name: Vec<u16> = absolute.as_os_str().encode_wide().collect();
    let offset = std::mem::offset_of!(RenameInfo, name);
    // The Win32 wrapper also reads the destination as a NUL-terminated wide string.
    // FileNameLength excludes the terminator, but it must exist in the allocation.
    let size = offset + (name.len() + 1) * std::mem::size_of::<u16>();
    let mut storage = vec![0_usize; size.div_ceil(std::mem::size_of::<usize>())];
    let info = storage.as_mut_ptr().cast::<RenameInfo>();
    // SAFETY: aligned zeroed storage contains the fixed header and UTF-16 name.
    // ReplaceIfExists stays false; the OS publishes from this open handle.
    let accepted = unsafe {
        (*info).length = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            storage.as_mut_ptr().cast::<u8>().add(offset).cast(),
            name.len(),
        );
        SetFileInformationByHandle(file.as_raw_handle(), 3, info.cast(), size as u32)
    };
    if accepted == 0 {
        return Err(io_error(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn discard(file: &File, _pending: &Path) {
    let _ = discard_selected(file);
}

#[cfg(windows)]
pub(super) fn discard_selected(file: &File) -> NativeResult {
    use std::os::windows::io::AsRawHandle;
    let delete = 1_i32;
    // SAFETY: the live file was opened with DELETE access; deletion is bound to it.
    let ok = unsafe {
        SetFileInformationByHandle(file.as_raw_handle(), 4, (&raw const delete).cast(), 4)
    };
    if ok == 0 {
        return Err(io_error(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn keep_export(file: &File) -> NativeResult {
    use std::os::windows::io::AsRawHandle;
    // FILE_DISPOSITION_INFO_EX with FILE_DISPOSITION_ON_CLOSE alone
    // clears FILE_FLAG_DELETE_ON_CLOSE on this handle after the rename.
    let delete = 8_i32;
    // SAFETY: the exclusive file handle has DELETE access. The kernel retains
    // this disposition even if process termination skips Rust/Dart destructors.
    let ok = unsafe {
        SetFileInformationByHandle(file.as_raw_handle(), 21, (&raw const delete).cast(), 4)
    };
    if ok == 0 {
        return Err(io_error(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn create_export(pending: &Path) -> NativeResult<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(0xc001_0000)
        .share_mode(0)
        .custom_flags(0x0420_0000) // DELETE_ON_CLOSE | OPEN_REPARSE_POINT
        .create_new(true)
        .open(pending)
        .map_err(io_error)
}

#[cfg(target_os = "linux")]
pub(super) fn create_export(pending: &Path) -> NativeResult<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = pending.parent().ok_or(NativeError::InvalidParameter)?;
    // Anonymous inode until linkat publishes the verified destination.
    OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE | libc::O_CLOEXEC)
        .open(parent)
        .map_err(io_error)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn create_export(_: &Path) -> NativeResult<File> {
    Err(NativeError::Unavailable)
}

#[cfg(windows)]
#[link(name = "Kernel32")]
unsafe extern "system" {
    fn SetFileInformationByHandle(
        file: *mut std::ffi::c_void,
        class: i32,
        information: *const std::ffi::c_void,
        size: u32,
    ) -> i32;
}

#[cfg(windows)]
pub(super) fn sync_parent(_path: &Path) -> NativeResult {
    Ok(())
}

#[cfg(unix)]
pub(super) fn create(path: &Path) -> NativeResult<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_error)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn publish(file: &File, _pending: &Path, destination: &Path) -> NativeResult {
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
    let source = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
    let target = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| NativeError::InvalidParameter)?;
    // SAFETY: both C strings live across the syscall. Following /proc/self/fd
    // binds publication to the opened inode; linkat never overwrites a target.
    let result = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_error(std::io::Error::last_os_error()))
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub(super) fn publish(file: &File, pending: &Path, destination: &Path) -> NativeResult {
    // The pending leaf is inside the caller-created mode-0700 directory.
    verify_named_identity(file, pending)?;
    std::fs::hard_link(pending, destination).map_err(io_error)?;
    verify_named_identity(file, destination).map_err(|_| NativeError::RecoveryRequired)
}

// Ordinary named output only. Anonymous exports continue to publish from
// the open descriptor. Never substitute a replacing rename on older volumes.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(super) fn publish_named(file: &File, pending: &Path, destination: &Path) -> NativeResult {
    use std::os::unix::ffi::OsStrExt;
    let c_path = |path: &Path| {
        std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| NativeError::InvalidParameter)
    };
    let from = c_path(pending)?;
    let to = c_path(destination)?;
    verify_named_identity(file, pending)?;
    // SAFETY: both paths are live NUL-terminated strings. RENAME_NOREPLACE
    // is flag 1 on Linux and Android, even on older libc versions.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            1u32,
        )
    };
    #[cfg(target_vendor = "apple")]
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        return verify_named_identity(file, destination).map_err(|_| NativeError::RecoveryRequired);
    }
    let err = std::io::Error::last_os_error();
    if !matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)
    ) {
        return Err(io_error(err));
    }
    publish(file, pending, destination).map_err(|err| match err {
        NativeError::CryptoFailure => NativeError::Unavailable,
        other => other,
    })?;
    discard(file, pending);
    Ok(())
}

#[cfg(unix)]
fn verify_named_identity(file: &File, path: &Path) -> NativeResult {
    use std::os::unix::fs::MetadataExt;
    let opened = file.metadata().map_err(io_error)?;
    let named = std::fs::symlink_metadata(path).map_err(io_error)?;
    if !named.is_file() || opened.dev() != named.dev() || opened.ino() != named.ino() {
        return Err(NativeError::Conflict);
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn discard(file: &File, pending: &Path) {
    if verify_named_identity(file, pending).is_ok() {
        let _ = std::fs::remove_file(pending);
    }
}

#[cfg(unix)]
pub(super) fn sync_parent(path: &Path) -> NativeResult {
    File::open(path.parent().ok_or(NativeError::InvalidParameter)?)
        .and_then(|directory| directory.sync_all())
        .map_err(io_error)
}
