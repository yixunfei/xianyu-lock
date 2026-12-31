use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::Path;
use std::slice;
use std::str;

use crate::error::{NativeError, NativeResult};

const ZERO_CHUNK_BYTES: usize = 256 * 1024;

pub(crate) fn overwrite(
    path_utf8: *const u8,
    path_len: usize,
    delete_after_overwrite: bool,
) -> NativeResult {
    if path_len == 0 || path_utf8.is_null() {
        return Err(NativeError::InvalidParameter);
    }
    // SAFETY: the FFI boundary validates a bounded, non-null input region.
    let path_bytes = unsafe { slice::from_raw_parts(path_utf8, path_len) };
    let path_text = str::from_utf8(path_bytes).map_err(|_| NativeError::InvalidParameter)?;
    let path = Path::new(path_text);
    let Some(mut file) = open_without_following(path, delete_after_overwrite)? else {
        return Ok(());
    };
    validate_opened_file(&file)?;
    overwrite_opened_file(&mut file)?;
    if delete_after_overwrite {
        delete_opened_file(path, file)
    } else {
        drop(file);
        Ok(())
    }
}

/// A desktop editor may save again at any point after a successful commit.
/// Keep the exclusive handle from the first byte checked through disposition.
#[cfg(windows)]
pub(crate) fn remove_committed_stage(
    path: &Path,
    size: u64,
    expected_sha256: &[u8],
) -> NativeResult {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use zeroize::Zeroizing;

    let mut file = open_without_following(path, true)?.ok_or(NativeError::Conflict)?;
    validate_opened_file(&file)?;
    if file
        .metadata()
        .map_err(|_| NativeError::CryptoFailure)?
        .len()
        != size
    {
        return Err(NativeError::Conflict);
    }
    let mut hash = Sha256::new();
    let mut chunk = Zeroizing::new(vec![0u8; ZERO_CHUNK_BYTES]);
    let mut remaining = size;
    while remaining > 0 {
        let count = remaining.min(ZERO_CHUNK_BYTES as u64) as usize;
        file.read_exact(&mut chunk[..count])
            .map_err(|_| NativeError::CryptoFailure)?;
        hash.update(&chunk[..count]);
        remaining -= count as u64;
    }
    if format!("{:x}", hash.finalize()).as_bytes() != expected_sha256 {
        return Err(NativeError::Conflict);
    }
    overwrite_opened_file(&mut file)?;
    delete_opened_file(path, file)
}

fn overwrite_opened_file(file: &mut File) -> NativeResult {
    let length = file
        .metadata()
        .map_err(|_| NativeError::CryptoFailure)?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|_| NativeError::CryptoFailure)?;
    let zeros = vec![0_u8; ZERO_CHUNK_BYTES];
    let mut remaining = length;
    while remaining > 0 {
        let write_len = usize::try_from(remaining.min(ZERO_CHUNK_BYTES as u64))
            .map_err(|_| NativeError::InvalidLength)?;
        file.write_all(&zeros[..write_len])
            .map_err(|_| NativeError::CryptoFailure)?;
        remaining -= write_len as u64;
    }
    file.flush().map_err(|_| NativeError::CryptoFailure)?;
    file.sync_all().map_err(|_| NativeError::CryptoFailure)?;
    if file
        .metadata()
        .map_err(|_| NativeError::CryptoFailure)?
        .len()
        != length
    {
        return Err(NativeError::CryptoFailure);
    }
    Ok(())
}

#[cfg(unix)]
fn open_without_following(
    path: &Path,
    _delete_after_overwrite: bool,
) -> NativeResult<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;

    match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(NativeError::InvalidParameter),
    }
}

#[cfg(unix)]
fn validate_opened_file(file: &File) -> NativeResult {
    if file
        .metadata()
        .map_err(|_| NativeError::CryptoFailure)?
        .file_type()
        .is_file()
    {
        Ok(())
    } else {
        Err(NativeError::InvalidParameter)
    }
}

#[cfg(unix)]
fn delete_opened_file(path: &Path, file: File) -> NativeResult {
    use std::os::unix::fs::MetadataExt;

    let opened = file.metadata().map_err(|_| NativeError::CryptoFailure)?;
    let named = std::fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            NativeError::InvalidParameter
        } else {
            NativeError::CryptoFailure
        }
    })?;
    if !named.file_type().is_file() || opened.dev() != named.dev() || opened.ino() != named.ino() {
        return Err(NativeError::InvalidParameter);
    }
    std::fs::remove_file(path).map_err(|_| NativeError::CryptoFailure)?;
    drop(file);
    Ok(())
}

#[cfg(windows)]
fn open_without_following(
    path: &Path,
    _delete_after_overwrite: bool,
) -> NativeResult<Option<File>> {
    use std::os::windows::fs::OpenOptionsExt;

    const DELETE: u32 = 0x0001_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;

    match OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(NativeError::InvalidParameter),
    }
}

#[cfg(windows)]
fn validate_opened_file(file: &File) -> NativeResult {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let attributes = file
        .metadata()
        .map_err(|_| NativeError::CryptoFailure)?
        .file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        Ok(())
    } else {
        Err(NativeError::InvalidParameter)
    }
}

#[cfg(windows)]
fn delete_opened_file(_path: &Path, file: File) -> NativeResult {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: i32,
    }

    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(
            file: *mut c_void,
            information_class: i32,
            information: *const c_void,
            buffer_size: u32,
        ) -> i32;
    }

    const FILE_DISPOSITION_INFO_CLASS: i32 = 4;
    let disposition = FileDispositionInfo { delete_file: 1 };
    // SAFETY: `file` owns a live validated Windows handle and `disposition`
    // remains valid for the duration of this synchronous OS call.
    let accepted = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_DISPOSITION_INFO_CLASS,
            (&raw const disposition).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<FileDispositionInfo>())
                .map_err(|_| NativeError::InvalidLength)?,
        )
    };
    if accepted == 0 {
        return Err(NativeError::CryptoFailure);
    }
    drop(file);
    Ok(())
}
