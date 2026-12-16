//! Attachment ABI: opaque sources and metadata in, ciphertext or handles out.
use crate::error::{NativeError, NativeResult};

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod network;

#[cfg(test)]
#[path = "attachment_ffi_tests.rs"]
mod tests;

pub(super) fn revoke() {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    super::attachment_native::revoke();
}

#[repr(C)]
pub struct AttachmentRequest {
    pub size: u32,
    pub version: u32,
    pub operation: u32,
    pub reserved: u32,
    pub handle: u64,
    pub message: u64,
    pub index: u64,
    pub directory: *const u8,
    pub directory_len: usize,
    pub path: *const u8,
    pub path_len: usize,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub capacity: usize,
}
#[repr(C)]
pub struct AttachmentResult {
    pub size: u32,
    pub version: u32,
    pub handle: u64,
    pub message: u64,
    pub length: u64,
    pub chunks: u64,
    pub next: u64,
    pub state: u32,
    pub reserved: u32,
    pub output_len: usize,
}

/// # Safety
/// Request/result must be aligned, live and non-overlapping; bounded buffers
/// must remain alive for the call. No plaintext output buffer is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_attachment(
    request: *const AttachmentRequest,
    result: *mut AttachmentResult,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result) })
}

unsafe fn execute(
    request: *const AttachmentRequest,
    result: *mut AttachmentResult,
) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<AttachmentRequest>())
        || !(result as usize).is_multiple_of(align_of::<AttachmentResult>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<AttachmentResult>() || result.version != 1 {
        return Err(NativeError::InvalidParameter);
    }
    result.handle = 0;
    result.message = 0;
    result.length = 0;
    result.chunks = 0;
    result.next = 0;
    result.state = 0;
    result.reserved = 0;
    result.output_len = 0;
    let request = unsafe { &*request };
    if request.size as usize != size_of::<AttachmentRequest>()
        || request.version != 1
        || request.reserved != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        unsafe { dispatch(request, result) }
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        Err(NativeError::Unavailable)
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn dispatch(request: &AttachmentRequest, result: &mut AttachmentResult) -> NativeResult {
    use super::attachment_native as native;
    match request.operation {
        1 => {
            super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
            result.handle = native::allocate()?;
        }
        2..=4 => {
            let directory = unsafe { path(request.directory, request.directory_len)? };
            let source = if request.operation == 2 {
                Some(unsafe { path(request.path, request.path_len)? })
            } else {
                None
            };
            native::initialize(
                request.handle,
                &directory,
                source.as_deref(),
                request.message,
                request.operation == 4,
            )?;
            metadata(request.handle, result)?;
        }
        5 => metadata(request.handle, result)?,
        6 => result.message = native::manifest_handle(request.handle)?,
        7 => unsafe { read_ciphertext(request, result)? },
        8 => {
            if request.input.is_null()
                || request.input_len > super::limits::DEFAULT_ATTACHMENT_CHUNK_BYTES as usize + 16
            {
                return Err(NativeError::InvalidLength);
            }
            let bytes = unsafe { std::slice::from_raw_parts(request.input, request.input_len) };
            native::with_transfer(request.handle, |transfer| {
                transfer
                    .accept_ciphertext(request.index, bytes)
                    .map_err(super::ffi::map_error)
            })?;
        }
        9 => native::export(request.handle, &unsafe {
            path(request.path, request.path_len)?
        })?,
        10 => native::cancel(request.handle)?,
        11 => native::release(request.handle)?,
        12 => {
            super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
            result.state = u32::from(native::is_manifest(request.message)?);
        }
        13 | 14 => native::bundle(
            request.handle,
            &unsafe { path(request.path, request.path_len)? },
            request.operation == 14,
        )?,
        15 => {
            let lease =
                super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
            if request.output.is_null() || request.capacity != 16 {
                return Err(NativeError::InvalidLength);
            }
            let id = native::manifest_id(request.message)?;
            lease.revalidate()?;
            unsafe {
                std::ptr::copy_nonoverlapping(id.as_ptr(), request.output, 16);
            }
            result.output_len = 16;
        }
        16..=21 => unsafe { network::execute(request, result)? },
        22..=24 => native::with_transfer(request.handle, |transfer| {
            if request.operation != 22 {
                transfer
                    .set_manifest_pending(request.operation == 23)
                    .map_err(super::ffi::map_error)?;
            }
            result.state = u32::from(transfer.manifest_pending());
            Ok(())
        })?,
        25 => {
            let directory = unsafe { path(request.directory, request.directory_len)? };
            result.state = u32::from(native::reclaim(&directory)?);
        }
        _ => return Err(NativeError::InvalidParameter),
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn read_ciphertext(
    request: &AttachmentRequest,
    result: &mut AttachmentResult,
) -> NativeResult {
    use super::attachment_native as native;
    if request.output.is_null()
        || request.capacity != super::limits::DEFAULT_ATTACHMENT_CHUNK_BYTES as usize + 16
    {
        return Err(NativeError::InvalidLength);
    }
    let bytes = native::with_transfer(request.handle, |transfer| {
        transfer
            .read_ciphertext(request.index)
            .map_err(super::ffi::map_error)
    })?;
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), request.output, bytes.len());
    }
    result.output_len = bytes.len();

    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn metadata(handle: u64, result: &mut AttachmentResult) -> NativeResult {
    super::attachment_native::with_transfer(handle, |transfer| {
        result.length = transfer.declared_length();
        result.chunks = transfer.chunk_count();
        result.state = transfer.status() as u32;
        result.next = if result.state == 2 {
            transfer
                .next_missing_chunk()
                .map_err(super::ffi::map_error)?
        } else {
            0
        };
        Ok(())
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn path(pointer: *const u8, length: usize) -> NativeResult<std::path::PathBuf> {
    if pointer.is_null() || length == 0 || length > 4096 {
        return Err(NativeError::InvalidLength);
    }
    let bytes = unsafe { std::slice::from_raw_parts(pointer, length) };
    let text = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    let path = std::path::PathBuf::from(text);
    if text.contains('\0')
        || !path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(path)
}
