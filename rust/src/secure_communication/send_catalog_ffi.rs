//! Bounded one-shot send-catalog ABI. Callers run it away from the UI thread.

use std::path::{Component, PathBuf};

use crate::error::{NativeError, NativeResult};

const VERSION: u32 = 1;
const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) enum CatalogKind {
    Send,
    Inbox,
    PublicReception,
}

#[repr(C)]
pub struct CatalogRequestV1 {
    pub size: u32,
    pub version: u32,
    pub operation: u32,
    pub reserved: u32,
    pub directory: *const u8,
    pub directory_len: usize,
    pub expected_generation: u64,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
}

#[repr(C)]
pub struct CatalogResultV1 {
    pub size: u32,
    pub version: u32,
    pub generation: u64,
    pub output_len: usize,
}

/// # Safety
/// Both structures and every declared region must be valid and non-overlapping
/// throughout the call. Output regions must be exclusively writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_send_catalog(
    request: *const CatalogRequestV1,
    result: *mut CatalogResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result, CatalogKind::Send) })
}

pub(super) unsafe fn execute(
    request: *const CatalogRequestV1,
    result: *mut CatalogResultV1,
    kind: CatalogKind,
) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<CatalogRequestV1>())
        || !(result as usize).is_multiple_of(align_of::<CatalogResultV1>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<CatalogResultV1>() || result.version != VERSION {
        return Err(NativeError::InvalidParameter);
    }
    result.generation = 0;
    result.output_len = 0;
    let request = unsafe { &*request };
    validate(request)?;
    let directory = unsafe { directory(request)? };
    let lease = super::runtime_capabilities::authorize(
        super::runtime_contract::LOCAL_STORAGE | super::ffi::CAPABILITY_ROLLBACK_PROTECTION,
    )?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        unsafe { apply(request, result, directory, lease, kind) }
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = (directory, lease, kind);
        Err(NativeError::Unavailable)
    }
}

fn validate(request: &CatalogRequestV1) -> NativeResult {
    if request.size as usize != size_of::<CatalogRequestV1>()
        || request.version != VERSION
        || request.reserved != 0
        || !matches!(request.operation, 1 | 2)
        || request.directory.is_null()
        || !(1..=4096).contains(&request.directory_len)
        || request.expected_generation > i64::MAX as u64
    {
        return Err(NativeError::InvalidParameter);
    }
    let valid = if request.operation == 1 {
        request.expected_generation == 0
            && request.input.is_null()
            && request.input_len == 0
            && !request.output.is_null()
            && request.output_capacity == MAX_BYTES
    } else {
        !request.input.is_null()
            && (1..=MAX_BYTES).contains(&request.input_len)
            && request.output.is_null()
            && request.output_capacity == 0
    };
    if !valid {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

unsafe fn directory(request: &CatalogRequestV1) -> NativeResult<PathBuf> {
    let bytes = unsafe { std::slice::from_raw_parts(request.directory, request.directory_len) };
    let text = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    let path = PathBuf::from(text);
    if text.chars().any(char::is_control)
        || !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
        || path.parent().is_none()
        || path.file_name().is_none()
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(path)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn apply(
    request: &CatalogRequestV1,
    result: &mut CatalogResultV1,
    directory: PathBuf,
    lease: super::runtime_capabilities::RuntimeLease,
    kind: CatalogKind,
) -> NativeResult {
    std::fs::create_dir_all(directory.parent().ok_or(NativeError::InvalidParameter)?)
        .map_err(|_| NativeError::Unavailable)?;
    use super::send_catalog_anchor::CatalogKeyDomain;
    let mut store = match kind {
        CatalogKind::Send => super::send_catalog_store::NativeSendCatalog::open(&directory),
        CatalogKind::Inbox | CatalogKind::PublicReception => {
            super::ciphertext_catalog_store::NativeCiphertextCatalog::open(
                &directory,
                match kind {
                    CatalogKind::Inbox => CatalogKeyDomain::Inbox,
                    _ => CatalogKeyDomain::PublicReception,
                },
            )
        }
    }
    .map_err(super::ffi::map_error)?;
    lease.revalidate()?;
    if request.operation == 1 {
        let (generation, bytes) = store.read().map_err(super::ffi::map_error)?;
        if !matches!(kind, CatalogKind::Send) {
            super::inbox_catalog_policy::validate(&bytes)
        } else {
            super::send_catalog_policy::validate(&bytes)
        }
        .map_err(super::ffi::map_error)?;
        lease.revalidate()?;
        if generation > i64::MAX as u64 {
            return Err(NativeError::InvalidLength);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), request.output, bytes.len());
        }
        result.generation = generation;
        result.output_len = bytes.len();
    } else {
        let bytes = unsafe { std::slice::from_raw_parts(request.input, request.input_len) };
        let (_, previous) = store.read().map_err(super::ffi::map_error)?;
        if !matches!(kind, CatalogKind::Send) {
            super::inbox_catalog_policy::validate_replacement(&previous, bytes)
        } else {
            super::send_catalog_policy::validate_replacement(&previous, bytes)
        }
        .map_err(super::ffi::map_error)?;
        let generation = store
            .compare_and_write(request.expected_generation, bytes)
            .map_err(super::ffi::map_error)?;
        lease
            .revalidate()
            .map_err(|_| NativeError::RecoveryRequired)?;
        if generation > i64::MAX as u64 {
            return Err(NativeError::RecoveryRequired);
        }
        result.generation = generation;
    }
    Ok(())
}
