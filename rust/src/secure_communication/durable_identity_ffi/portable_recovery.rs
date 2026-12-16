//! Protected portable recovery: only ciphertext and opaque credential handles
//! cross the ABI. The installation wrapping key is never an export key.
use super::DurableIdentityResultV1;
use crate::error::{NativeError, NativeResult};

#[cfg(any(
    test,
    all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )
))]
mod key;

#[repr(C)]
pub struct PortableRecoveryRequest {
    pub size: u32,
    pub version: u32,
    pub operation: u32,
    pub reserved: u32,
    pub identity: u64,
    pub recovery_key: u64,
    pub directory: *const u8,
    pub directory_len: usize,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub capacity: usize,
}

#[repr(C)]
pub struct PortableRecoveryResult {
    pub size: u32,
    pub version: u32,
    pub recovery_key: u64,
    pub output_len: usize,
    pub identity: DurableIdentityResultV1,
}

/// # Safety
/// Structures and byte buffers must be initialized, aligned, non-overlapping
/// and live for this call. Inputs and outputs are strictly bounded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_protected_identity_recovery(
    request: *const PortableRecoveryRequest,
    result: *mut PortableRecoveryResult,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result) })
}

unsafe fn execute(
    request: *const PortableRecoveryRequest,
    result: *mut PortableRecoveryResult,
) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<PortableRecoveryRequest>())
        || !(result as usize).is_multiple_of(align_of::<PortableRecoveryResult>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<PortableRecoveryResult>() || result.version != 1 {
        return Err(NativeError::InvalidParameter);
    }
    result.recovery_key = 0;
    result.output_len = 0;
    result.identity = DurableIdentityResultV1 {
        struct_size: size_of::<DurableIdentityResultV1>() as u32,
        abi_version: super::ABI_VERSION,
        reserved: 0,
        identity_handle: 0,
        recovery_generation: 0,
        certificate_serial: 0,
        root_public_key: [0; 32],
        mls_leaf_signature_public_key: [0; 32],
        certificate_hash: [0; 32],
    };
    let request = unsafe { &*request };
    if request.size as usize != size_of::<PortableRecoveryRequest>()
        || request.version != 1
        || request.reserved != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    match request.operation {
        1 => unsafe { export(request, result) },
        2 => unsafe { import(request, result) },
        _ => Err(NativeError::InvalidParameter),
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn export(
    request: &PortableRecoveryRequest,
    result: &mut PortableRecoveryResult,
) -> NativeResult {
    if request.identity == 0
        || request.recovery_key != 0
        || !request.directory.is_null()
        || request.directory_len != 0
        || !request.input.is_null()
        || request.input_len != 0
        || request.output.is_null()
        || request.capacity != super::super::ffi::MAX_RECOVERY_BLOB_BYTES
    {
        return Err(NativeError::InvalidParameter);
    }
    let lease =
        super::super::runtime_capabilities::authorize(super::super::runtime_contract::STRICT_CORE)?;
    let entry = super::get_managed(request.identity)?;
    let mut registry = super::lock_registry(&entry)?;
    let handle = key::generate()?;
    let sealed = key::with_recovery_key(handle, |key| {
        let bytes = registry
            .export_portable_recovery(key)
            .map_err(super::map_core_error)?;
        lease.revalidate()?;
        if bytes.is_empty() || bytes.len() > request.capacity {
            return Err(NativeError::InvalidLength);
        }
        Ok(bytes)
    });
    let sealed = match sealed {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = crate::protected_secret::destroy(handle);
            return Err(error);
        }
    };
    unsafe {
        std::ptr::copy_nonoverlapping(sealed.as_ptr(), request.output, sealed.len());
    }
    result.recovery_key = handle;
    result.output_len = sealed.len();
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn import(
    request: &PortableRecoveryRequest,
    result: &mut PortableRecoveryResult,
) -> NativeResult {
    if request.identity != 0
        || request.recovery_key == 0
        || request.directory.is_null()
        || request.directory_len == 0
        || request.directory_len > super::MAX_IDENTITY_DIRECTORY_BYTES
        || request.input.is_null()
        || request.input_len == 0
        || request.input_len > super::super::ffi::MAX_RECOVERY_BLOB_BYTES
        || !request.output.is_null()
        || request.capacity != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    // Reuse the exclusive, rollback-checked publication transaction without
    // passing the key through the legacy caller-owned-key ABI.
    key::with_recovery_key(request.recovery_key, |key| {
        let output = &mut result.identity as *mut DurableIdentityResultV1;
        unsafe {
            super::product_identity(output, true, || {
                let directory = super::parse_directory(request.directory, request.directory_len)?;
                let blob = super::super::ffi::input_slice(
                    request.input,
                    request.input_len,
                    super::super::ffi::MAX_RECOVERY_BLOB_BYTES,
                    false,
                )?;
                let registry = super::import_native_durable_identity(&directory, key, blob)
                    .map_err(super::map_identity_error)?;
                super::register_open_identity(registry, &mut *output)
            })
        }
    })
}

#[cfg(test)]
mod tests;
