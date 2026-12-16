use crate::error::{NativeError, NativeResult};

#[repr(C)]
pub struct SetupRequest {
    pub size: u32,
    pub version: u32,
    pub identity: u64,
    pub slot: u64,
    pub operation: u32,
    pub reserved: u32,
    pub record: [u8; 88],
}

#[repr(C)]
pub struct SetupResult {
    pub size: u32,
    pub version: u32,
    pub found: u32,
    pub reserved: u32,
    pub record: [u8; 88],
}

/// # Safety
/// Request and result must be aligned, complete, initialized, non-overlapping
/// structures, with the output exclusively writable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_pairing_setup(
    request: *const SetupRequest,
    result: *mut SetupResult,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result) })
}

unsafe fn execute(request: *const SetupRequest, result: *mut SetupResult) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<SetupRequest>())
        || !(result as usize).is_multiple_of(align_of::<SetupResult>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<SetupResult>()
        || result.version != 1
        || result.reserved != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    result.found = 0;
    result.record.fill(0);
    let request = unsafe { &*request };
    if request.size as usize != size_of::<SetupRequest>()
        || request.version != 1
        || request.reserved != 0
        || !matches!(request.operation, 1..=3)
        || request.identity == 0
        || request.identity > i64::MAX as u64
        || request.slot > i64::MAX as u64
        || (request.operation == 1 && request.record != [0; 88])
    {
        return Err(NativeError::InvalidParameter);
    }
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::LOCAL_STORAGE)?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        let setup = if request.operation != 1 {
            Some(
                super::PendingPairingSetup::decode(&request.record)
                    .map_err(super::ffi::map_error)?,
            )
        } else {
            None
        };
        let value = super::durable_identity_ffi::pairing_setup(
            request.identity,
            setup.as_ref(),
            request.slot,
            request.operation == 3,
        )?;
        lease
            .revalidate()
            .map_err(|_| NativeError::RecoveryRequired)?;
        if let Some(value) = value {
            result.record = value.encode().map_err(super::ffi::map_error)?;
            result.found = 1;
        }
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = lease;
        Err(NativeError::Unavailable)
    }
}
