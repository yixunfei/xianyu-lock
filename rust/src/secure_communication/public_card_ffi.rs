//! Native public-card lifecycle. Outputs contain public signed card data only.

use crate::error::{NativeError, NativeResult};

#[path = "online_return_ffi.rs"]
pub(super) mod online_return;
#[path = "public_card_pairing_ffi.rs"]
pub(super) mod pairing;

pub const PUBLIC_CARD_OUTPUT_CAPACITY: usize = 256 * 1024;

#[repr(C)]
pub struct PublicCardRequest {
    pub size: u32,
    pub version: u32,
    pub identity: u64,
    pub current_slot: u64,
    pub expires_slot: u64,
    pub operation: u32,
    pub entry_count: u32,
    pub reason: u32,
    pub reserved: u32,
    pub card_id: [u8; 16],
    pub entry_id: [u8; 16],
    pub path: *const u8,
    pub path_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub service: *const u8,
    pub service_len: usize,
}

#[repr(C)]
pub struct PublicCardResult {
    pub size: u32,
    pub version: u32,
    pub output_len: usize,
    pub generation: u64,
    pub reservation: u32,
    pub reserved: u32,
}

/// # Safety
/// Structures and the complete input/output regions must be aligned, valid,
/// non-overlapping and live for the call. Output is exclusively writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_public_card(
    request: *const PublicCardRequest,
    result: *mut PublicCardResult,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result) })
}

unsafe fn execute(
    request: *const PublicCardRequest,
    result: *mut PublicCardResult,
) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<PublicCardRequest>())
        || !(result as usize).is_multiple_of(align_of::<PublicCardResult>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let request = unsafe { &*request };
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<PublicCardResult>()
        || result.version != 1
        || result.reserved != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    result.output_len = 0;
    result.generation = 0;
    result.reservation = 0;
    validate(request)?;
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        let output = super::public_card_native::execute(request)?;
        lease
            .revalidate()
            .map_err(|_| NativeError::RecoveryRequired)?;
        if output.bytes.len() > request.output_capacity {
            return Err(NativeError::RecoveryRequired);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                output.bytes.as_ptr(),
                request.output,
                output.bytes.len(),
            );
        }
        result.output_len = output.bytes.len();
        result.generation = output.generation;
        result.reservation = output.reservation;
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

fn validate(request: &PublicCardRequest) -> NativeResult {
    if request.size as usize != size_of::<PublicCardRequest>()
        || request.version != 1
        || request.reserved != 0
        || request.identity == 0
        || request.identity > i64::MAX as u64
        || request.current_slot > i64::MAX as u64
        || request.expires_slot > i64::MAX as u64
        || !matches!(request.operation, 1..=5)
        || request.path.is_null()
        || !(1..=4096).contains(&request.path_len)
        || request.output.is_null()
        || request.output_capacity != PUBLIC_CARD_OUTPUT_CAPACITY
    {
        return Err(NativeError::InvalidParameter);
    }
    if matches!(request.operation, 1 | 5) {
        if !(1..=8).contains(&request.entry_count)
            || request.expires_slot <= request.current_slot
            || request.reason != 0
            || request.card_id != [0; 16]
            || request.entry_id != [0; 16]
            || request.service.is_null()
            || !(1..=32768).contains(&request.service_len)
        {
            return Err(NativeError::InvalidParameter);
        }
    } else if request.entry_count != 0
        || request.expires_slot != 0
        || !request.service.is_null()
        || request.service_len != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    if matches!(request.operation, 3 | 4) {
        if request.card_id == [0; 16] || request.entry_id == [0; 16] {
            return Err(NativeError::InvalidParameter);
        }
    } else if request.card_id != [0; 16] || request.entry_id != [0; 16] {
        return Err(NativeError::InvalidParameter);
    }
    if (request.operation == 4 && !(3..=8).contains(&request.reason))
        || (request.operation != 4 && request.reason != 0)
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}
