//! FFI clock admission. Inputs must be within five minutes of the OS clock;
//! the anchored identity additionally rejects rollback across restarts.
//! Neither source claims to provide trusted network or hardware time.
use crate::error::{NativeError, NativeResult};
use std::time::{SystemTime, UNIX_EPOCH};

const FUTURE_SKEW_SLOTS: u64 = 5;

pub(super) fn validate_slot(slot: u64) -> NativeResult {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NativeError::Unavailable)?
        .as_secs()
        / 60;
    validate_at(slot, now)
}

fn validate_at(slot: u64, now: u64) -> NativeResult {
    if slot.abs_diff(now) > FUTURE_SKEW_SLOTS {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_export_checks_wall_clock_and_clears_result() {
        use crate::secure_communication::{ffi, native_exports};
        let mut request = ffi::InvitationVerifyRequestV1 {
            struct_size: size_of::<ffi::InvitationVerifyRequestV1>() as u32,
            abi_version: ffi::ABI_VERSION,
            reserved: 0,
            invitation_handle: 0,
            current_slot: 0,
        };
        let mut result: ffi::InvitationVerificationResultV1 = unsafe { std::mem::zeroed() };
        result.struct_size = size_of::<ffi::InvitationVerificationResultV1>() as u32;
        result.abi_version = ffi::ABI_VERSION;
        result.verification_flags = u32::MAX;
        assert_eq!(
            unsafe {
                native_exports::cvt_secure_communication_invitation_verify(&request, &mut result)
            },
            NativeError::InvalidParameter.code()
        );
        assert_eq!(result.verification_flags, 0);
        request.current_slot = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 60;
        assert_eq!(
            unsafe {
                native_exports::cvt_secure_communication_invitation_verify(&request, &mut result)
            },
            NativeError::InvalidHandle.code()
        );
    }

    #[test]
    fn future_clock_poisoning_is_rejected_at_the_ffi_boundary() {
        assert!(validate_at(100, 100).is_ok());
        assert!(validate_at(95, 100).is_ok());
        assert!(validate_at(94, 100).is_err());
        assert!(validate_at(105, 100).is_ok());
        assert!(validate_at(106, 100).is_err());
        assert!(validate_at(u64::MAX, 100).is_err());
    }
}
