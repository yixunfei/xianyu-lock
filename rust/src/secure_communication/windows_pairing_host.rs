//! Windows native ceremony bridge. Safety codes never enter the Dart ABI.

use super::pairing_ceremony;
use crate::error::NativeError;

#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_pairing_host_abi_version() -> u32 {
    1
}

/// # Safety
/// The output handle and exact 16-byte code buffer must be writable,
/// non-overlapping, and live for the call. Outputs are cleared on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_pairing_host_begin(
    local: u64,
    peer: u64,
    slot: u64,
    handle: *mut u64,
    local_code: *mut u8,
    code_len: usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if handle.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe {
            *handle = 0;
        }
        if local_code.is_null() {
            return Err(NativeError::NullPointer);
        }
        if code_len != 16 {
            return Err(NativeError::InvalidLength);
        }
        let output = unsafe { std::slice::from_raw_parts_mut(local_code, code_len) };
        output.fill(0);
        if local == 0 || peer == 0 || local > i64::MAX as u64 || peer > i64::MAX as u64 {
            return Err(NativeError::InvalidParameter);
        }
        let (created, code) = pairing_ceremony::begin(local, peer, slot)?;
        output.copy_from_slice(&code);
        unsafe {
            *handle = created;
        }
        Ok(())
    })
}

/// # Safety
/// `entered` references exactly 16 readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_pairing_host_confirm(
    handle: u64,
    entered: *const u8,
    length: usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if entered.is_null() {
            return Err(NativeError::NullPointer);
        }
        if length != 16 {
            return Err(NativeError::InvalidLength);
        }
        let code = unsafe { &*entered.cast::<[u8; 16]>() };
        pairing_ceremony::confirm(handle, code)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_host_rejects_invalid_handles_and_clears_outputs() {
        let mut handle = 99;
        let mut code = [99; 16];
        assert_eq!(
            unsafe {
                cvt_secure_communication_pairing_host_begin(
                    0,
                    2,
                    3,
                    &mut handle,
                    code.as_mut_ptr(),
                    16,
                )
            },
            NativeError::InvalidParameter.code()
        );
        assert_eq!(handle, 0);
        assert_eq!(code, [0; 16]);
        assert_eq!(
            unsafe { cvt_secure_communication_pairing_host_confirm(99, code.as_ptr(), 15) },
            NativeError::InvalidLength.code()
        );
        assert_eq!(
            unsafe { cvt_secure_communication_pairing_host_confirm(99, code.as_ptr(), 16) },
            NativeError::InvalidHandle.code()
        );
    }
}
