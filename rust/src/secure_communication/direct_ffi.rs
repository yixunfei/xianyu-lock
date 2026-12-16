//! Direct QUIC uses the bounded transport ABI layout; it has a separate symbol,
//! offer schema, network policy and durable session authorization.
use super::lan_ffi::{LanOutput, LanRequest};
use crate::error::NativeResult;

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    any(
        target_os = "windows",
        target_os = "android",
        target_os = "ios",
        target_os = "macos"
    )
))]
mod backend;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_direct(
    request: *const LanRequest,
    output: *mut LanOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        super::lan_ffi::invoke_with(request, output, dispatch)
    })
}

fn dispatch(request: &LanRequest, output: &mut LanOutput) -> NativeResult {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        any(
            target_os = "windows",
            target_os = "android",
            target_os = "ios",
            target_os = "macos"
        )
    ))]
    return unsafe { backend::dispatch(request, output) };
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        any(
            target_os = "windows",
            target_os = "android",
            target_os = "ios",
            target_os = "macos"
        )
    )))]
    {
        let _ = (request, output);
        Err(crate::error::NativeError::Unavailable)
    }
}

pub(crate) fn revoke() {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        any(
            target_os = "windows",
            target_os = "android",
            target_os = "ios",
            target_os = "macos"
        )
    ))]
    backend::revoke();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_abi_rejects_unproved_start_and_misaligned_structures() {
        let mut request: LanRequest = unsafe { std::mem::zeroed() };
        request.size = std::mem::size_of::<LanRequest>() as u32;
        request.version = 1;
        request.operation = 1;
        let mut output: LanOutput = unsafe { std::mem::zeroed() };
        // Malformed input must never create a public listener, even if another
        // concurrently running test has temporarily published runtime evidence.
        assert_ne!(
            unsafe { cvt_secure_communication_direct(&request, &mut output) },
            0
        );
        assert_eq!(output.handle, 0);
        request.operation = 13;
        assert_ne!(
            unsafe { cvt_secure_communication_direct(&request, &mut output) },
            0
        );
        assert_eq!(output.handle, 0);
        let invalid = (&request as *const LanRequest as usize + 1) as *const LanRequest;
        assert_eq!(
            unsafe { cvt_secure_communication_direct(invalid, &mut output) },
            crate::error::NativeError::InvalidParameter.code()
        );
    }
}
