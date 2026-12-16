//! Run only fixed communication ABIs off the Dart UI thread. No Dart port,
//! callback pointer, credential or worker-owned finalizer is transferred.
use super::{
    attachment_ffi,
    durable_identity_ffi::portable_recovery,
    invitation_exchange,
    public_card_ffi::{self, online_return, pairing},
};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

const PENDING: i32 = i32::MIN;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const MAX_CALLS: usize = 8;

/// # Safety
/// The caller owns the aligned status cell until the first non-pending poll.
/// It must be the same cell passed to the corresponding start function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_communication_call_poll(status: *const AtomicI32) -> i32 {
    if status.is_null() || !status.is_aligned() {
        return -1;
    }
    unsafe { (*status).load(Ordering::Acquire) }
}

/// # Safety
/// Status must remain aligned, exclusive and valid until a non-pending poll.
pub(crate) unsafe fn dispatch(
    status: *mut AtomicI32,
    work: impl FnOnce() -> i32 + Send + 'static,
) -> i32 {
    if status.is_null() || !status.is_aligned() {
        return -1;
    }
    if ACTIVE
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_CALLS).then_some(n + 1)
        })
        .is_err()
    {
        return -1;
    }
    // The Dart bridge owns all buffers through completion, even on timeout.
    unsafe { status.write(AtomicI32::new(PENDING)) };
    let cell = status as usize;
    let started = std::thread::Builder::new()
        .name("cvt-communication".into())
        .spawn(move || {
            let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or(-1);
            ACTIVE.fetch_sub(1, Ordering::AcqRel);
            // This release is the last access to caller-owned memory.
            unsafe {
                (*(cell as *mut AtomicI32))
                    .store(if code == PENDING { -1 } else { code }, Ordering::Release)
            };
        });
    if started.is_err() {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
        return -1;
    }
    0
}

macro_rules! background {
    ($start:ident, $api:ident, $call:ident, $request:ident, $result:ident) => {
        /// # Safety
        /// The synchronous ABI's alignment, initialization, length and disjointness
        /// requirements apply until poll observes completion. Never free or reuse
        /// a buffer (including nested byte regions) while a call is pending.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $start(
            request: *const $api::$request,
            result: *mut $api::$result,
            status: *mut AtomicI32,
        ) -> i32 {
            if request.is_null()
                || result.is_null()
                || !request.is_aligned()
                || !result.is_aligned()
            {
                return -1;
            }
            let (input, output) = (request as usize, result as usize);
            unsafe {
                dispatch(status, move || {
                    $api::$call(input as *const _, output as *mut _)
                })
            }
        }
    };
}

background!(
    cvt_communication_invitation_start,
    invitation_exchange,
    cvt_secure_communication_invitation_exchange,
    InvitationExchangeRequest,
    InvitationExchangeResult
);
background!(
    cvt_communication_return_start,
    online_return,
    cvt_secure_communication_online_return,
    Request,
    Result
);
background!(
    cvt_communication_pairing_start,
    pairing,
    cvt_secure_communication_public_card_pairing,
    Request,
    Result
);
background!(
    cvt_communication_recovery_start,
    portable_recovery,
    cvt_secure_communication_protected_identity_recovery,
    PortableRecoveryRequest,
    PortableRecoveryResult
);
background!(
    cvt_communication_card_start,
    public_card_ffi,
    cvt_secure_communication_public_card,
    PublicCardRequest,
    PublicCardResult
);
background!(
    cvt_communication_attachment_start,
    attachment_ffi,
    cvt_secure_communication_attachment,
    AttachmentRequest,
    AttachmentResult
);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_publishes_result_after_work_and_handles_failure() {
        for value in [0, 4, PENDING] {
            let mut status = AtomicI32::new(0);
            assert_eq!(unsafe { dispatch(&mut status, move || value) }, 0);
            let start = std::time::Instant::now();
            loop {
                let code = unsafe { cvt_communication_call_poll(&status) };
                if code != PENDING {
                    assert_eq!(code, if value == PENDING { -1 } else { value });
                    break;
                }
                assert!(start.elapsed().as_secs() < 10);
                std::thread::yield_now();
            }
        }
    }
}
