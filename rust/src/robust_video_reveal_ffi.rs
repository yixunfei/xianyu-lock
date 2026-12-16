use std::ffi::c_void;
#[cfg(target_os = "android")]
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
#[cfg(target_os = "android")]
use crate::protected_secret;
use crate::robust_video::platform_reveal::DeferredPlatformReveal;
#[cfg(target_os = "android")]
use crate::robust_video::platform_reveal::{PlatformFrameRevealSession, PlatformRevealStats};
use crate::robust_video::recovery_boundary::RobustVideoPublicError;

#[cfg(target_os = "android")]
const MAX_SESSIONS: usize = 4;
const MAX_RECOVERIES: usize = 4;

#[cfg(target_os = "android")]
type RevealSessionCell = Mutex<Option<PlatformFrameRevealSession>>;
type RecoveryCell = Mutex<Option<DeferredPlatformReveal>>;

#[cfg(target_os = "android")]
static REVEAL_SESSIONS: OnceLock<Mutex<HandleTable<RevealSessionCell>>> = OnceLock::new();
static RECOVERIES: OnceLock<Mutex<HandleTable<RecoveryCell>>> = OnceLock::new();

#[cfg(target_os = "android")]
fn reveal_sessions() -> &'static Mutex<HandleTable<RevealSessionCell>> {
    REVEAL_SESSIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

fn recoveries() -> &'static Mutex<HandleTable<RecoveryCell>> {
    RECOVERIES.get_or_init(|| Mutex::new(HandleTable::new(MAX_RECOVERIES)))
}

#[cfg(target_os = "android")]
pub(crate) fn create_reveal_session(
    width: u32,
    height: u32,
    stride: usize,
    locator_key_handle: u64,
) -> NativeResult<u64> {
    let session = protected_secret::with_binary_key_bytes(locator_key_handle, |key| {
        let key: &[u8; 32] = key.try_into().map_err(|_| NativeError::InvalidLength)?;
        PlatformFrameRevealSession::new(width, height, stride, key).map_err(map_public_error)
    })?;
    reveal_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(Mutex::new(Some(session))))
}

#[cfg(target_os = "android")]
pub(crate) fn process_reveal_frame(
    handle: u64,
    pts_micros: u64,
    luma: &[u8],
) -> NativeResult<PlatformRevealStats> {
    let session = get_reveal_session(handle)?;
    session
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .as_mut()
        .ok_or(NativeError::InvalidHandle)?
        .process_frame(pts_micros, luma)
        .map_err(map_public_error)
}

#[cfg(target_os = "android")]
pub(crate) fn finish_reveal_session(handle: u64) -> NativeResult<u64> {
    let session = get_reveal_session(handle)?;
    let session = session
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .take()
        .ok_or(NativeError::InvalidHandle)?;
    let recovery = session.recover().map_err(map_public_error)?;
    recoveries()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(Mutex::new(Some(recovery))))
}

#[cfg(target_os = "android")]
pub(crate) fn destroy_reveal_session(handle: u64) -> NativeResult {
    reveal_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RobustVideoRevealStatsOutput {
    pub input_frames: u32,
    pub observed_frames: u32,
    pub reserved: u64,
    pub candidate_symbols: u64,
    pub payload_observed_symbols: u64,
    pub payload_unknown_symbols: u64,
    pub authenticated_bytes: u64,
}

pub type RobustVideoTransportVerifier =
    unsafe extern "C" fn(context: *mut c_void, transport: *const u8, transport_len: usize) -> i32;

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_robust_video_recovery_consume(
    handle: u64,
    verifier: Option<RobustVideoTransportVerifier>,
    context: *mut c_void,
    output: *mut RobustVideoRevealStatsOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| consume_recovery(handle, verifier, context, output))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_robust_video_recovery_destroy(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| destroy_recovery(handle))
}

fn consume_recovery(
    handle: u64,
    verifier: Option<RobustVideoTransportVerifier>,
    context: *mut c_void,
    output: *mut RobustVideoRevealStatsOutput,
) -> NativeResult {
    let verifier = verifier.ok_or(NativeError::NullPointer)?;
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let recovery = take_recovery(handle)?;
    let signal_stats = recovery.stats;
    let authenticated = recovery
        .authenticate(|transport| {
            // SAFETY: the callback may borrow transport only for this call. The
            // recovery boundary zeroizes it immediately after the callback.
            let status = unsafe { verifier(context, transport.as_ptr(), transport.len()) };
            (status == NativeError::Ok.code())
                .then_some(transport.len())
                .ok_or(())
        })
        .map_err(map_public_error)?;
    let result = RobustVideoRevealStatsOutput {
        input_frames: signal_stats.input_frames,
        observed_frames: signal_stats.observed_frames,
        reserved: 0,
        candidate_symbols: signal_stats.candidate_symbols,
        payload_observed_symbols: authenticated.merge_stats.payload_observed_symbols as u64,
        payload_unknown_symbols: authenticated.merge_stats.payload_unknown_symbols as u64,
        authenticated_bytes: authenticated.authenticated.payload as u64,
    };
    // SAFETY: output was validated and is writable for this call.
    unsafe { output.write(result) };
    Ok(())
}

#[cfg(target_os = "android")]
fn get_reveal_session(handle: u64) -> NativeResult<Arc<RevealSessionCell>> {
    reveal_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

fn take_recovery(handle: u64) -> NativeResult<DeferredPlatformReveal> {
    let recovery = recoveries()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)?;
    let value = recovery
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .take()
        .ok_or(NativeError::InvalidHandle)?;
    destroy_recovery(handle)?;
    Ok(value)
}

fn destroy_recovery(handle: u64) -> NativeResult {
    recoveries()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn map_public_error(error: RobustVideoPublicError) -> NativeError {
    match error {
        RobustVideoPublicError::InvalidCarrier => NativeError::InvalidParameter,
        RobustVideoPublicError::ResourceLimit => NativeError::InvalidLength,
        RobustVideoPublicError::PayloadUnavailable => NativeError::AuthenticationFailed,
        RobustVideoPublicError::Unavailable | RobustVideoPublicError::OperationFailed => {
            NativeError::CryptoFailure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::robust_video::platform_embed::{PlatformEmbedInput, PlatformFrameEmbedSession};
    use crate::robust_video::platform_reveal::PlatformFrameRevealSession;
    use crate::robust_video::temporal_schedule::TEMPORAL_SLOT_MICROS;
    use std::sync::{Arc, Mutex};

    const WIDTH: u32 = 640;
    const HEIGHT: u32 = 480;
    const STRIDE: usize = WIDTH as usize;
    const FRAME_COUNT: u32 = 240;
    const SESSION_ID: [u8; 16] = [0x31; 16];
    const LOCATOR: [u8; 23] = [0x42; 23];
    const LOCATOR_KEY: [u8; 32] = [0x53; 32];
    const TRANSPORT: [u8; 32] = [0xa7; 32];

    unsafe extern "C" fn accept(
        _context: *mut c_void,
        _transport: *const u8,
        _transport_len: usize,
    ) -> i32 {
        NativeError::Ok.code()
    }

    unsafe extern "C" fn verify_fixture(
        _context: *mut c_void,
        transport: *const u8,
        transport_len: usize,
    ) -> i32 {
        if transport.is_null() {
            return NativeError::AuthenticationFailed.code();
        }
        // SAFETY: the recovery consumer lends this buffer for the callback.
        let bytes = unsafe { std::slice::from_raw_parts(transport, transport_len) };
        if bytes == TRANSPORT {
            NativeError::Ok.code()
        } else {
            NativeError::AuthenticationFailed.code()
        }
    }

    #[test]
    fn ffi_rejects_null_callbacks_outputs_and_stale_handles() {
        let mut output = RobustVideoRevealStatsOutput::default();
        assert_eq!(
            cvt_stego_robust_video_recovery_consume(1, None, std::ptr::null_mut(), &mut output,),
            NativeError::NullPointer.code()
        );
        assert_eq!(
            cvt_stego_robust_video_recovery_consume(
                1,
                Some(accept),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ),
            NativeError::NullPointer.code()
        );
        assert_eq!(
            cvt_stego_robust_video_recovery_destroy(1),
            NativeError::InvalidHandle.code()
        );
    }

    #[test]
    fn ffi_consumes_recovery_once_and_never_returns_transport_bytes() {
        let recovery = fixture_recovery();
        let handle = recoveries()
            .lock()
            .unwrap()
            .insert(Arc::new(Mutex::new(Some(recovery))))
            .unwrap();
        let mut output = RobustVideoRevealStatsOutput::default();
        assert_eq!(
            cvt_stego_robust_video_recovery_consume(
                handle,
                Some(verify_fixture),
                std::ptr::null_mut(),
                &mut output,
            ),
            NativeError::Ok.code()
        );
        assert_eq!(output.input_frames, FRAME_COUNT);
        assert_eq!(output.authenticated_bytes, TRANSPORT.len() as u64);
        assert!(output.payload_observed_symbols > 0);
        assert_eq!(
            cvt_stego_robust_video_recovery_consume(
                handle,
                Some(accept),
                std::ptr::null_mut(),
                &mut output,
            ),
            NativeError::InvalidHandle.code()
        );
    }

    fn fixture_recovery() -> DeferredPlatformReveal {
        let padding =
            vec![0xb8; PlatformFrameEmbedSession::required_padding_bytes(TRANSPORT.len()).unwrap()];
        let mut embed = PlatformFrameEmbedSession::new(PlatformEmbedInput {
            width: WIDTH,
            height: HEIGHT,
            stride: STRIDE,
            session_id: &SESSION_ID,
            locator_descriptor: &LOCATOR,
            locator_key: &LOCATOR_KEY,
            transport_block: &TRANSPORT,
            padding: &padding,
        })
        .unwrap();
        let mut reveal =
            PlatformFrameRevealSession::new(WIDTH, HEIGHT, STRIDE, &LOCATOR_KEY).unwrap();
        for frame_index in 0..FRAME_COUNT {
            let pts = u64::from(frame_index + 1) * TEMPORAL_SLOT_MICROS;
            let mut frame = textured_frame();
            embed.process_frame(pts, &mut frame).unwrap();
            reveal.process_frame(pts, &frame).unwrap();
        }
        embed.finish().unwrap();
        reveal.recover().unwrap()
    }

    fn textured_frame() -> Vec<u8> {
        let mut frame = vec![0_u8; STRIDE * HEIGHT as usize];
        for y in 0..HEIGHT as usize {
            for x in 0..WIDTH as usize {
                let tile = ((x / 4) + (y / 4)) & 1;
                frame[y * STRIDE + x] = if tile == 0 { 80 } else { 176 };
            }
        }
        frame
    }
}
