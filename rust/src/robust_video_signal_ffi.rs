use std::sync::{Arc, Mutex, OnceLock};

use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret;
use crate::robust_video::platform_embed::{
    PlatformEmbedError, PlatformEmbedInput, PlatformEmbedStats, PlatformFrameEmbedSession,
};
use crate::robust_video_wire::{LOCATOR_DESCRIPTOR_BYTES, SESSION_ID_BYTES};

const MAX_SESSIONS: usize = 4;
const MAX_TRANSPORT_BYTES: usize = 64 * 1024;

type EmbedSessionCell = Mutex<PlatformFrameEmbedSession>;

static EMBED_SESSIONS: OnceLock<Mutex<HandleTable<EmbedSessionCell>>> = OnceLock::new();

fn embed_sessions() -> &'static Mutex<HandleTable<EmbedSessionCell>> {
    EMBED_SESSIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

#[repr(C)]
pub struct RobustVideoEmbedSessionInput {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub session_id: *const u8,
    pub session_id_len: usize,
    pub locator_descriptor: *const u8,
    pub locator_descriptor_len: usize,
    pub locator_key_handle: u64,
    pub transport_block: *const u8,
    pub transport_block_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RobustVideoSignalStatsOutput {
    pub input_frames: u32,
    pub embedded_frames: u32,
    pub duplicate_slot_frames: u32,
    pub reserved: u32,
    pub candidate_symbols: u64,
    pub embedded_bootstrap_symbols: u64,
    pub embedded_payload_symbols: u64,
    pub changed_pixels: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_robust_video_embed_session_create(
    input: *const RobustVideoEmbedSessionInput,
    output_handle: *mut u64,
) -> i32 {
    crate::ffi_support::catch_result(|| create_embed_session(input, output_handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_robust_video_embed_session_process_luma(
    handle: u64,
    pts_micros: u64,
    luma: *mut u8,
    luma_len: usize,
    output_stats: *mut RobustVideoSignalStatsOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        process_embed_luma(handle, pts_micros, luma, luma_len, output_stats)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_robust_video_embed_session_finish(
    handle: u64,
    output_stats: *mut RobustVideoSignalStatsOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| finish_embed_session(handle, output_stats))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_robust_video_embed_session_destroy(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| destroy_embed_session(handle))
}

fn create_embed_session(
    input: *const RobustVideoEmbedSessionInput,
    output_handle: *mut u64,
) -> NativeResult {
    if input.is_null() || output_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: both pointers were validated and are borrowed only for this call.
    let input = unsafe { &*input };
    let session_id = fixed_array::<SESSION_ID_BYTES>(input.session_id, input.session_id_len)?;
    let locator_descriptor = fixed_array::<LOCATOR_DESCRIPTOR_BYTES>(
        input.locator_descriptor,
        input.locator_descriptor_len,
    )?;
    let mut transport = input_bytes(input.transport_block, input.transport_block_len)?.to_vec();
    if transport.is_empty() || transport.len() > MAX_TRANSPORT_BYTES {
        transport.zeroize();
        return Err(NativeError::InvalidLength);
    }
    let result = build_embed_session(input, &session_id, &locator_descriptor, &transport);
    transport.zeroize();
    let session = result?;
    let handle = embed_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(Mutex::new(session)))?;
    // SAFETY: output_handle is a validated writable pointer.
    unsafe { output_handle.write(handle) };
    Ok(())
}

fn build_embed_session(
    input: &RobustVideoEmbedSessionInput,
    session_id: &[u8; SESSION_ID_BYTES],
    locator_descriptor: &[u8; LOCATOR_DESCRIPTOR_BYTES],
    transport: &[u8],
) -> NativeResult<PlatformFrameEmbedSession> {
    let padding_bytes = PlatformFrameEmbedSession::required_padding_bytes(transport.len())
        .map_err(map_platform_error)?;
    let mut padding = vec![0_u8; padding_bytes];
    if !padding.is_empty() {
        getrandom::getrandom(&mut padding).map_err(|_| NativeError::CryptoFailure)?;
    }
    let result = protected_secret::with_binary_key_bytes(input.locator_key_handle, |key| {
        let key: &[u8; 32] = key.try_into().map_err(|_| NativeError::InvalidLength)?;
        PlatformFrameEmbedSession::new(PlatformEmbedInput {
            width: input.width,
            height: input.height,
            stride: input.stride,
            session_id,
            locator_descriptor,
            locator_key: key,
            transport_block: transport,
            padding: &padding,
        })
        .map_err(map_platform_error)
    });
    padding.zeroize();
    result
}

fn process_embed_luma(
    handle: u64,
    pts_micros: u64,
    luma: *mut u8,
    luma_len: usize,
    output_stats: *mut RobustVideoSignalStatsOutput,
) -> NativeResult {
    if luma.is_null() || output_stats.is_null() {
        return Err(NativeError::NullPointer);
    }
    let session = get_embed_session(handle)?;
    // SAFETY: luma is a validated writable buffer for the duration of this call.
    let luma = unsafe { std::slice::from_raw_parts_mut(luma, luma_len) };
    let stats = session
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .process_frame(pts_micros, luma)
        .map_err(map_platform_error)?;
    write_stats(output_stats, stats)
}

fn finish_embed_session(
    handle: u64,
    output_stats: *mut RobustVideoSignalStatsOutput,
) -> NativeResult {
    if output_stats.is_null() {
        return Err(NativeError::NullPointer);
    }
    let session = get_embed_session(handle)?;
    let stats = session
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .finish()
        .map_err(map_platform_error)?;
    write_stats(output_stats, stats)
}

fn destroy_embed_session(handle: u64) -> NativeResult {
    embed_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn get_embed_session(handle: u64) -> NativeResult<Arc<EmbedSessionCell>> {
    embed_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

fn write_stats(
    output: *mut RobustVideoSignalStatsOutput,
    stats: PlatformEmbedStats,
) -> NativeResult {
    let result = RobustVideoSignalStatsOutput {
        input_frames: stats.input_frames,
        embedded_frames: stats.embedded_frames,
        duplicate_slot_frames: stats.duplicate_slot_frames,
        reserved: 0,
        candidate_symbols: stats.candidate_symbols,
        embedded_bootstrap_symbols: stats.embedded_bootstrap_symbols,
        embedded_payload_symbols: stats.embedded_payload_symbols,
        changed_pixels: stats.changed_pixels,
    };
    // SAFETY: output is validated by each public entry point.
    unsafe { output.write(result) };
    Ok(())
}

fn fixed_array<const N: usize>(pointer: *const u8, length: usize) -> NativeResult<[u8; N]> {
    input_bytes(pointer, length)?
        .try_into()
        .map_err(|_| NativeError::InvalidLength)
}

fn input_bytes<'a>(pointer: *const u8, length: usize) -> NativeResult<&'a [u8]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the caller supplies a readable buffer retained for the FFI call.
    Ok(unsafe { std::slice::from_raw_parts(pointer, length) })
}

fn map_platform_error(error: PlatformEmbedError) -> NativeError {
    match error {
        PlatformEmbedError::InvalidInput => NativeError::InvalidParameter,
        PlatformEmbedError::ResourceLimit
        | PlatformEmbedError::InsufficientCandidates
        | PlatformEmbedError::InsufficientDuration => NativeError::InvalidLength,
        PlatformEmbedError::SignalFailure | PlatformEmbedError::DependencyFailure => {
            NativeError::CryptoFailure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_rejects_null_input_output_and_stale_handles() {
        let mut handle = 0_u64;
        assert_eq!(
            cvt_stego_robust_video_embed_session_create(std::ptr::null(), &mut handle),
            NativeError::NullPointer.code()
        );
        assert_eq!(
            cvt_stego_robust_video_embed_session_finish(1, std::ptr::null_mut()),
            NativeError::NullPointer.code()
        );
        assert_eq!(
            cvt_stego_robust_video_embed_session_destroy(1),
            NativeError::InvalidHandle.code()
        );
    }
}
