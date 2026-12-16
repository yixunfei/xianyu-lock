use std::sync::{Arc, Mutex, OnceLock};

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, ReleaseMode};
use jni::sys::{jint, jlong, jlongArray};
use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret;
use crate::robust_video::platform_embed::{
    PlatformEmbedError, PlatformEmbedInput, PlatformEmbedStats, PlatformFrameEmbedSession,
};
use crate::robust_video_wire::{LOCATOR_DESCRIPTOR_BYTES, SESSION_ID_BYTES};

const MAX_SESSIONS: usize = 2;
const CREATE_RESULT_LENGTH: i32 = 2;
const STATS_RESULT_LENGTH: i32 = 8;

type EmbedSessionCell = Mutex<PlatformFrameEmbedSession>;

static EMBED_SESSIONS: OnceLock<Mutex<HandleTable<EmbedSessionCell>>> = OnceLock::new();

fn embed_sessions() -> &'static Mutex<HandleTable<EmbedSessionCell>> {
    EMBED_SESSIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoNative_nativeCreateEmbedSession<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    width: jint,
    height: jint,
    stride: jint,
    session_id: JByteArray<'local>,
    locator_descriptor: JByteArray<'local>,
    locator_key_handle: jlong,
    transport_block: JByteArray<'local>,
) -> jlongArray {
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0];
    let operation = create_embed_session(
        &mut env,
        width,
        height,
        stride,
        session_id,
        locator_descriptor,
        locator_key_handle,
        transport_block,
    );
    match operation {
        Ok(handle) => {
            result[0] = i64::from(NativeError::Ok.code());
            result[1] = handle as i64;
        }
        Err(error) => result[0] = i64::from(error.code()),
    }
    long_array(&mut env, &result, CREATE_RESULT_LENGTH)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoNative_nativeProcessEmbedFrame<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    pts_micros: jlong,
    luma: JByteArray<'local>,
) -> jlongArray {
    let mut result = invalid_stats_result();
    let operation = process_embed_frame(&mut env, handle, pts_micros, luma);
    write_stats_result(&mut result, operation);
    long_array(&mut env, &result, STATS_RESULT_LENGTH)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoNative_nativeFinishEmbedSession<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jlongArray {
    let mut result = invalid_stats_result();
    write_stats_result(&mut result, finish_embed_session(handle));
    long_array(&mut env, &result, STATS_RESULT_LENGTH)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoNative_nativeDestroyEmbedSession(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jint {
    destroy_embed_session(handle)
        .map(|()| NativeError::Ok.code())
        .unwrap_or_else(NativeError::code)
}

fn create_embed_session(
    env: &mut JNIEnv<'_>,
    width: jint,
    height: jint,
    stride: jint,
    session_id: JByteArray<'_>,
    locator_descriptor: JByteArray<'_>,
    locator_key_handle: jlong,
    transport_block: JByteArray<'_>,
) -> NativeResult<u64> {
    let width = u32::try_from(width).map_err(|_| NativeError::InvalidParameter)?;
    let height = u32::try_from(height).map_err(|_| NativeError::InvalidParameter)?;
    let stride = usize::try_from(stride).map_err(|_| NativeError::InvalidParameter)?;
    let session_id = fixed_array::<SESSION_ID_BYTES>(env, session_id)?;
    let locator_descriptor = fixed_array::<LOCATOR_DESCRIPTOR_BYTES>(env, locator_descriptor)?;
    let locator_key_handle =
        u64::try_from(locator_key_handle).map_err(|_| NativeError::InvalidHandle)?;
    let mut transport = env
        .convert_byte_array(transport_block)
        .map_err(|_| NativeError::InvalidLength)?;
    let padding_bytes = PlatformFrameEmbedSession::required_padding_bytes(transport.len())
        .map_err(map_platform_error)?;
    let mut padding = vec![0_u8; padding_bytes];
    if !padding.is_empty() {
        getrandom::getrandom(&mut padding).map_err(|_| NativeError::CryptoFailure)?;
    }
    let session = protected_secret::with_binary_key_bytes(locator_key_handle, |key| {
        let key: &[u8; 32] = key.try_into().map_err(|_| NativeError::InvalidLength)?;
        PlatformFrameEmbedSession::new(PlatformEmbedInput {
            width,
            height,
            stride,
            session_id: &session_id,
            locator_descriptor: &locator_descriptor,
            locator_key: key,
            transport_block: &transport,
            padding: &padding,
        })
        .map_err(map_platform_error)
    });
    transport.zeroize();
    padding.zeroize();
    let session = session?;
    embed_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(Mutex::new(session)))
}

fn process_embed_frame(
    env: &mut JNIEnv<'_>,
    handle: jlong,
    pts_micros: jlong,
    luma: JByteArray<'_>,
) -> NativeResult<PlatformEmbedStats> {
    let session = get_embed_session(handle)?;
    let pts_micros = u64::try_from(pts_micros).map_err(|_| NativeError::InvalidParameter)?;
    // SAFETY: `luma` is a live Java byte array for this JNI call. CopyBack
    // commits Rust QIM mutations before the guard is dropped.
    let mut elements = unsafe { env.get_array_elements(&luma, ReleaseMode::CopyBack) }
        .map_err(|_| NativeError::InvalidLength)?;
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(elements.as_mut_ptr().cast::<u8>(), elements.len())
    };
    let result = session
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .process_frame(pts_micros, bytes)
        .map_err(map_platform_error);
    drop(elements);
    result
}

fn finish_embed_session(handle: jlong) -> NativeResult<PlatformEmbedStats> {
    let session = get_embed_session(handle)?;
    let result = session
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .finish()
        .map_err(map_platform_error);
    result
}

fn destroy_embed_session(handle: jlong) -> NativeResult {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    embed_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn get_embed_session(handle: jlong) -> NativeResult<Arc<EmbedSessionCell>> {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    embed_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

fn fixed_array<const N: usize>(
    env: &mut JNIEnv<'_>,
    input: JByteArray<'_>,
) -> NativeResult<[u8; N]> {
    env.convert_byte_array(input)
        .map_err(|_| NativeError::InvalidLength)?
        .try_into()
        .map_err(|_| NativeError::InvalidLength)
}

fn write_stats_result(
    output: &mut [i64; STATS_RESULT_LENGTH as usize],
    result: NativeResult<PlatformEmbedStats>,
) {
    match result {
        Ok(stats) => {
            output[0] = i64::from(NativeError::Ok.code());
            output[1] = i64::from(stats.input_frames);
            output[2] = i64::from(stats.embedded_frames);
            output[3] = i64::from(stats.duplicate_slot_frames);
            output[4] = i64::try_from(stats.candidate_symbols).unwrap_or(i64::MAX);
            output[5] = i64::try_from(stats.embedded_bootstrap_symbols).unwrap_or(i64::MAX);
            output[6] = i64::try_from(stats.embedded_payload_symbols).unwrap_or(i64::MAX);
            output[7] = i64::try_from(stats.changed_pixels).unwrap_or(i64::MAX);
        }
        Err(error) => output[0] = i64::from(error.code()),
    }
}

fn invalid_stats_result() -> [i64; STATS_RESULT_LENGTH as usize] {
    let mut result = [0; STATS_RESULT_LENGTH as usize];
    result[0] = i64::from(NativeError::InternalPanic.code());
    result
}

fn long_array(env: &mut JNIEnv<'_>, values: &[i64], length: i32) -> jlongArray {
    let Ok(output) = env.new_long_array(length) else {
        return std::ptr::null_mut();
    };
    if env.set_long_array_region(&output, 0, values).is_err() {
        return std::ptr::null_mut();
    }
    output.into_raw()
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
