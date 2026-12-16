use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, ReleaseMode};
use jni::sys::{jint, jlong, jlongArray};

use crate::error::{NativeError, NativeResult};
use crate::robust_video::platform_reveal::PlatformRevealStats;
use crate::robust_video_reveal_ffi;

const CREATE_RESULT_LENGTH: i32 = 2;
const STATS_RESULT_LENGTH: i32 = 4;

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoRevealNative_nativeCreateRevealSession<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    width: jint,
    height: jint,
    stride: jint,
    locator_key_handle: jlong,
) -> jlongArray {
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0];
    match create_reveal_session(width, height, stride, locator_key_handle) {
        Ok(handle) => {
            result[0] = i64::from(NativeError::Ok.code());
            result[1] = handle as i64;
        }
        Err(error) => result[0] = i64::from(error.code()),
    }
    long_array(&mut env, &result, CREATE_RESULT_LENGTH)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoRevealNative_nativeProcessRevealFrame<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    pts_micros: jlong,
    luma: JByteArray<'local>,
) -> jlongArray {
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0, 0, 0];
    let operation = process_reveal_frame(&mut env, handle, pts_micros, luma);
    match operation {
        Ok(stats) => write_stats(&mut result, stats),
        Err(error) => result[0] = i64::from(error.code()),
    }
    long_array(&mut env, &result, STATS_RESULT_LENGTH)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoRevealNative_nativeFinishRevealSession<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jlongArray {
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0];
    match finish_reveal_session(handle) {
        Ok(recovery_handle) => {
            result[0] = i64::from(NativeError::Ok.code());
            result[1] = recovery_handle as i64;
        }
        Err(error) => result[0] = i64::from(error.code()),
    }
    long_array(&mut env, &result, CREATE_RESULT_LENGTH)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoRevealNative_nativeDestroyRevealSession(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jint {
    destroy_reveal_session(handle)
        .map(|()| NativeError::Ok.code())
        .unwrap_or_else(NativeError::code)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SteganographyRobustVideoRevealNative_nativeDestroyRecovery(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jint {
    let handle = match u64::try_from(handle) {
        Ok(value) => value,
        Err(_) => return NativeError::InvalidHandle.code(),
    };
    robust_video_reveal_ffi::cvt_stego_robust_video_recovery_destroy(handle)
}

fn create_reveal_session(
    width: jint,
    height: jint,
    stride: jint,
    locator_key_handle: jlong,
) -> NativeResult<u64> {
    robust_video_reveal_ffi::create_reveal_session(
        u32::try_from(width).map_err(|_| NativeError::InvalidParameter)?,
        u32::try_from(height).map_err(|_| NativeError::InvalidParameter)?,
        usize::try_from(stride).map_err(|_| NativeError::InvalidParameter)?,
        u64::try_from(locator_key_handle).map_err(|_| NativeError::InvalidHandle)?,
    )
}

fn process_reveal_frame(
    env: &mut JNIEnv<'_>,
    handle: jlong,
    pts_micros: jlong,
    luma: JByteArray<'_>,
) -> NativeResult<PlatformRevealStats> {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    let pts_micros = u64::try_from(pts_micros).map_err(|_| NativeError::InvalidParameter)?;
    // SAFETY: the Java array remains live for this JNI call and Rust only reads it.
    let elements = unsafe { env.get_array_elements(&luma, ReleaseMode::NoCopyBack) }
        .map_err(|_| NativeError::InvalidLength)?;
    let bytes =
        unsafe { std::slice::from_raw_parts(elements.as_ptr().cast::<u8>(), elements.len()) };
    let result = robust_video_reveal_ffi::process_reveal_frame(handle, pts_micros, bytes);
    drop(elements);
    result
}

fn finish_reveal_session(handle: jlong) -> NativeResult<u64> {
    robust_video_reveal_ffi::finish_reveal_session(
        u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?,
    )
}

fn destroy_reveal_session(handle: jlong) -> NativeResult {
    robust_video_reveal_ffi::destroy_reveal_session(
        u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?,
    )
}

fn write_stats(output: &mut [i64; STATS_RESULT_LENGTH as usize], stats: PlatformRevealStats) {
    output[0] = i64::from(NativeError::Ok.code());
    output[1] = i64::from(stats.input_frames);
    output[2] = i64::from(stats.observed_frames);
    output[3] = i64::try_from(stats.candidate_symbols).unwrap_or(i64::MAX);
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
