use std::panic::{AssertUnwindSafe, catch_unwind};

use jni::JNIEnv;
use jni::objects::JClass;

use crate::error::NativeError;

use crate::secure_communication::runtime_capabilities as runtime;

/// Called only after the native Android monitor observes all surface facts.
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationSurfaceNative_nativeAcquire(
    _env: JNIEnv,
    _class: JClass,
) -> i64 {
    catch_unwind(AssertUnwindSafe(runtime::surface_acquire))
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0) as i64
}

/// Refreshes only the monitor's original revision and probe, never a newer one.
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationSurfaceNative_nativeHeartbeat(
    _env: JNIEnv,
    _class: JClass,
    lease: i64,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        runtime::surface_heartbeat(lease as u64)
    }));
    match result {
        Ok(Ok(())) => NativeError::Ok.code(),
        Ok(Err(error)) => error.code(),
        Err(_) => NativeError::InternalPanic.code(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationSurfaceNative_nativeSuspend(
    _env: JNIEnv,
    _class: JClass,
    lease: i64,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| runtime::surface_suspend(lease as u64)));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationSurfaceNative_nativeRelease(
    _env: JNIEnv,
    _class: JClass,
    lease: i64,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| runtime::surface_release(lease as u64)));
}
