use std::path::Path;

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::jint;

use crate::error::{NativeError, NativeResult};
use crate::secure_communication::encrypted_store_runtime_probe::probe_encrypted_store;

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationEncryptedStoreNative_nativeRevoke(
    _env: JNIEnv,
    _class: JClass,
) {
    crate::secure_communication::runtime_capabilities::cvt_secure_communication_runtime_revoke();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationEncryptedStoreNative_nativeCapabilities(
    _env: JNIEnv,
    _class: JClass,
) -> jni::sys::jlong {
    crate::secure_communication::runtime_capabilities::snapshot() as jni::sys::jlong
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationEncryptedStoreNative_nativeProbe(
    mut env: JNIEnv,
    _class: JClass,
    database_path: JString,
) -> jint {
    crate::ffi_support::catch_result(|| probe_java_path(&mut env, &database_path))
}

fn probe_java_path(env: &mut JNIEnv, database_path: &JString) -> NativeResult {
    let path = env
        .get_string(database_path)
        .map(String::from)
        .map_err(|_| NativeError::InvalidParameter)?;
    probe_encrypted_store(Path::new(&path))
}
