use jni::JNIEnv;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jint, jlong, jlongArray};
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::error::NativeError;
use crate::secure_communication::pairing_ceremony;

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationPairingNative_nativeAbiVersion(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationPairingNative_nativeBegin(
    env: JNIEnv,
    _class: JClass,
    local: jlong,
    peer: jlong,
    slot: jlong,
) -> jlongArray {
    let Ok(array) = env.new_long_array(18) else {
        return std::ptr::null_mut();
    };
    let mut output = [0_i64; 18];
    output[0] = i64::from(NativeError::InternalPanic.code());
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if local <= 0 || peer <= 0 || slot < 0 {
            return Err(NativeError::InvalidParameter);
        }
        pairing_ceremony::begin(local as u64, peer as u64, slot as u64)
    }));
    match outcome {
        Ok(Ok((handle, code))) => {
            output[0] = 0;
            output[1] = handle as i64;
            for (target, byte) in output[2..].iter_mut().zip(code) {
                *target = i64::from(byte);
            }
        }
        Ok(Err(error)) => output[0] = i64::from(error.code()),
        Err(_) => {}
    }
    if env.set_long_array_region(&array, 0, &output).is_err() {
        if output[1] != 0 {
            let _ = pairing_ceremony::destroy(output[1] as u64);
        }
        return std::ptr::null_mut();
    }
    array.into_raw()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationPairingNative_nativeConfirm(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    entered: JByteArray,
) -> jint {
    crate::ffi_support::catch_result(|| {
        if handle <= 0 || env.get_array_length(&entered).ok() != Some(16) {
            return Err(NativeError::InvalidParameter);
        }
        let mut bytes = [0_i8; 16];
        env.get_byte_array_region(&entered, 0, &mut bytes)
            .map_err(|_| NativeError::InvalidParameter)?;
        pairing_ceremony::confirm(handle as u64, &bytes.map(|v| v as u8))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationPairingNative_nativeDestroy(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    crate::ffi_support::catch_result(|| pairing_ceremony::destroy(handle as u64))
}
