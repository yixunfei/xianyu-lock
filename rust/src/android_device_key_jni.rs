use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::{Mutex, OnceLock};

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
use jni::sys::{jint, jlongArray};
use jni::{JNIEnv, JavaVM};
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::secure_communication::device_key_host::{
    self, CALLBACK_CORRUPT, CALLBACK_INDETERMINATE, CALLBACK_READY, CALLBACK_UNAVAILABLE,
    DEVICE_KEY_BYTES, HostRegistrationResultV1, HostRegistrationV1, KEY_ID_BYTES,
    PROTECTION_HARDWARE_BOUND, PROTECTION_OS_BOUND, PURPOSE_RUNTIME_PROBE, ProbeRequestV1,
    ProbeResultV1,
};

const JNI_RESULT_LENGTH: i32 = 2;
const ANDROID_CONTEXT: usize = 0x4356_4b31;
const JAVA_RESULT_UNAVAILABLE: jint = -1;
const JAVA_RESULT_CORRUPT: jint = -2;
const JAVA_RESULT_INDETERMINATE: jint = -3;
const RUNTIME_PROBE_KEY_ID: [u8; KEY_ID_BYTES] = [
    0x33, 0x47, 0x51, 0x26, 0xb2, 0x47, 0xb4, 0x10, 0x76, 0x15, 0xb5, 0xb6, 0x8a, 0xe2, 0x25, 0x5e,
    0xb9, 0x6f, 0x0c, 0xda, 0xa3, 0x6a, 0xdf, 0xa4, 0xcd, 0x45, 0xa1, 0xaf, 0x71, 0xb6, 0xc1, 0xc4,
];

struct AndroidDeviceKeyBridge {
    vm: JavaVM,
    host: GlobalRef,
}

static BRIDGE: OnceLock<AndroidDeviceKeyBridge> = OnceLock::new();
static HOST_HANDLE: OnceLock<u64> = OnceLock::new();
static REGISTRATION_LOCK: Mutex<()> = Mutex::new(());

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationDeviceKeyNative_nativeRegisterAndProbe(
    mut env: JNIEnv,
    _class: JClass,
    host: JObject,
) -> jlongArray {
    let Ok(result_array) = env.new_long_array(JNI_RESULT_LENGTH) else {
        return std::ptr::null_mut();
    };
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        register_and_probe(&mut env, host).map(|protection| {
            result[0] = i64::from(NativeError::Ok.code());
            result[1] = i64::from(protection);
        })
    }));
    if let Ok(Err(error)) = outcome {
        result[0] = i64::from(error.code());
    }
    if env
        .set_long_array_region(&result_array, 0, &result)
        .is_err()
    {
        return std::ptr::null_mut();
    }
    result_array.into_raw()
}

fn register_and_probe(env: &mut JNIEnv, host: JObject) -> NativeResult<u32> {
    if host.is_null() {
        return Err(NativeError::NullPointer);
    }
    let handle = ensure_registered(env, host)?;
    let request = ProbeRequestV1 {
        struct_size: size_u32::<ProbeRequestV1>()?,
        abi_version: device_key_host::ABI_VERSION,
        reserved: 0,
        capability_handle: handle,
        key_id: RUNTIME_PROBE_KEY_ID.as_ptr(),
        key_id_len: RUNTIME_PROBE_KEY_ID.len(),
        purpose: PURPOSE_RUNTIME_PROBE,
        minimum_protection: PROTECTION_HARDWARE_BOUND,
    };
    let mut result = ProbeResultV1 {
        struct_size: size_u32::<ProbeResultV1>()?,
        abi_version: device_key_host::ABI_VERSION,
        reserved: 0,
        protection: 0,
        reserved_u32: 0,
    };
    unsafe { device_key_host::probe_host(&request, &mut result) }?;
    if result.protection != PROTECTION_HARDWARE_BOUND || result.reserved_u32 != 0 {
        return Err(NativeError::Unavailable);
    }
    Ok(result.protection)
}

fn ensure_registered(env: &mut JNIEnv, host: JObject) -> NativeResult<u64> {
    if let Some(handle) = HOST_HANDLE.get().copied() {
        return Ok(handle);
    }
    let _guard = REGISTRATION_LOCK
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    if let Some(handle) = HOST_HANDLE.get().copied() {
        return Ok(handle);
    }
    if BRIDGE.get().is_none() {
        let vm = env
            .get_java_vm()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        let host = env
            .new_global_ref(host)
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        BRIDGE
            .set(AndroidDeviceKeyBridge { vm, host })
            .map_err(|_| NativeError::InvalidParameter)?;
    }
    let request = HostRegistrationV1 {
        struct_size: size_u32::<HostRegistrationV1>()?,
        abi_version: device_key_host::ABI_VERSION,
        reserved: 0,
        context: ANDROID_CONTEXT,
        load_or_create: Some(android_load_or_create),
    };
    let mut result = HostRegistrationResultV1 {
        struct_size: size_u32::<HostRegistrationResultV1>()?,
        abi_version: device_key_host::ABI_VERSION,
        reserved: 0,
        capability_handle: 0,
    };
    unsafe { device_key_host::register_host(&request, &mut result) }?;
    HOST_HANDLE
        .set(result.capability_handle)
        .map_err(|_| NativeError::InvalidParameter)?;
    Ok(result.capability_handle)
}

unsafe extern "C" fn android_load_or_create(
    context: usize,
    key_id: *const u8,
    key_id_len: usize,
    purpose: u32,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    protection: *mut u32,
) -> i32 {
    if output_len.is_null() || protection.is_null() {
        return CALLBACK_UNAVAILABLE;
    }
    unsafe {
        *output_len = 0;
        *protection = 0;
    }
    if context != ANDROID_CONTEXT
        || key_id.is_null()
        || key_id_len != KEY_ID_BYTES
        || output.is_null()
        || output_capacity != DEVICE_KEY_BYTES
    {
        return CALLBACK_UNAVAILABLE;
    }
    let Some(bridge) = BRIDGE.get() else {
        return CALLBACK_UNAVAILABLE;
    };
    let key_id = unsafe { slice::from_raw_parts(key_id, key_id_len) };
    match call_java(bridge, key_id, purpose, output) {
        Ok(protection_value) => {
            unsafe {
                *output_len = DEVICE_KEY_BYTES;
                *protection = protection_value;
            }
            CALLBACK_READY
        }
        Err(CALLBACK_CORRUPT) => CALLBACK_CORRUPT,
        Err(CALLBACK_INDETERMINATE) => CALLBACK_INDETERMINATE,
        Err(_) => CALLBACK_UNAVAILABLE,
    }
}

fn call_java(
    bridge: &AndroidDeviceKeyBridge,
    key_id: &[u8],
    purpose: u32,
    output: *mut u8,
) -> Result<u32, i32> {
    let mut env = bridge
        .vm
        .attach_current_thread()
        .map_err(|_| CALLBACK_INDETERMINATE)?;
    let key_array = env
        .byte_array_from_slice(key_id)
        .map_err(|_| CALLBACK_INDETERMINATE)?;
    let output_array = env
        .new_byte_array(DEVICE_KEY_BYTES as i32)
        .map_err(|_| CALLBACK_INDETERMINATE)?;
    let call = env.call_method(
        bridge.host.as_obj(),
        "loadOrCreate",
        "([BI[B)I",
        &[
            JValue::Object(key_array.as_ref()),
            JValue::Int(purpose as jint),
            JValue::Object(output_array.as_ref()),
        ],
    );
    let java_result = match call.and_then(|value| value.i()) {
        Ok(value) => value,
        Err(_) => {
            clear_exception(&mut env);
            wipe_java_arrays(&mut env, &key_array, &output_array);
            return Err(CALLBACK_INDETERMINATE);
        }
    };
    let protection = match java_result {
        value if value == PROTECTION_OS_BOUND as jint => PROTECTION_OS_BOUND,
        value if value == PROTECTION_HARDWARE_BOUND as jint => PROTECTION_HARDWARE_BOUND,
        JAVA_RESULT_CORRUPT => {
            wipe_java_arrays(&mut env, &key_array, &output_array);
            return Err(CALLBACK_CORRUPT);
        }
        JAVA_RESULT_INDETERMINATE => {
            wipe_java_arrays(&mut env, &key_array, &output_array);
            return Err(CALLBACK_INDETERMINATE);
        }
        JAVA_RESULT_UNAVAILABLE => {
            wipe_java_arrays(&mut env, &key_array, &output_array);
            return Err(CALLBACK_UNAVAILABLE);
        }
        _ => {
            wipe_java_arrays(&mut env, &key_array, &output_array);
            return Err(CALLBACK_UNAVAILABLE);
        }
    };
    let mut java_output = Zeroizing::new([0_i8; DEVICE_KEY_BYTES]);
    let copied = env
        .get_byte_array_region(&output_array, 0, java_output.as_mut())
        .is_ok();
    if !copied {
        clear_exception(&mut env);
    }
    let wiped = wipe_java_arrays(&mut env, &key_array, &output_array);
    if !copied || !wiped {
        unsafe { std::ptr::write_bytes(output, 0, DEVICE_KEY_BYTES) };
        return Err(CALLBACK_INDETERMINATE);
    }
    for (index, byte) in java_output.iter().enumerate() {
        unsafe { *output.add(index) = *byte as u8 };
    }
    Ok(protection)
}

fn wipe_java_arrays(env: &mut JNIEnv, key_id: &JByteArray, output: &JByteArray) -> bool {
    let zeros = [0_i8; DEVICE_KEY_BYTES];
    let key_id_wiped = env.set_byte_array_region(key_id, 0, &zeros).is_ok();
    if !key_id_wiped {
        clear_exception(env);
    }
    let output_wiped = env.set_byte_array_region(output, 0, &zeros).is_ok();
    if !output_wiped {
        clear_exception(env);
    }
    key_id_wiped && output_wiped
}

fn clear_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn size_u32<T>() -> NativeResult<u32> {
    u32::try_from(std::mem::size_of::<T>()).map_err(|_| NativeError::InvalidLength)
}
