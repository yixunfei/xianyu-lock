use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::{Mutex, OnceLock};

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
use jni::sys::{jboolean, jint, jlongArray};
use jni::{JNIEnv, JavaVM};
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::secure_communication::checkpoint_host::{
    self, HostRegistrationResultV1, HostRegistrationV1, JOURNAL_BYTES, READ_STATUS_CORRUPT,
    READ_STATUS_FOUND, READ_STATUS_MISSING, READ_STATUS_UNAVAILABLE, STORAGE_KEY_BYTES,
    WRITE_STATUS_CONFLICT, WRITE_STATUS_INDETERMINATE, WRITE_STATUS_UNAVAILABLE,
    WRITE_STATUS_WRITTEN,
};
use crate::secure_communication::checkpoint_runtime_probe::probe_exact_checkpoint_host;

const JNI_RESULT_LENGTH: i32 = 2;
const PROBE_VERIFIED: i64 = 1;
const ANDROID_CONTEXT: usize = 0x4356_4350;

struct AndroidCheckpointBridge {
    vm: JavaVM,
    host: GlobalRef,
}

static BRIDGE: OnceLock<AndroidCheckpointBridge> = OnceLock::new();
static HOST_HANDLE: OnceLock<u64> = OnceLock::new();
static REGISTRATION_LOCK: Mutex<()> = Mutex::new(());

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureCommunicationCheckpointNative_nativeRegisterAndProbe(
    mut env: JNIEnv,
    _class: JClass,
    host: JObject,
) -> jlongArray {
    let Ok(result_array) = env.new_long_array(JNI_RESULT_LENGTH) else {
        return std::ptr::null_mut();
    };
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        register_and_probe(&mut env, host).map(|()| {
            result[0] = i64::from(NativeError::Ok.code());
            result[1] = PROBE_VERIFIED;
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

fn register_and_probe(env: &mut JNIEnv, host: JObject) -> NativeResult {
    if host.is_null() {
        return Err(NativeError::NullPointer);
    }
    let capability_handle = ensure_registered(env, host)?;
    probe_exact_checkpoint_host(capability_handle)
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
            .set(AndroidCheckpointBridge { vm, host })
            .map_err(|_| NativeError::InvalidParameter)?;
    }
    let request = HostRegistrationV1 {
        struct_size: size_u32::<HostRegistrationV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        context: ANDROID_CONTEXT,
        read: Some(android_read),
        compare_and_write: Some(android_compare_and_write),
    };
    let mut result = HostRegistrationResultV1 {
        struct_size: size_u32::<HostRegistrationResultV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        capability_handle: 0,
    };
    unsafe { checkpoint_host::register_host(&request, &mut result) }?;
    HOST_HANDLE
        .set(result.capability_handle)
        .map_err(|_| NativeError::InvalidParameter)?;
    Ok(result.capability_handle)
}

unsafe extern "C" fn android_read(
    context: usize,
    storage_key: *const u8,
    storage_key_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    if output_len.is_null() {
        return READ_STATUS_UNAVAILABLE as i32;
    }
    unsafe { *output_len = 0 };
    if context != ANDROID_CONTEXT
        || storage_key.is_null()
        || storage_key_len != STORAGE_KEY_BYTES
        || output.is_null()
        || output_capacity != JOURNAL_BYTES
    {
        return READ_STATUS_UNAVAILABLE as i32;
    }
    let Some(bridge) = BRIDGE.get() else {
        return READ_STATUS_UNAVAILABLE as i32;
    };
    let storage_key = unsafe { slice::from_raw_parts(storage_key, storage_key_len) };
    match call_java_read(bridge, storage_key) {
        Ok(JavaRead::Found(value)) => {
            unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
            unsafe { *output_len = value.len() };
            READ_STATUS_FOUND as i32
        }
        Ok(JavaRead::Missing) => READ_STATUS_MISSING as i32,
        Ok(JavaRead::Corrupt) => READ_STATUS_CORRUPT as i32,
        Ok(JavaRead::Unavailable) | Err(()) => READ_STATUS_UNAVAILABLE as i32,
    }
}

unsafe extern "C" fn android_compare_and_write(
    context: usize,
    storage_key: *const u8,
    storage_key_len: usize,
    expected_present: u8,
    expected: *const u8,
    expected_len: usize,
    replacement: *const u8,
    replacement_len: usize,
) -> i32 {
    if context != ANDROID_CONTEXT
        || storage_key.is_null()
        || storage_key_len != STORAGE_KEY_BYTES
        || replacement.is_null()
        || replacement_len != JOURNAL_BYTES
        || !matches!(expected_present, 0 | 1)
        || (expected_present == 0 && (!expected.is_null() || expected_len != 0))
        || (expected_present == 1 && (expected.is_null() || expected_len != JOURNAL_BYTES))
    {
        return WRITE_STATUS_UNAVAILABLE as i32;
    }
    let Some(bridge) = BRIDGE.get() else {
        return WRITE_STATUS_UNAVAILABLE as i32;
    };
    let storage_key = unsafe { slice::from_raw_parts(storage_key, storage_key_len) };
    let expected = if expected_present == 1 {
        Some(unsafe { slice::from_raw_parts(expected, expected_len) })
    } else {
        None
    };
    let replacement = unsafe { slice::from_raw_parts(replacement, replacement_len) };
    call_java_compare_and_write(bridge, storage_key, expected, replacement)
}

enum JavaRead {
    Found(Zeroizing<[u8; JOURNAL_BYTES]>),
    Missing,
    Corrupt,
    Unavailable,
}

fn call_java_read(bridge: &AndroidCheckpointBridge, storage_key: &[u8]) -> Result<JavaRead, ()> {
    let mut env = bridge.vm.attach_current_thread().map_err(|_| ())?;
    let key_array = match env.byte_array_from_slice(storage_key) {
        Ok(array) => array,
        Err(_) => {
            clear_exception(&mut env);
            return Err(());
        }
    };
    let output_array = match env.new_byte_array(JOURNAL_BYTES as i32) {
        Ok(array) => array,
        Err(_) => {
            clear_exception(&mut env);
            wipe_java_array(&mut env, &key_array, STORAGE_KEY_BYTES);
            return Err(());
        }
    };
    let call = env.call_method(
        bridge.host.as_obj(),
        "readForNative",
        "([B[B)I",
        &[
            JValue::Object(key_array.as_ref()),
            JValue::Object(output_array.as_ref()),
        ],
    );
    let status = match call.and_then(|value| value.i()) {
        Ok(value) => value,
        Err(_) => {
            clear_exception(&mut env);
            wipe_read_arrays(&mut env, &key_array, &output_array);
            return Err(());
        }
    };
    let mut output = Zeroizing::new([0_i8; JOURNAL_BYTES]);
    let copied = status != READ_STATUS_FOUND as jint
        || env
            .get_byte_array_region(&output_array, 0, output.as_mut())
            .is_ok();
    if !copied {
        clear_exception(&mut env);
    }
    let wiped = wipe_read_arrays(&mut env, &key_array, &output_array);
    if !copied || !wiped {
        return Err(());
    }
    match status {
        value if value == READ_STATUS_FOUND as jint => {
            let mut value = Zeroizing::new([0_u8; JOURNAL_BYTES]);
            for (index, byte) in output.iter().enumerate() {
                value[index] = *byte as u8;
            }
            Ok(JavaRead::Found(value))
        }
        value if value == READ_STATUS_MISSING as jint => Ok(JavaRead::Missing),
        value if value == READ_STATUS_CORRUPT as jint => Ok(JavaRead::Corrupt),
        value if value == READ_STATUS_UNAVAILABLE as jint => Ok(JavaRead::Unavailable),
        _ => Err(()),
    }
}

fn call_java_compare_and_write(
    bridge: &AndroidCheckpointBridge,
    storage_key: &[u8],
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> i32 {
    let Ok(mut env) = bridge.vm.attach_current_thread() else {
        return WRITE_STATUS_INDETERMINATE as i32;
    };
    let key_array = match env.byte_array_from_slice(storage_key) {
        Ok(array) => array,
        Err(_) => {
            clear_exception(&mut env);
            return WRITE_STATUS_INDETERMINATE as i32;
        }
    };
    let expected_array = match expected {
        Some(value) => match env.byte_array_from_slice(value) {
            Ok(array) => Some(array),
            Err(_) => {
                clear_exception(&mut env);
                wipe_java_array(&mut env, &key_array, STORAGE_KEY_BYTES);
                return WRITE_STATUS_INDETERMINATE as i32;
            }
        },
        None => None,
    };
    let replacement_array = match env.byte_array_from_slice(replacement) {
        Ok(array) => array,
        Err(_) => {
            clear_exception(&mut env);
            wipe_write_arrays(&mut env, &key_array, expected_array.as_ref(), None);
            return WRITE_STATUS_INDETERMINATE as i32;
        }
    };
    let null_expected = JObject::null();
    let expected_object = expected_array
        .as_ref()
        .map(|array| array.as_ref())
        .unwrap_or(&null_expected);
    let call = env.call_method(
        bridge.host.as_obj(),
        "compareAndWriteForNative",
        "([BZ[B[B)I",
        &[
            JValue::Object(key_array.as_ref()),
            JValue::Bool(jboolean::from(expected.is_some())),
            JValue::Object(expected_object),
            JValue::Object(replacement_array.as_ref()),
        ],
    );
    let status = match call.and_then(|value| value.i()) {
        Ok(value) => value,
        Err(_) => {
            clear_exception(&mut env);
            wipe_write_arrays(
                &mut env,
                &key_array,
                expected_array.as_ref(),
                Some(&replacement_array),
            );
            return WRITE_STATUS_INDETERMINATE as i32;
        }
    };
    let wiped = wipe_write_arrays(
        &mut env,
        &key_array,
        expected_array.as_ref(),
        Some(&replacement_array),
    );
    if !wiped {
        return if matches!(
            status,
            value if value == WRITE_STATUS_WRITTEN as jint
                || value == WRITE_STATUS_INDETERMINATE as jint
        ) {
            WRITE_STATUS_INDETERMINATE as i32
        } else {
            WRITE_STATUS_UNAVAILABLE as i32
        };
    }
    match status {
        value if value == WRITE_STATUS_WRITTEN as jint => WRITE_STATUS_WRITTEN as i32,
        value if value == WRITE_STATUS_CONFLICT as jint => WRITE_STATUS_CONFLICT as i32,
        value if value == WRITE_STATUS_INDETERMINATE as jint => WRITE_STATUS_INDETERMINATE as i32,
        value if value == WRITE_STATUS_UNAVAILABLE as jint => WRITE_STATUS_UNAVAILABLE as i32,
        _ => WRITE_STATUS_UNAVAILABLE as i32,
    }
}

fn wipe_read_arrays(env: &mut JNIEnv, key: &JByteArray, output: &JByteArray) -> bool {
    let key_wiped = wipe_java_array(env, key, STORAGE_KEY_BYTES);
    let output_wiped = wipe_java_array(env, output, JOURNAL_BYTES);
    key_wiped && output_wiped
}

fn wipe_write_arrays(
    env: &mut JNIEnv,
    key: &JByteArray,
    expected: Option<&JByteArray>,
    replacement: Option<&JByteArray>,
) -> bool {
    let key_wiped = wipe_java_array(env, key, STORAGE_KEY_BYTES);
    let expected_wiped = expected
        .map(|array| wipe_java_array(env, array, JOURNAL_BYTES))
        .unwrap_or(true);
    let replacement_wiped = replacement
        .map(|array| wipe_java_array(env, array, JOURNAL_BYTES))
        .unwrap_or(true);
    key_wiped && expected_wiped && replacement_wiped
}

fn wipe_java_array(env: &mut JNIEnv, array: &JByteArray, length: usize) -> bool {
    let zeros = Zeroizing::new(vec![0_i8; length]);
    let wiped = env
        .set_byte_array_region(array, 0, zeros.as_slice())
        .is_ok();
    if !wiped {
        clear_exception(env);
    }
    wiped
}

fn clear_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn size_u32<T>() -> NativeResult<u32> {
    u32::try_from(std::mem::size_of::<T>()).map_err(|_| NativeError::InvalidLength)
}
