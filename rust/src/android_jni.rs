use std::panic::{AssertUnwindSafe, catch_unwind};

use jni::JNIEnv;
use jni::objects::{JByteArray, JCharArray, JClass, ReleaseMode};
use jni::sys::{jbyteArray, jint, jlongArray};

use crate::error::{NativeError, NativeResult};
use crate::protected_secret;

const CREATE_RESULT_LENGTH: i32 = 3;
const EDIT_RESULT_LENGTH: i32 = 4;
const METADATA_RESULT_LENGTH: i32 = 5;

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeCreateCredential(
    mut env: JNIEnv,
    _class: JClass,
    input: JCharArray,
    max_utf8_bytes: jint,
) -> jlongArray {
    let Ok(result_array) = env.new_long_array(CREATE_RESULT_LENGTH) else {
        return std::ptr::null_mut();
    };
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0, 0];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        create_credential(&mut env, &input, max_utf8_bytes, &mut result)
    }));
    if let Ok(Err(error)) = outcome {
        result[0] = i64::from(error.code());
    }
    if env
        .set_long_array_region(&result_array, 0, &result)
        .is_err()
    {
        destroy_created_handle(result[1]);
        return std::ptr::null_mut();
    }
    result_array.into_raw()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeCreateCredentialUtf8(
    mut env: JNIEnv,
    _class: JClass,
    input: JByteArray,
    max_utf8_bytes: jint,
) -> jlongArray {
    let Ok(result_array) = env.new_long_array(CREATE_RESULT_LENGTH) else {
        return std::ptr::null_mut();
    };
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0, 0];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        create_credential_utf8(&mut env, &input, max_utf8_bytes, &mut result)
    }));
    if let Ok(Err(error)) = outcome {
        result[0] = i64::from(error.code());
    }
    if env
        .set_long_array_region(&result_array, 0, &result)
        .is_err()
    {
        destroy_created_handle(result[1]);
        return std::ptr::null_mut();
    }
    result_array.into_raw()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeDestroyProtectedSecret(
    _env: JNIEnv,
    _class: JClass,
    handle: i64,
) -> jint {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        u64::try_from(handle)
            .map_err(|_| NativeError::InvalidHandle)
            .and_then(protected_secret::destroy)
    }));
    match outcome {
        Ok(Ok(())) => NativeError::Ok.code(),
        Ok(Err(error)) => error.code(),
        Err(_) => NativeError::InternalPanic.code(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeCompactCredential(
    _env: JNIEnv,
    _class: JClass,
    handle: i64,
) -> jint {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        u64::try_from(handle)
            .map_err(|_| NativeError::InvalidHandle)
            .and_then(protected_secret::compact_credential)
    }));
    match outcome {
        Ok(Ok(())) => NativeError::Ok.code(),
        Ok(Err(error)) => error.code(),
        Err(_) => NativeError::InternalPanic.code(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeEditCredentialScalarRange(
    mut env: JNIEnv,
    _class: JClass,
    handle: i64,
    start: jint,
    end: jint,
    replacement: JCharArray,
) -> jlongArray {
    let Ok(result_array) = env.new_long_array(EDIT_RESULT_LENGTH) else {
        return std::ptr::null_mut();
    };
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0, 0, 0];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        edit_credential(&mut env, handle, start, end, &replacement, &mut result)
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

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeCopyCredentialUtf16(
    mut env: JNIEnv,
    _class: JClass,
    handle: i64,
) -> jni::sys::jcharArray {
    let outcome = catch_unwind(AssertUnwindSafe(|| copy_credential_utf16(&mut env, handle)));
    match outcome {
        Ok(Ok(array)) => array.into_raw(),
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeCopyCredentialUtf8(
    mut env: JNIEnv,
    _class: JClass,
    handle: i64,
) -> jbyteArray {
    let outcome = catch_unwind(AssertUnwindSafe(|| copy_credential_utf8(&mut env, handle)));
    match outcome {
        Ok(Ok(array)) => array.into_raw(),
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_vocabulary_cipher_1vault_1toolbox_SecureSecretNative_nativeCredentialMetadata(
    env: JNIEnv,
    _class: JClass,
    handle: i64,
) -> jlongArray {
    let Ok(result_array) = env.new_long_array(METADATA_RESULT_LENGTH) else {
        return std::ptr::null_mut();
    };
    let mut result = [i64::from(NativeError::InternalPanic.code()), 0, 0, 0, 0];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        credential_metadata(handle, &mut result)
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

fn create_credential(
    env: &mut JNIEnv,
    input: &JCharArray,
    max_utf8_bytes: jint,
    result: &mut [i64; CREATE_RESULT_LENGTH as usize],
) -> NativeResult {
    let max_utf8_bytes = usize::try_from(max_utf8_bytes).map_err(|_| NativeError::InvalidLength)?;
    // SAFETY: `input` is a live Java char array for this native call. CopyBack
    // ensures the zeroed elements overwrite the Java array before release.
    let mut elements = unsafe { env.get_array_elements(input, ReleaseMode::CopyBack) }
        .map_err(|_| NativeError::CryptoFailure)?;
    let mut handle = 0_u64;
    let mut protection = 0_u8;
    let operation = protected_secret::create_credential_utf16(
        elements.as_ptr(),
        elements.len(),
        max_utf8_bytes,
        &mut handle,
        &mut protection,
    );
    elements.fill(0);
    drop(elements);
    operation?;
    result[0] = i64::from(NativeError::Ok.code());
    result[1] = match i64::try_from(handle) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = protected_secret::destroy(handle);
            return Err(NativeError::InvalidHandle);
        }
    };
    result[2] = i64::from(protection);
    Ok(())
}

fn create_credential_utf8(
    env: &mut JNIEnv,
    input: &JByteArray,
    max_utf8_bytes: jint,
    result: &mut [i64; CREATE_RESULT_LENGTH as usize],
) -> NativeResult {
    let max_utf8_bytes = usize::try_from(max_utf8_bytes).map_err(|_| NativeError::InvalidLength)?;
    // SAFETY: `input` is a live Java byte array. CopyBack propagates the
    // zeroization to the caller-owned plaintext buffer before release.
    let mut elements = unsafe { env.get_array_elements(input, ReleaseMode::CopyBack) }
        .map_err(|_| NativeError::CryptoFailure)?;
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(elements.as_mut_ptr().cast::<u8>(), elements.len())
    };
    let mut handle = 0_u64;
    let mut protection = 0_u8;
    let operation = protected_secret::create_credential_utf8(
        bytes.as_ptr(),
        bytes.len(),
        max_utf8_bytes,
        &mut handle,
        &mut protection,
    );
    bytes.fill(0);
    drop(elements);
    operation?;
    result[0] = i64::from(NativeError::Ok.code());
    result[1] = i64::try_from(handle).map_err(|_| {
        let _ = protected_secret::destroy(handle);
        NativeError::InvalidHandle
    })?;
    result[2] = i64::from(protection);
    Ok(())
}

fn edit_credential(
    env: &mut JNIEnv,
    handle: i64,
    start: jint,
    end: jint,
    replacement: &JCharArray,
    result: &mut [i64; EDIT_RESULT_LENGTH as usize],
) -> NativeResult {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    let start = usize::try_from(start).map_err(|_| NativeError::InvalidLength)?;
    let end = usize::try_from(end).map_err(|_| NativeError::InvalidLength)?;
    // SAFETY: `replacement` remains a live Java char array for this call.
    // CopyBack propagates the zeroization to the caller-owned array.
    let mut elements = unsafe { env.get_array_elements(replacement, ReleaseMode::CopyBack) }
        .map_err(|_| NativeError::CryptoFailure)?;
    let operation = protected_secret::edit_credential_scalar_range(
        handle,
        start,
        end,
        elements.as_ptr(),
        elements.len(),
    );
    elements.fill(0);
    drop(elements);
    let edited = operation?;
    result[0] = i64::from(NativeError::Ok.code());
    result[1] = i64::try_from(edited.utf16_len).map_err(|_| NativeError::InvalidLength)?;
    result[2] = i64::try_from(edited.scalar_len).map_err(|_| NativeError::InvalidLength)?;
    result[3] =
        i64::try_from(edited.cursor_scalar_offset).map_err(|_| NativeError::InvalidLength)?;
    Ok(())
}

fn copy_credential_utf16<'local>(
    env: &mut JNIEnv<'local>,
    handle: i64,
) -> NativeResult<JCharArray<'local>> {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    let length = protected_secret::credential_utf16_len(handle)?;
    let length = i32::try_from(length).map_err(|_| NativeError::InvalidLength)?;
    let output = env
        .new_char_array(length)
        .map_err(|_| NativeError::CryptoFailure)?;
    // SAFETY: output is a newly allocated live Java char array.
    let mut elements = unsafe { env.get_array_elements(&output, ReleaseMode::CopyBack) }
        .map_err(|_| NativeError::CryptoFailure)?;
    if let Err(error) = protected_secret::write_credential_utf16(handle, &mut elements) {
        elements.fill(0);
        drop(elements);
        return Err(error);
    }
    if elements.is_copy() {
        if elements.commit().is_err() {
            elements.fill(0);
            elements.discard();
            return Err(NativeError::CryptoFailure);
        }
        elements.fill(0);
        elements.discard();
    }
    drop(elements);
    Ok(output)
}

fn copy_credential_utf8<'local>(
    env: &mut JNIEnv<'local>,
    handle: i64,
) -> NativeResult<JByteArray<'local>> {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    let length = protected_secret::credential_utf8_len(handle)?;
    let length = i32::try_from(length).map_err(|_| NativeError::InvalidLength)?;
    let output = env
        .new_byte_array(length)
        .map_err(|_| NativeError::CryptoFailure)?;
    // SAFETY: `output` is a newly allocated live Java byte array.
    let mut elements = unsafe { env.get_array_elements(&output, ReleaseMode::CopyBack) }
        .map_err(|_| NativeError::CryptoFailure)?;
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(elements.as_mut_ptr().cast::<u8>(), elements.len())
    };
    if let Err(error) = protected_secret::write_credential_utf8(handle, bytes) {
        bytes.fill(0);
        drop(elements);
        return Err(error);
    }
    if elements.is_copy() {
        if elements.commit().is_err() {
            bytes.fill(0);
            elements.discard();
            return Err(NativeError::CryptoFailure);
        }
        bytes.fill(0);
        elements.discard();
    }
    drop(elements);
    Ok(output)
}

fn credential_metadata(
    handle: i64,
    result: &mut [i64; METADATA_RESULT_LENGTH as usize],
) -> NativeResult {
    let handle = u64::try_from(handle).map_err(|_| NativeError::InvalidHandle)?;
    let mut kind = 0_u8;
    let mut utf8_len = 0_usize;
    let mut utf16_len = 0_usize;
    let mut scalar_len = 0_usize;
    let mut protection = 0_u8;
    protected_secret::metadata(
        handle,
        &mut kind,
        &mut utf8_len,
        &mut utf16_len,
        &mut scalar_len,
        &mut protection,
    )?;
    if kind != 1 {
        return Err(NativeError::InvalidHandle);
    }
    result[0] = i64::from(NativeError::Ok.code());
    result[1] = i64::try_from(utf8_len).map_err(|_| NativeError::InvalidLength)?;
    result[2] = i64::try_from(utf16_len).map_err(|_| NativeError::InvalidLength)?;
    result[3] = i64::try_from(scalar_len).map_err(|_| NativeError::InvalidLength)?;
    result[4] = i64::from(protection);
    Ok(())
}

fn destroy_created_handle(handle: i64) {
    if let Ok(handle) = u64::try_from(handle) {
        let _ = protected_secret::destroy(handle);
    }
}
