//! Native-platform-only boundary. Signature material never enters Dart.
use super::{config::decode_salt, engine};
use crate::{
    aead::{self, AeadAlgorithm, AeadRequest},
    error::{NativeError, NativeResult},
    ffi_support::catch_result,
    protected_secret,
    secure_memory::SecureRegion,
};

const SEALED_BYTES: usize = 12 + 43 + 16;

fn key_and_aad(signature: &[u8], salt: &str) -> NativeResult<(SecureRegion, Vec<u8>)> {
    if signature.len() != 256 {
        return Err(NativeError::InvalidLength);
    }
    decode_salt(salt)?;
    let mut aad = b"cipher-vault/password-derivation/windows-hello/v1\0".to_vec();
    aad.extend_from_slice(salt.as_bytes());
    Ok((engine::expand(signature, &aad, 32)?, aad))
}

fn seal(factor: u64, signature: &[u8], salt: &str) -> NativeResult<Vec<u8>> {
    let (key, aad) = key_and_aad(signature, salt)?;
    let secret = engine::snapshot(factor, 43, 43)?;
    secret.with_bytes(engine::validate_random_secret)?;
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| NativeError::CryptoFailure)?;
    let ciphertext = key.with_bytes(|key| {
        secret
            .with_bytes(|plain| engine::encrypt(AeadAlgorithm::Aes256Gcm, key, &nonce, &aad, plain))
    })?;
    let mut result = nonce.to_vec();
    ciphertext.with_bytes(|bytes| result.extend_from_slice(bytes));
    Ok(result)
}

fn open(signature: &[u8], salt: &str, sealed: &[u8]) -> NativeResult<SecureRegion> {
    if sealed.len() != SEALED_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let (key, aad) = key_and_aad(signature, salt)?;
    let mut output = SecureRegion::allocate(43)?;
    key.with_bytes(|key| {
        output.with_initialized_mut(43, |out| {
            let mut written = 0;
            aead::process(AeadRequest {
                algorithm_id: 0,
                encrypt: false,
                key: key.as_ptr(),
                key_len: key.len(),
                nonce: sealed.as_ptr(),
                nonce_len: 12,
                associated_data: aad.as_ptr(),
                associated_data_len: aad.len(),
                input: sealed[12..].as_ptr(),
                input_len: sealed.len() - 12,
                output: out.as_mut_ptr(),
                output_capacity: out.len(),
                output_len: &mut written,
            })
        })
    })?;
    output.with_bytes(engine::validate_random_secret)?;
    Ok(output)
}

// Callers provide disjoint, live native buffers; no Dart binding is declared.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_device_seal(
    factor: u64,
    signature: *const u8,
    signature_len: usize,
    salt: *const u8,
    salt_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    catch_result(|| {
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        if output_len != SEALED_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let (signature, salt) = inputs(signature, signature_len, salt, salt_len)?;
        let sealed = seal(factor, signature, salt)?;
        unsafe {
            std::ptr::copy_nonoverlapping(sealed.as_ptr(), output, sealed.len());
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_device_open(
    signature: *const u8,
    signature_len: usize,
    salt: *const u8,
    salt_len: usize,
    sealed: *const u8,
    sealed_len: usize,
    output: *mut u64,
) -> i32 {
    catch_result(|| {
        if output.is_null() || sealed.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe {
            output.write(0);
        }
        if sealed_len != SEALED_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let (signature, salt) = inputs(signature, signature_len, salt, salt_len)?;
        let sealed = unsafe { std::slice::from_raw_parts(sealed, sealed_len) };
        let secret = open(signature, salt, sealed)?;
        let handle = protected_secret::insert_credential_region(secret)?.0;
        unsafe {
            output.write(handle);
        }
        Ok(())
    })
}

fn inputs<'a>(
    signature: *const u8,
    signature_len: usize,
    salt: *const u8,
    salt_len: usize,
) -> NativeResult<(&'a [u8], &'a str)> {
    if signature.is_null() || salt.is_null() {
        return Err(NativeError::NullPointer);
    }
    if signature_len != 256 || salt_len != 43 {
        return Err(NativeError::InvalidLength);
    }
    let signature = unsafe { std::slice::from_raw_parts(signature, signature_len) };
    let salt = unsafe { std::slice::from_raw_parts(salt, salt_len) };
    let salt = std::str::from_utf8(salt).map_err(|_| NativeError::InvalidParameter)?;
    Ok((signature, salt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    #[test]
    fn device_wrapping_requires_same_signature_and_profile() {
        crate::secure_memory::set_unlocked_session_consent(true);
        let factor = super::super::recovery::random_secret().unwrap();
        let handle = protected_secret::insert_credential_region(factor)
            .unwrap()
            .0;
        let salt = URL_SAFE_NO_PAD.encode([11; 32]);
        let sealed = seal(handle, &[55; 256], &salt).unwrap();
        let restored = open(&[55; 256], &salt, &sealed).unwrap();
        protected_secret::with_credential_bytes(handle, |expected| {
            restored.with_bytes(|actual| assert_eq!(expected, actual));
            Ok(())
        })
        .unwrap();
        assert!(open(&[54; 256], &salt, &sealed).is_err());
        assert!(open(&[55; 256], &URL_SAFE_NO_PAD.encode([12; 32]), &sealed).is_err());
        protected_secret::destroy(handle).unwrap();
    }
}
