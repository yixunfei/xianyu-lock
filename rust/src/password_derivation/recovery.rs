use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{config::decode_salt, engine};
use crate::aead::{self, AeadAlgorithm, AeadRequest};
use crate::error::{NativeError, NativeResult};
use crate::secure_memory::SecureRegion;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope {
    version: u32,
    profile_salt: String,
    nonce: String,
    ciphertext: String,
}

pub(super) fn random_secret() -> NativeResult<SecureRegion> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *bytes).map_err(|_| NativeError::CryptoFailure)?;
    let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes));
    let mut region = SecureRegion::allocate(43)?;
    region.replace(text.as_bytes())?;
    Ok(region)
}

pub(super) fn export(factor: u64, profile_salt: &str) -> NativeResult<(Vec<u8>, SecureRegion)> {
    decode_salt(profile_salt)?;
    let secret = engine::snapshot(factor, 43, 43)?;
    secret.with_bytes(engine::validate_random_secret)?;
    // Recovery keys are generated 256-bit values, never user-selected short
    // passwords. No password stretching is necessary for this independent key.
    let recovery = random_secret()?;
    let key = recovery.with_bytes(|text| recovery_key(text, profile_salt))?;
    let mut nonce = [0; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| NativeError::CryptoFailure)?;
    let aad = associated_data(profile_salt);
    let sealed = key.with_bytes(|key| {
        secret
            .with_bytes(|plain| engine::encrypt(AeadAlgorithm::Aes256Gcm, key, &nonce, &aad, plain))
    })?;
    let envelope = Envelope {
        version: 1,
        profile_salt: profile_salt.to_owned(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext: sealed.with_bytes(|bytes| URL_SAFE_NO_PAD.encode(bytes)),
    };
    let bytes = serde_json::to_vec(&envelope).map_err(|_| NativeError::CryptoFailure)?;
    Ok((bytes, recovery))
}

pub(super) fn restore(
    recovery: u64,
    profile_salt: &str,
    bytes: &[u8],
) -> NativeResult<SecureRegion> {
    decode_salt(profile_salt)?;
    if bytes.len() > 1024 {
        return Err(NativeError::InvalidLength);
    }
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| NativeError::InvalidParameter)?;
    if envelope.version != 1 || envelope.profile_salt != profile_salt {
        return Err(NativeError::AuthenticationFailed);
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(&envelope.nonce)
        .map_err(|_| NativeError::InvalidParameter)?;
    let encrypted = URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext)
        .map_err(|_| NativeError::InvalidParameter)?;
    if nonce.len() != 12 || encrypted.len() != 59 {
        return Err(NativeError::InvalidLength);
    }
    let key = crate::protected_secret::with_credential_bytes(recovery, |text| {
        recovery_key(text, profile_salt)
    })?;
    let aad = associated_data(profile_salt);
    let mut plain = SecureRegion::allocate(43)?;
    key.with_bytes(|key| {
        plain.with_initialized_mut(43, |out| {
            let mut written = 0;
            aead::process(AeadRequest {
                algorithm_id: 0,
                encrypt: false,
                key: key.as_ptr(),
                key_len: key.len(),
                nonce: nonce.as_ptr(),
                nonce_len: nonce.len(),
                associated_data: aad.as_ptr(),
                associated_data_len: aad.len(),
                input: encrypted.as_ptr(),
                input_len: encrypted.len(),
                output: out.as_mut_ptr(),
                output_capacity: out.len(),
                output_len: &mut written,
            })
        })
    })?;
    plain.with_bytes(engine::validate_random_secret)?;
    Ok(plain)
}

fn recovery_key(text: &[u8], profile_salt: &str) -> NativeResult<SecureRegion> {
    engine::validate_random_secret(text)?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| NativeError::InvalidParameter)?,
    );
    engine::expand(&decoded, &associated_data(profile_salt), 32)
}

fn associated_data(profile_salt: &str) -> Vec<u8> {
    let mut aad = b"cipher-vault/password-derivation/recovery/v1\0".to_vec();
    aad.extend_from_slice(profile_salt.as_bytes());
    aad
}
