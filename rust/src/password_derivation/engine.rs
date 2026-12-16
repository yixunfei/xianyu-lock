use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::config::{Config, DOMAIN, decode_salt};
use crate::aead::{self, AeadAlgorithm, AeadRequest};
use crate::error::{NativeError, NativeResult};
use crate::password_kdf::{SecureArgon2idParams, derive_argon2id_secure};
use crate::protected_secret;
use crate::secure_memory::SecureRegion;

pub(super) fn derive_root(
    config: &Config,
    short: u64,
    master: u64,
    factor: u64,
) -> NativeResult<SecureRegion> {
    if short == 0 || config.use_master != (master != 0) || config.use_biometric != (factor != 0) {
        return Err(NativeError::InvalidParameter);
    }
    // Snapshot one handle at a time: aliasing handles must never deadlock.
    let short = snapshot(short, 1, 16384)?;
    let master = if master == 0 {
        None
    } else {
        Some(snapshot(master, 1, 16384)?)
    };
    let factor = if factor == 0 {
        None
    } else {
        Some(snapshot(factor, 43, 43)?)
    };
    if let Some(value) = &factor {
        value.with_bytes(validate_random_secret)?;
    }
    let length = DOMAIN.len()
        + 12
        + short.len()
        + master.as_ref().map_or(0, SecureRegion::len)
        + factor.as_ref().map_or(0, SecureRegion::len);
    let mut composite = SecureRegion::allocate(length)?;
    composite.with_initialized_mut(length, |out| {
        out[..DOMAIN.len()].copy_from_slice(DOMAIN);
        let mut offset = DOMAIN.len();
        for value in [Some(&short), master.as_ref(), factor.as_ref()] {
            let size = value.map_or(0, SecureRegion::len);
            out[offset..offset + 4].copy_from_slice(&(size as u32).to_be_bytes());
            offset += 4;
            if let Some(region) = value {
                region.with_bytes(|bytes| out[offset..offset + size].copy_from_slice(bytes));
            }
            offset += size;
        }
        Ok(())
    })?;
    let salt = decode_salt(&config.salt)?;
    let mut root = SecureRegion::allocate(32)?;
    composite.with_bytes(|bytes| {
        derive_argon2id_secure(
            bytes,
            &salt,
            SecureArgon2idParams {
                memory_kib: config.kdf.memory_kib,
                iterations: config.kdf.iterations,
                parallelism: config.kdf.parallelism,
                output_len: 32,
            },
            &mut root,
        )
    })?;
    Ok(root)
}

pub(super) fn snapshot(handle: u64, min: usize, max: usize) -> NativeResult<SecureRegion> {
    protected_secret::with_credential_bytes(handle, |bytes| {
        if !(min..=max).contains(&bytes.len()) {
            return Err(NativeError::InvalidLength);
        }
        let mut region = SecureRegion::allocate(bytes.len())?;
        region.replace(bytes)?;
        Ok(region)
    })
}

pub(super) fn validate_random_secret(bytes: &[u8]) -> NativeResult {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(bytes)
            .map_err(|_| NativeError::InvalidParameter)?,
    );
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&decoded));
    if decoded.len() != 32 || encoded.as_bytes() != bytes {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

pub(super) fn expand(key: &[u8], info: &[u8], size: usize) -> NativeResult<SecureRegion> {
    let mut region = SecureRegion::allocate(size)?;
    region.with_initialized_mut(size, |out| {
        Hkdf::<Sha256>::new(Some(DOMAIN), key)
            .expand(info, out)
            .map_err(|_| NativeError::InvalidLength)
    })?;
    Ok(region)
}

pub(super) fn item_seed(
    root: &SecureRegion,
    config: &Config,
    index: u32,
) -> NativeResult<SecureRegion> {
    let context = config.context(index)?;
    let digest = Sha256::digest(&context);
    let mut state = SecureRegion::allocate(32)?;
    state.replace(&digest)?;
    // The mandatory layer precedes the entire selected cascade. Each stage
    // encrypts precisely one protocol message per key; repeated identical
    // contexts encrypt identical plaintext, never a new caller-supplied message.
    for (position, id) in std::iter::once(0)
        .chain(config.stages.iter().copied())
        .enumerate()
    {
        let algorithm = AeadAlgorithm::try_from(id)?;
        let mut info = context.clone();
        info.extend_from_slice(b"/stage-key-nonce/");
        info.extend_from_slice(&(position as u32).to_be_bytes());
        info.extend_from_slice(&id.to_be_bytes());
        let material = root.with_bytes(|key| expand(key, &info, 56))?;
        state = material.with_bytes(|key_nonce| {
            state.with_bytes(|message| {
                encrypt(
                    algorithm,
                    &key_nonce[..algorithm.key_bytes()],
                    &key_nonce[32..32 + algorithm.nonce_bytes()],
                    &context,
                    message,
                )
            })
        })?;
    }
    let mut info = context;
    info.extend_from_slice(b"/password-output/");
    state.with_bytes(|key| expand(key, &info, 32))
}

pub(super) fn encrypt(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
) -> NativeResult<SecureRegion> {
    let mut output = SecureRegion::allocate(input.len() + aead::TAG_BYTES)?;
    output.with_initialized_mut(input.len() + aead::TAG_BYTES, |out| {
        let mut written = 0;
        aead::process(AeadRequest {
            algorithm_id: algorithm as u32,
            encrypt: true,
            key: key.as_ptr(),
            key_len: key.len(),
            nonce: nonce.as_ptr(),
            nonce_len: nonce.len(),
            associated_data: aad.as_ptr(),
            associated_data_len: aad.len(),
            input: input.as_ptr(),
            input_len: input.len(),
            output: out.as_mut_ptr(),
            output_capacity: out.len(),
            output_len: &mut written,
        })
    })?;
    Ok(output)
}
