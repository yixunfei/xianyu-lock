use crate::error::{NativeError, NativeResult};
use crate::secure_memory::{MemoryProtection, SecureRegion};
use cipher_vault_secure_comm_core::secure_communication::IdentityRecoveryKey;

const HEX: &[u8; 16] = b"0123456789abcdef";

fn locked(length: usize) -> NativeResult<SecureRegion> {
    let region = SecureRegion::allocate(length)?;
    if region.protection() != MemoryProtection::Locked {
        return Err(NativeError::Unavailable);
    }
    Ok(region)
}

pub(super) fn generate() -> NativeResult<u64> {
    let mut text = locked(64)?;
    text.with_initialized_mut(64, |text| {
        getrandom::getrandom(&mut text[..32]).map_err(|_| NativeError::CryptoFailure)?;
        if text[..32].iter().all(|byte| *byte == 0) {
            return Err(NativeError::CryptoFailure);
        }
        for index in (0..32).rev() {
            let value = text[index];
            text[index * 2] = HEX[(value >> 4) as usize];
            text[index * 2 + 1] = HEX[(value & 15) as usize];
        }
        Ok(())
    })?;
    let (mut handle, mut protection) = (0, 0);
    text.with_bytes(|text| {
        crate::protected_secret::create_credential_utf8(
            text.as_ptr(),
            text.len(),
            text.len(),
            &mut handle,
            &mut protection,
        )
    })?;
    if protection != MemoryProtection::Locked as u8 {
        let _ = crate::protected_secret::destroy(handle);
        return Err(NativeError::Unavailable);
    }
    Ok(handle)
}

pub(super) fn with_raw_key<T>(
    handle: u64,
    callback: impl FnOnce(&[u8]) -> NativeResult<T>,
) -> NativeResult<T> {
    let (mut kind, mut length, mut utf16, mut scalars, mut protection) = (0, 0, 0, 0, 0);
    crate::protected_secret::metadata(
        handle,
        &mut kind,
        &mut length,
        &mut utf16,
        &mut scalars,
        &mut protection,
    )?;
    if protection != MemoryProtection::Locked as u8 {
        return Err(NativeError::Unavailable);
    }
    crate::protected_secret::with_credential_bytes(handle, |text| {
        if text.len() != 64 {
            return Err(NativeError::InvalidLength);
        }
        let mut raw = locked(32)?;
        raw.with_initialized_mut(32, |raw| {
            for (index, pair) in text.chunks_exact(2).enumerate() {
                raw[index] = (hex(pair[0])? << 4) | hex(pair[1])?;
            }
            if raw.iter().all(|byte| *byte == 0) {
                return Err(NativeError::InvalidParameter);
            }
            Ok(())
        })?;
        raw.with_bytes(callback)
    })
}

pub(super) fn with_recovery_key<T>(
    handle: u64,
    callback: impl FnOnce(&IdentityRecoveryKey) -> NativeResult<T>,
) -> NativeResult<T> {
    with_raw_key(handle, |bytes| {
        let key = IdentityRecoveryKey::from_bytes(
            bytes.try_into().map_err(|_| NativeError::InvalidLength)?,
        )
        .map_err(|_| NativeError::InvalidParameter)?;
        callback(&key)
    })
}

fn hex(byte: u8) -> NativeResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(NativeError::InvalidParameter),
    }
}
