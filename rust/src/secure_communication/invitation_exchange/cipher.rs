use crate::error::{NativeError, NativeResult};
use crate::secure_memory::{MemoryProtection, SecureRegion};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CVTINVX1";
const DOMAIN: &[u8] = b"cvt/communication/invitation-exchange/v1";
const HEX: &[u8; 16] = b"0123456789abcdef";
pub(super) const HEADER: usize = 48;
pub(super) const MAX_BYTES: usize = super::super::limits::MAX_INVITATION_BYTES + HEADER + 16;

fn locked_region(length: usize) -> NativeResult<SecureRegion> {
    let region = SecureRegion::allocate(length)?;
    if region.protection() != MemoryProtection::Locked {
        return Err(NativeError::Unavailable);
    }
    Ok(region)
}

/// Every export generates a fresh 256-bit key. The public ABI cannot seal
/// using a user-selected password, so HKDF is never a password-KDF substitute.
pub(super) fn generate_key() -> NativeResult<u64> {
    let mut text = locked_region(64)?;
    text.with_initialized_mut(64, |text| {
        getrandom::getrandom(&mut text[..32]).map_err(|_| NativeError::CryptoFailure)?;
        for index in (0..32).rev() {
            let byte = text[index];
            text[index * 2] = HEX[(byte >> 4) as usize];
            text[index * 2 + 1] = HEX[(byte & 15) as usize];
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

fn with_key<T>(
    handle: u64,
    salt: &[u8],
    f: impl FnOnce(&[u8]) -> NativeResult<T>,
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
        let mut raw = locked_region(32)?;
        raw.with_initialized_mut(32, |raw| {
            for (index, pair) in text.chunks_exact(2).enumerate() {
                raw[index] = (hex(pair[0])? << 4) | hex(pair[1])?;
            }
            Ok(())
        })?;
        let mut key = locked_region(32)?;
        raw.with_bytes(|raw| {
            key.with_initialized_mut(32, |key| {
                Hkdf::<Sha256>::new(Some(salt), raw)
                    .expand(DOMAIN, key)
                    .map_err(|_| NativeError::CryptoFailure)
            })
        })?;
        key.with_bytes(f)
    })
}

fn hex(byte: u8) -> NativeResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(NativeError::InvalidParameter),
    }
}

pub(super) fn seal(encoded: &[u8], exchange_key: u64) -> NativeResult<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > super::super::limits::MAX_INVITATION_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    getrandom::getrandom(&mut header[8..]).map_err(|_| NativeError::CryptoFailure)?;
    let sealed = with_key(exchange_key, &header[8..24], |key| {
        XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| NativeError::CryptoFailure)?
            .encrypt(
                XNonce::from_slice(&header[24..]),
                Payload {
                    msg: encoded,
                    aad: &header,
                },
            )
            .map_err(|_| NativeError::CryptoFailure)
    })?;
    let mut output = header.to_vec();
    output.extend_from_slice(&sealed);
    Ok(output)
}

pub(super) fn open(bytes: &[u8], exchange_key: u64) -> NativeResult<Zeroizing<Vec<u8>>> {
    if bytes.len() <= HEADER + 16 || bytes.len() > MAX_BYTES || &bytes[..8] != MAGIC {
        return Err(NativeError::InvalidLength);
    }
    with_key(exchange_key, &bytes[8..24], |key| {
        XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| NativeError::CryptoFailure)?
            .decrypt(
                XNonce::from_slice(&bytes[24..HEADER]),
                Payload {
                    msg: &bytes[HEADER..],
                    aad: &bytes[..HEADER],
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| NativeError::AuthenticationFailed)
    })
}
