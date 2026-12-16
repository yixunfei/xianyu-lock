use zeroize::Zeroizing;

use crate::aead::{self, AeadAlgorithm};
use crate::error::{NativeError, NativeResult};
use crate::{password_kdf, random};

use super::key::AsymmetricAlgorithm;

pub(super) const PEM_LABEL: &str = "CIPHER VAULT ENCRYPTED PRIVATE KEY";

const MAGIC: &[u8; 8] = b"CVKEYE01";
const HEADER_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const ARGON2_VERSION: u8 = 0x13;
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 1;
const MAX_PRIVATE_DER_BYTES: usize = 64 * 1024;
const NORMALIZATION_RAW_ID: u8 = 0;
const NORMALIZATION_NFC_ID: u8 = 1;

pub(super) fn encrypt(
    algorithm: AsymmetricAlgorithm,
    private_der: &[u8],
    passphrase: &[u8],
) -> NativeResult<Vec<u8>> {
    if passphrase.is_empty()
        || passphrase.len() > 64 * 1024
        || private_der.is_empty()
        || private_der.len() > MAX_PRIVATE_DER_BYTES
    {
        return Err(NativeError::InvalidParameter);
    }
    let cipher_len = private_der
        .len()
        .checked_add(TAG_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    let cipher_len_u32 = u32::try_from(cipher_len).map_err(|_| NativeError::InvalidLength)?;
    let mut salt = Zeroizing::new([0_u8; SALT_BYTES]);
    let mut nonce = Zeroizing::new([0_u8; NONCE_BYTES]);
    random::fill_slice(salt.as_mut())?;
    random::fill_slice(nonce.as_mut())?;
    let mut key = Zeroizing::new([0_u8; 32]);
    password_kdf::derive_argon2id_slices(
        passphrase,
        salt.as_ref(),
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        key.as_mut(),
    )?;
    let aad = Zeroizing::new(build_aad(
        algorithm,
        cipher_len_u32,
        &salt,
        &nonce,
        NORMALIZATION_NFC_ID,
    ));
    let cipher = aead::process_slices(
        AeadAlgorithm::XChaCha20Poly1305,
        true,
        key.as_ref(),
        nonce.as_ref(),
        &aad,
        private_der,
    )?;
    let mut envelope = Vec::with_capacity(aad.len() + cipher.len());
    envelope.extend_from_slice(&aad);
    envelope.extend_from_slice(&cipher);
    Ok(envelope)
}

pub(super) fn decrypt(
    envelope: &[u8],
    passphrase: &[u8],
) -> NativeResult<(AsymmetricAlgorithm, Zeroizing<Vec<u8>>)> {
    if passphrase.is_empty() || passphrase.len() > 64 * 1024 {
        return Err(NativeError::InvalidParameter);
    }
    let aad_len = HEADER_BYTES + SALT_BYTES + NONCE_BYTES;
    if envelope.len() < aad_len + TAG_BYTES
        || envelope.len() > aad_len + MAX_PRIVATE_DER_BYTES + TAG_BYTES
    {
        return Err(NativeError::InvalidParameter);
    }
    let header = envelope
        .get(..HEADER_BYTES)
        .ok_or(NativeError::InvalidParameter)?;
    if header.get(..MAGIC.len()) != Some(MAGIC.as_slice())
        || header[9] != ARGON2_VERSION
        || header[11] != 0
        || read_u32(header, 12)? != ARGON2_MEMORY_KIB
        || read_u32(header, 16)? != ARGON2_ITERATIONS
        || read_u32(header, 20)? != ARGON2_PARALLELISM
        || read_u16(header, 24)? != SALT_BYTES as u16
        || read_u16(header, 26)? != NONCE_BYTES as u16
    {
        return Err(NativeError::InvalidParameter);
    }
    let normalization = match header[10] {
        NORMALIZATION_RAW_ID => password_kdf::PasswordNormalization::Raw,
        NORMALIZATION_NFC_ID => password_kdf::PasswordNormalization::Nfc,
        _ => return Err(NativeError::InvalidParameter),
    };
    let algorithm = AsymmetricAlgorithm::try_from(u32::from(header[8]))?;
    let cipher_len =
        usize::try_from(read_u32(header, 28)?).map_err(|_| NativeError::InvalidParameter)?;
    if cipher_len < TAG_BYTES || aad_len.checked_add(cipher_len) != Some(envelope.len()) {
        return Err(NativeError::InvalidParameter);
    }
    let salt = &envelope[HEADER_BYTES..HEADER_BYTES + SALT_BYTES];
    let nonce = &envelope[HEADER_BYTES + SALT_BYTES..aad_len];
    let mut key = Zeroizing::new([0_u8; 32]);
    password_kdf::derive_argon2id_slices_with_normalization(
        passphrase,
        salt,
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        key.as_mut(),
        normalization,
    )?;
    let private_der = Zeroizing::new(
        aead::process_slices(
            AeadAlgorithm::XChaCha20Poly1305,
            false,
            key.as_ref(),
            nonce,
            &envelope[..aad_len],
            &envelope[aad_len..],
        )
        .map_err(|error| {
            if matches!(error, NativeError::AuthenticationFailed) {
                NativeError::AuthenticationFailed
            } else {
                error
            }
        })?,
    );
    if private_der.is_empty() || private_der.len() > MAX_PRIVATE_DER_BYTES {
        return Err(NativeError::InvalidParameter);
    }
    Ok((algorithm, private_der))
}

fn build_aad(
    algorithm: AsymmetricAlgorithm,
    cipher_len: u32,
    salt: &[u8; SALT_BYTES],
    nonce: &[u8; NONCE_BYTES],
    normalization_id: u8,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_BYTES + SALT_BYTES + NONCE_BYTES);
    aad.extend_from_slice(MAGIC);
    aad.push(algorithm as u8);
    aad.push(ARGON2_VERSION);
    aad.extend_from_slice(&[normalization_id, 0]);
    aad.extend_from_slice(&ARGON2_MEMORY_KIB.to_be_bytes());
    aad.extend_from_slice(&ARGON2_ITERATIONS.to_be_bytes());
    aad.extend_from_slice(&ARGON2_PARALLELISM.to_be_bytes());
    aad.extend_from_slice(&(SALT_BYTES as u16).to_be_bytes());
    aad.extend_from_slice(&(NONCE_BYTES as u16).to_be_bytes());
    aad.extend_from_slice(&cipher_len.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

fn read_u16(input: &[u8], offset: usize) -> NativeResult<u16> {
    let bytes: [u8; 2] = input
        .get(offset..offset + 2)
        .ok_or(NativeError::InvalidParameter)?
        .try_into()
        .map_err(|_| NativeError::InvalidParameter)?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32(input: &[u8], offset: usize) -> NativeResult<u32> {
    let bytes: [u8; 4] = input
        .get(offset..offset + 4)
        .ok_or(NativeError::InvalidParameter)?
        .try_into()
        .map_err(|_| NativeError::InvalidParameter)?;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_envelopes_normalize_nfd_and_nfc_passphrases_equally() {
        let envelope = encrypt(
            AsymmetricAlgorithm::P256,
            b"private-key-der",
            "e\u{301}".as_bytes(),
        )
        .unwrap();
        assert_eq!(envelope[10], NORMALIZATION_NFC_ID);
        let (algorithm, plaintext) = decrypt(&envelope, "é".as_bytes()).unwrap();
        assert_eq!(algorithm, AsymmetricAlgorithm::P256);
        assert_eq!(&*plaintext, b"private-key-der");
    }

    #[test]
    fn legacy_raw_envelopes_remain_readable() {
        let plaintext = b"legacy-private-key-der";
        let cipher_len = u32::try_from(plaintext.len() + TAG_BYTES).unwrap();
        let salt = [7_u8; SALT_BYTES];
        let nonce = [9_u8; NONCE_BYTES];
        let mut key = [0_u8; 32];
        password_kdf::derive_argon2id_slices_with_normalization(
            "e\u{301}".as_bytes(),
            &salt,
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
            &mut key,
            password_kdf::PasswordNormalization::Raw,
        )
        .unwrap();
        let aad = build_aad(
            AsymmetricAlgorithm::P256,
            cipher_len,
            &salt,
            &nonce,
            NORMALIZATION_RAW_ID,
        );
        let ciphertext = aead::process_slices(
            AeadAlgorithm::XChaCha20Poly1305,
            true,
            &key,
            &nonce,
            &aad,
            plaintext,
        )
        .unwrap();
        let mut envelope = aad;
        envelope.extend_from_slice(&ciphertext);
        let (_, recovered) = decrypt(&envelope, "e\u{301}".as_bytes()).unwrap();
        assert_eq!(&*recovered, plaintext);
    }
}
