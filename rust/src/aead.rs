use std::slice;

use aes_gcm::{
    Aes256Gcm, Nonce as AesNonce,
    aead::{AeadInPlace, KeyInit},
};
use camellia::Camellia256;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use kuznyechik::Kuznyechik;
use serpent::Serpent;
use sm4::Sm4;
use twofish::Twofish;
use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};
use crate::generic_gcm;

pub const TAG_BYTES: usize = 16;
const STANDARD_NONCE_BYTES: usize = 12;
const XCHACHA_NONCE_BYTES: usize = 24;
const STANDARD_KEY_BYTES: usize = 32;
const SM4_KEY_BYTES: usize = 16;
const MAX_ASSOCIATED_DATA_BYTES: usize = 1024 * 1024;
const MAX_INPUT_BYTES: usize = 256 * 1024 * 1024;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AeadAlgorithm {
    Aes256Gcm = 0,
    XChaCha20Poly1305 = 2,
    Camellia256Gcm = 3,
    Twofish256Gcm = 4,
    Serpent256Gcm = 5,
    KuznyechikGcm = 6,
    Sm4Gcm = 7,
}

impl TryFrom<u32> for AeadAlgorithm {
    type Error = NativeError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::XChaCha20Poly1305),
            3 => Ok(Self::Camellia256Gcm),
            4 => Ok(Self::Twofish256Gcm),
            5 => Ok(Self::Serpent256Gcm),
            6 => Ok(Self::KuznyechikGcm),
            7 => Ok(Self::Sm4Gcm),
            _ => Err(NativeError::UnsupportedAlgorithm),
        }
    }
}

impl AeadAlgorithm {
    pub(crate) const fn key_bytes(self) -> usize {
        if matches!(self, Self::Sm4Gcm) {
            SM4_KEY_BYTES
        } else {
            STANDARD_KEY_BYTES
        }
    }

    pub(crate) const fn nonce_bytes(self) -> usize {
        if matches!(self, Self::XChaCha20Poly1305) {
            XCHACHA_NONCE_BYTES
        } else {
            STANDARD_NONCE_BYTES
        }
    }

    pub(crate) const fn stage_id(self) -> &'static [u8] {
        match self {
            Self::Aes256Gcm => b"aes_gcm",
            Self::XChaCha20Poly1305 => b"xchacha20_poly1305",
            Self::Camellia256Gcm => b"camellia_gcm",
            Self::Twofish256Gcm => b"twofish_gcm",
            Self::Serpent256Gcm => b"serpent_gcm",
            Self::KuznyechikGcm => b"kuznyechik_gcm",
            Self::Sm4Gcm => b"sm4_gcm",
        }
    }
}

pub struct AeadRequest {
    pub algorithm_id: u32,
    pub encrypt: bool,
    pub key: *const u8,
    pub key_len: usize,
    pub nonce: *const u8,
    pub nonce_len: usize,
    pub associated_data: *const u8,
    pub associated_data_len: usize,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_len: *mut usize,
}

pub fn process(request: AeadRequest) -> NativeResult {
    let algorithm = AeadAlgorithm::try_from(request.algorithm_id)?;
    let required_output = required_output_len(request.encrypt, request.input_len)?;
    validate(&request, algorithm, required_output)?;
    let key = input_slice(request.key, request.key_len);
    let nonce = input_slice(request.nonce, request.nonce_len);
    let associated_data = input_slice(request.associated_data, request.associated_data_len);
    let input = input_slice(request.input, request.input_len);
    // SAFETY: validation established a writable, non-overlapping output region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, required_output) };
    let result = dispatch(
        algorithm,
        request.encrypt,
        key,
        nonce,
        associated_data,
        input,
        output,
    );
    if result.is_err() {
        output.zeroize();
        return result;
    }
    // SAFETY: validation established a writable output-length pointer.
    unsafe { request.output_len.write(required_output) };
    Ok(())
}

fn dispatch(
    algorithm: AeadAlgorithm,
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult {
    match algorithm {
        AeadAlgorithm::Aes256Gcm => {
            process_standard::<Aes256Gcm>(encrypt, key, nonce, associated_data, input, output)
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            process_xchacha(encrypt, key, nonce, associated_data, input, output)
        }
        AeadAlgorithm::Camellia256Gcm => {
            process_generic::<Camellia256>(encrypt, key, nonce, associated_data, input, output)
        }
        AeadAlgorithm::Twofish256Gcm => {
            process_generic::<Twofish>(encrypt, key, nonce, associated_data, input, output)
        }
        AeadAlgorithm::Serpent256Gcm => {
            process_generic::<Serpent>(encrypt, key, nonce, associated_data, input, output)
        }
        AeadAlgorithm::KuznyechikGcm => {
            process_generic::<Kuznyechik>(encrypt, key, nonce, associated_data, input, output)
        }
        AeadAlgorithm::Sm4Gcm => {
            process_generic::<Sm4>(encrypt, key, nonce, associated_data, input, output)
        }
    }
}

pub(crate) fn process_slices(
    algorithm: AeadAlgorithm,
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
) -> NativeResult<Vec<u8>> {
    if key.len() != algorithm.key_bytes() || nonce.len() != algorithm.nonce_bytes() {
        return Err(NativeError::InvalidLength);
    }
    let output_len = required_output_len(encrypt, input.len())?;
    let mut output = vec![0_u8; output_len];
    if let Err(error) = dispatch(
        algorithm,
        encrypt,
        key,
        nonce,
        associated_data,
        input,
        &mut output,
    ) {
        output.zeroize();
        return Err(error);
    }
    Ok(output)
}

pub(crate) fn process_slices_into(
    algorithm: AeadAlgorithm,
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult {
    if key.len() != algorithm.key_bytes()
        || nonce.len() != algorithm.nonce_bytes()
        || output.len() != required_output_len(encrypt, input.len())?
    {
        return Err(NativeError::InvalidLength);
    }
    if let Err(error) = dispatch(
        algorithm,
        encrypt,
        key,
        nonce,
        associated_data,
        input,
        output,
    ) {
        output.zeroize();
        return Err(error);
    }
    Ok(())
}

fn process_standard<C>(
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult
where
    C: AeadInPlace + KeyInit,
{
    let cipher = C::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    process_with_nonce(
        encrypt,
        input,
        output,
        |buffer| {
            cipher
                .encrypt_in_place_detached(AesNonce::from_slice(nonce), associated_data, buffer)
                .map(|tag| tag.to_vec())
        },
        |buffer, tag| {
            cipher.decrypt_in_place_detached(
                AesNonce::from_slice(nonce),
                associated_data,
                buffer,
                tag.into(),
            )
        },
    )
}

fn process_xchacha(
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    process_with_nonce(
        encrypt,
        input,
        output,
        |buffer| {
            cipher
                .encrypt_in_place_detached(XNonce::from_slice(nonce), associated_data, buffer)
                .map(|tag| tag.to_vec())
        },
        |buffer, tag| {
            cipher.decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                associated_data,
                buffer,
                tag.into(),
            )
        },
    )
}

fn process_with_nonce(
    encrypt: bool,
    input: &[u8],
    output: &mut [u8],
    encrypt_operation: impl FnOnce(&mut [u8]) -> Result<Vec<u8>, aes_gcm::Error>,
    decrypt_operation: impl FnOnce(&mut [u8], &[u8]) -> Result<(), aes_gcm::Error>,
) -> NativeResult {
    if encrypt {
        let (buffer, tag_output) = output.split_at_mut(input.len());
        buffer.copy_from_slice(input);
        let tag = encrypt_operation(buffer).map_err(|_| NativeError::CryptoFailure)?;
        tag_output.copy_from_slice(&tag);
        return Ok(());
    }
    let plaintext_len = input.len() - TAG_BYTES;
    let (ciphertext, tag) = input.split_at(plaintext_len);
    output.copy_from_slice(ciphertext);
    decrypt_operation(output, tag).map_err(|_| NativeError::AuthenticationFailed)
}

fn process_generic<C>(
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult
where
    C: cipher::BlockCipher
        + cipher::BlockEncrypt
        + cipher::BlockSizeUser<BlockSize = cipher::consts::U16>
        + cipher::KeyInit,
{
    if encrypt {
        generic_gcm::encrypt::<C>(key, nonce, associated_data, input, output)
    } else {
        generic_gcm::decrypt::<C>(key, nonce, associated_data, input, output)
    }
}

fn required_output_len(encrypt: bool, input_len: usize) -> NativeResult<usize> {
    if encrypt {
        return input_len
            .checked_add(TAG_BYTES)
            .ok_or(NativeError::InvalidLength);
    }
    input_len
        .checked_sub(TAG_BYTES)
        .ok_or(NativeError::InvalidLength)
}

fn validate(
    request: &AeadRequest,
    algorithm: AeadAlgorithm,
    required_output: usize,
) -> NativeResult {
    let expected_key = algorithm.key_bytes();
    let expected_nonce = algorithm.nonce_bytes();
    if request.key_len != expected_key
        || request.nonce_len != expected_nonce
        || request.associated_data_len > MAX_ASSOCIATED_DATA_BYTES
        || request.input_len > MAX_INPUT_BYTES + TAG_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    if request.output_capacity < required_output {
        return Err(NativeError::BufferTooSmall);
    }
    if request.key.is_null()
        || request.nonce.is_null()
        || (request.associated_data_len > 0 && request.associated_data.is_null())
        || (request.input_len > 0 && request.input.is_null())
        || (required_output > 0 && request.output.is_null())
        || request.output_len.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    if regions_overlap(
        request.input as usize,
        request.input_len,
        request.output as usize,
        required_output,
    )? {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn regions_overlap(
    first_start: usize,
    first_len: usize,
    second_start: usize,
    second_len: usize,
) -> NativeResult<bool> {
    if first_len == 0 || second_len == 0 {
        return Ok(false);
    }
    let first_end = first_start
        .checked_add(first_len)
        .ok_or(NativeError::InvalidLength)?;
    let second_end = second_start
        .checked_add(second_len)
        .ok_or(NativeError::InvalidLength)?;
    Ok(first_start < second_end && second_start < first_end)
}

fn input_slice<'a>(pointer: *const u8, length: usize) -> &'a [u8] {
    if length == 0 {
        return &[];
    }
    // SAFETY: request validation established a non-null, bounded input region.
    unsafe { slice::from_raw_parts(pointer, length) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes256;

    #[test]
    fn generic_aes_gcm_matches_aes_gcm_crate() {
        let key = [0x11_u8; STANDARD_KEY_BYTES];
        let nonce = [0x22_u8; STANDARD_NONCE_BYTES];
        let aad = b"authenticated metadata";
        let plaintext = b"cipher vault native gcm differential test";
        let mut generic_output = vec![0_u8; plaintext.len() + TAG_BYTES];
        generic_gcm::encrypt::<Aes256>(&key, &nonce, aad, plaintext, &mut generic_output).unwrap();
        let mut crate_output = vec![0_u8; plaintext.len() + TAG_BYTES];
        dispatch(
            AeadAlgorithm::Aes256Gcm,
            true,
            &key,
            &nonce,
            aad,
            plaintext,
            &mut crate_output,
        )
        .unwrap();

        assert_eq!(generic_output, crate_output);
    }

    #[test]
    fn every_optional_gcm_stage_round_trips_and_rejects_tampering() {
        for algorithm in [
            AeadAlgorithm::Camellia256Gcm,
            AeadAlgorithm::Twofish256Gcm,
            AeadAlgorithm::Serpent256Gcm,
            AeadAlgorithm::KuznyechikGcm,
            AeadAlgorithm::Sm4Gcm,
        ] {
            assert_round_trip_and_authentication(algorithm);
        }
    }

    fn assert_round_trip_and_authentication(algorithm: AeadAlgorithm) {
        let key_len = if algorithm == AeadAlgorithm::Sm4Gcm {
            16
        } else {
            32
        };
        let key = vec![algorithm as u8 + 1; key_len];
        let nonce = [0x42_u8; STANDARD_NONCE_BYTES];
        let aad = b"cascade-stage-aad";
        let plaintext = b"optional cipher stage plaintext";
        let mut ciphertext = vec![0_u8; plaintext.len() + TAG_BYTES];
        dispatch(
            algorithm,
            true,
            &key,
            &nonce,
            aad,
            plaintext,
            &mut ciphertext,
        )
        .unwrap();
        let mut decrypted = vec![0_u8; plaintext.len()];
        dispatch(
            algorithm,
            false,
            &key,
            &nonce,
            aad,
            &ciphertext,
            &mut decrypted,
        )
        .unwrap();
        assert_eq!(decrypted, plaintext, "{algorithm:?}");

        ciphertext[0] ^= 1;
        let error = dispatch(
            algorithm,
            false,
            &key,
            &nonce,
            aad,
            &ciphertext,
            &mut decrypted,
        );
        assert_eq!(
            error,
            Err(NativeError::AuthenticationFailed),
            "{algorithm:?}"
        );
    }

    #[test]
    fn xchacha_round_trips() {
        let key = [0x33_u8; STANDARD_KEY_BYTES];
        let nonce = [0x44_u8; XCHACHA_NONCE_BYTES];
        let plaintext = b"xchacha default profile";
        let mut ciphertext = vec![0_u8; plaintext.len() + TAG_BYTES];
        dispatch(
            AeadAlgorithm::XChaCha20Poly1305,
            true,
            &key,
            &nonce,
            b"aad",
            plaintext,
            &mut ciphertext,
        )
        .unwrap();
        let mut decrypted = vec![0_u8; plaintext.len()];
        dispatch(
            AeadAlgorithm::XChaCha20Poly1305,
            false,
            &key,
            &nonce,
            b"aad",
            &ciphertext,
            &mut decrypted,
        )
        .unwrap();

        assert_eq!(decrypted, plaintext);
    }
}
