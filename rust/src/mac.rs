use std::slice;

use hmac::{Mac, SimpleHmac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use sm3::Sm3;
use whirlpool::Whirlpool;

use crate::error::{NativeError, NativeResult};
use zeroize::Zeroize;

const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_INPUT_BYTES: usize = 256 * 1024 * 1024;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HmacAlgorithm {
    Sha256 = 0,
    Sha512 = 1,
    Sha1 = 2,
    Sm3 = 3,
    Whirlpool = 4,
}

impl TryFrom<u32> for HmacAlgorithm {
    type Error = NativeError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Sha256),
            1 => Ok(Self::Sha512),
            2 => Ok(Self::Sha1),
            3 => Ok(Self::Sm3),
            4 => Ok(Self::Whirlpool),
            _ => Err(NativeError::UnsupportedAlgorithm),
        }
    }
}

impl HmacAlgorithm {
    pub(crate) const fn output_bytes(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sm3 => 32,
            Self::Sha512 | Self::Whirlpool => 64,
        }
    }
}

pub struct HmacRequest {
    pub algorithm_id: u32,
    pub key: *const u8,
    pub key_len: usize,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub output_len: usize,
}

pub fn calculate(request: HmacRequest) -> NativeResult {
    let algorithm = HmacAlgorithm::try_from(request.algorithm_id)?;
    validate(&request, algorithm.output_bytes())?;
    // SAFETY: validation established non-null, bounded regions.
    let key = unsafe { slice::from_raw_parts(request.key, request.key_len) };
    let input = if request.input_len == 0 {
        &[]
    } else {
        // SAFETY: validation established a non-null, bounded input region.
        unsafe { slice::from_raw_parts(request.input, request.input_len) }
    };
    // SAFETY: validation established a non-null, exact-size output region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };
    calculate_into_slices(algorithm, key, input, output)
}

pub(crate) fn calculate_slices(
    algorithm: HmacAlgorithm,
    key: &[u8],
    input: &[u8],
) -> NativeResult<Vec<u8>> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || input.len() > MAX_INPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    match algorithm {
        HmacAlgorithm::Sha1 => calculate_with::<Sha1>(key, input),
        HmacAlgorithm::Sha256 => calculate_with::<Sha256>(key, input),
        HmacAlgorithm::Sha512 => calculate_with::<Sha512>(key, input),
        HmacAlgorithm::Sm3 => calculate_with::<Sm3>(key, input),
        HmacAlgorithm::Whirlpool => calculate_with::<Whirlpool>(key, input),
    }
}

pub(crate) fn calculate_into_slices(
    algorithm: HmacAlgorithm,
    key: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult {
    if output.len() != algorithm.output_bytes() {
        return Err(NativeError::InvalidLength);
    }
    if key.is_empty() || key.len() > MAX_KEY_BYTES || input.len() > MAX_INPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    match algorithm {
        HmacAlgorithm::Sha1 => calculate_into_with::<Sha1>(key, input, output),
        HmacAlgorithm::Sha256 => calculate_into_with::<Sha256>(key, input, output),
        HmacAlgorithm::Sha512 => calculate_into_with::<Sha512>(key, input, output),
        HmacAlgorithm::Sm3 => calculate_into_with::<Sm3>(key, input, output),
        HmacAlgorithm::Whirlpool => calculate_into_with::<Whirlpool>(key, input, output),
    }
}

fn calculate_with<D>(key: &[u8], input: &[u8]) -> NativeResult<Vec<u8>>
where
    D: digest::Digest + digest::core_api::BlockSizeUser + Clone + Default,
    SimpleHmac<D>: Mac,
{
    let mut mac =
        <SimpleHmac<D> as Mac>::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    mac.update(input);
    let mut digest = mac.finalize().into_bytes();
    let output = digest.to_vec();
    digest.zeroize();
    Ok(output)
}

fn calculate_into_with<D>(key: &[u8], input: &[u8], output: &mut [u8]) -> NativeResult
where
    D: digest::Digest + digest::core_api::BlockSizeUser + Clone + Default,
    SimpleHmac<D>: Mac,
{
    let mut mac =
        <SimpleHmac<D> as Mac>::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    mac.update(input);
    let mut digest = mac.finalize().into_bytes();
    if digest.len() != output.len() {
        digest.as_mut_slice().zeroize();
        return Err(NativeError::InvalidLength);
    }
    output.copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
    Ok(())
}

fn validate(request: &HmacRequest, expected_output: usize) -> NativeResult {
    if request.key_len == 0
        || request.key_len > MAX_KEY_BYTES
        || request.input_len > MAX_INPUT_BYTES
        || request.output_len != expected_output
    {
        return Err(NativeError::InvalidLength);
    }
    if request.key.is_null()
        || (request.input_len > 0 && request.input.is_null())
        || request.output.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn matches_rfc4231_sha256_case_one() {
        let output = calculate_slices(HmacAlgorithm::Sha256, &[0x0b_u8; 20], b"Hi There").unwrap();
        assert_eq!(
            output,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
                0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
    }

    #[test]
    fn supports_sha1_and_sm3_without_dart_fallbacks() {
        let mut sha1 = calculate_slices(HmacAlgorithm::Sha1, b"key", b"payload").unwrap();
        let mut sm3 = calculate_slices(HmacAlgorithm::Sm3, b"key", b"payload").unwrap();
        assert_eq!(sha1.len(), 20);
        assert_eq!(sm3.len(), 32);
        sha1.zeroize();
        sm3.zeroize();
    }
}
