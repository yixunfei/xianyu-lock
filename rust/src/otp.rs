use std::slice;

use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};
use crate::mac::{self, HmacAlgorithm};
use crate::protected_secret;
use crate::secure_memory::{MemoryProtection, SecureRegion};

const MIN_DIGITS: u8 = 6;
const MAX_DIGITS: u8 = 8;
const MAX_ITEMS: usize = 500;
const MAX_SECRET_BYTES: usize = 1024;
const MAX_TOTAL_SECRET_BYTES: usize = MAX_ITEMS * MAX_SECRET_BYTES;
const MAX_COUNTER: u64 = i64::MAX as u64;

pub struct HotpBatchRequest {
    pub algorithm_ids: *const u32,
    pub counters: *const u64,
    pub digits: *const u8,
    pub secret_offsets: *const u32,
    pub secret_lengths: *const u32,
    pub item_count: usize,
    pub secrets: *const u8,
    pub secrets_len: usize,
    pub output_codes: *mut u32,
    pub output_count: usize,
}

pub fn calculate_batch(request: HotpBatchRequest) -> NativeResult {
    validate_request(&request)?;
    // SAFETY: validation established all array lengths and non-null pointers.
    let algorithm_ids = unsafe { slice::from_raw_parts(request.algorithm_ids, request.item_count) };
    let counters = unsafe { slice::from_raw_parts(request.counters, request.item_count) };
    let digits = unsafe { slice::from_raw_parts(request.digits, request.item_count) };
    let offsets = unsafe { slice::from_raw_parts(request.secret_offsets, request.item_count) };
    let lengths = unsafe { slice::from_raw_parts(request.secret_lengths, request.item_count) };
    let secrets = unsafe { slice::from_raw_parts(request.secrets, request.secrets_len) };
    let output = unsafe { slice::from_raw_parts_mut(request.output_codes, request.output_count) };

    for index in 0..request.item_count {
        let algorithm = HmacAlgorithm::try_from(algorithm_ids[index])?;
        let secret = checked_secret(secrets, offsets[index], lengths[index])?;
        output[index] = calculate_hotp(algorithm, secret, counters[index], digits[index])?;
    }
    Ok(())
}

pub(crate) fn calculate_hotp(
    algorithm: HmacAlgorithm,
    secret: &[u8],
    counter: u64,
    digits: u8,
) -> NativeResult<u32> {
    if secret.is_empty()
        || secret.len() > MAX_SECRET_BYTES
        || counter > MAX_COUNTER
        || !(MIN_DIGITS..=MAX_DIGITS).contains(&digits)
    {
        return Err(NativeError::InvalidParameter);
    }
    let counter_bytes = counter.to_be_bytes();
    let mut digest = mac::calculate_slices(algorithm, secret, &counter_bytes)?;
    let result = truncate(&digest, digits);
    digest.zeroize();
    result
}

pub(crate) fn calculate_base32_credential(
    credential_handle: u64,
    algorithm_id: u32,
    counter: u64,
    digits: u8,
) -> NativeResult<(u64, MemoryProtection)> {
    let algorithm = HmacAlgorithm::try_from(algorithm_id)?;
    protected_secret::with_credential_bytes(credential_handle, |encoded| {
        let normalized_symbols = count_base32_symbols(encoded)?;
        let decoded_len = normalized_symbols
            .checked_mul(5)
            .ok_or(NativeError::InvalidLength)?
            / 8;
        if decoded_len == 0 || decoded_len > MAX_SECRET_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let mut decoded = SecureRegion::allocate(decoded_len)?;
        decoded.with_initialized_mut(decoded_len, |output| decode_base32_into(encoded, output))?;
        let code =
            decoded.with_bytes(|secret| calculate_hotp(algorithm, secret, counter, digits))?;
        protected_code(code, digits)
    })
}

fn count_base32_symbols(encoded: &[u8]) -> NativeResult<usize> {
    let mut count = 0_usize;
    for byte in encoded {
        if ignored_base32_byte(*byte) {
            continue;
        }
        base32_value(*byte)?;
        count = count.checked_add(1).ok_or(NativeError::InvalidLength)?;
    }
    if count == 0 {
        return Err(NativeError::InvalidLength);
    }
    Ok(count)
}

fn decode_base32_into(encoded: &[u8], output: &mut [u8]) -> NativeResult {
    let mut bit_buffer = 0_u16;
    let mut bit_count = 0_u8;
    let mut offset = 0_usize;
    for byte in encoded {
        if ignored_base32_byte(*byte) {
            continue;
        }
        bit_buffer = (bit_buffer << 5) | u16::from(base32_value(*byte)?);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            let value = ((bit_buffer >> bit_count) & 0xff) as u8;
            let target = output.get_mut(offset).ok_or(NativeError::InvalidLength)?;
            *target = value;
            offset += 1;
            bit_buffer &= if bit_count == 0 {
                0
            } else {
                (1_u16 << bit_count) - 1
            };
        }
    }
    if offset != output.len() {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn ignored_base32_byte(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'-' | b'=')
}

fn base32_value(byte: u8) -> NativeResult<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a'),
        b'2'..=b'7' => Ok(byte - b'2' + 26),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn protected_code(code: u32, digits: u8) -> NativeResult<(u64, MemoryProtection)> {
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(NativeError::InvalidParameter);
    }
    let mut region = SecureRegion::allocate(usize::from(digits))?;
    region.with_initialized_mut(usize::from(digits), |output| {
        let mut remaining = code;
        for target in output.iter_mut().rev() {
            *target = b'0' + (remaining % 10) as u8;
            remaining /= 10;
        }
        if remaining != 0 {
            return Err(NativeError::InvalidLength);
        }
        Ok(())
    })?;
    protected_secret::insert_credential_region(region)
}

fn truncate(digest: &[u8], digits: u8) -> NativeResult<u32> {
    let offset = usize::from(*digest.last().ok_or(NativeError::CryptoFailure)? & 0x0f);
    let window = digest
        .get(offset..offset + 4)
        .ok_or(NativeError::CryptoFailure)?;
    let binary = (u32::from(window[0] & 0x7f) << 24)
        | (u32::from(window[1]) << 16)
        | (u32::from(window[2]) << 8)
        | u32::from(window[3]);
    let modulus = 10_u32.pow(u32::from(digits));
    Ok(binary % modulus)
}

fn checked_secret(secrets: &[u8], offset: u32, length: u32) -> NativeResult<&[u8]> {
    let offset = offset as usize;
    let length = length as usize;
    let end = offset
        .checked_add(length)
        .ok_or(NativeError::InvalidLength)?;
    if length == 0 || length > MAX_SECRET_BYTES || end > secrets.len() {
        return Err(NativeError::InvalidLength);
    }
    Ok(&secrets[offset..end])
}

fn validate_request(request: &HotpBatchRequest) -> NativeResult {
    if request.item_count == 0
        || request.item_count > MAX_ITEMS
        || request.output_count != request.item_count
        || request.secrets_len == 0
        || request.secrets_len > MAX_TOTAL_SECRET_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    if request.algorithm_ids.is_null()
        || request.counters.is_null()
        || request.digits.is_null()
        || request.secret_offsets.is_null()
        || request.secret_lengths.is_null()
        || request.secrets.is_null()
        || request.output_codes.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc4226_hotp_sequence() {
        let secret = b"12345678901234567890";
        let expected = [755_224, 287_082, 359_152, 969_429, 338_314];
        for (counter, code) in expected.into_iter().enumerate() {
            assert_eq!(
                calculate_hotp(HmacAlgorithm::Sha1, secret, counter as u64, 6).unwrap(),
                code
            );
        }
    }

    #[test]
    fn batch_supports_mixed_algorithms_and_digits() {
        let secrets = b"12345678901234567890sha256-secret-material";
        let algorithm_ids = [HmacAlgorithm::Sha1 as u32, HmacAlgorithm::Sha256 as u32];
        let counters = [0_u64, 42];
        let digits = [6_u8, 8];
        let offsets = [0_u32, 20];
        let lengths = [20_u32, (secrets.len() - 20) as u32];
        let mut output = [0_u32; 2];
        calculate_batch(HotpBatchRequest {
            algorithm_ids: algorithm_ids.as_ptr(),
            counters: counters.as_ptr(),
            digits: digits.as_ptr(),
            secret_offsets: offsets.as_ptr(),
            secret_lengths: lengths.as_ptr(),
            item_count: 2,
            secrets: secrets.as_ptr(),
            secrets_len: secrets.len(),
            output_codes: output.as_mut_ptr(),
            output_count: output.len(),
        })
        .unwrap();
        assert_eq!(output[0], 755_224);
        assert!(output[1] < 100_000_000);
    }

    #[test]
    fn base32_credential_stays_opaque_and_preserves_leading_zeroes() {
        let credential = credential("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let (code, _) =
            calculate_base32_credential(credential, HmacAlgorithm::Sha1 as u32, 1, 8).unwrap();
        crate::protected_secret::with_credential_bytes(code, |bytes| {
            assert_eq!(bytes, b"94287082");
            Ok(())
        })
        .unwrap();
        crate::protected_secret::destroy(code).unwrap();
        crate::protected_secret::destroy(credential).unwrap();
    }

    #[test]
    fn base32_credential_rejects_invalid_or_too_short_secrets() {
        let invalid = credential("not*base32");
        assert_eq!(
            calculate_base32_credential(invalid, HmacAlgorithm::Sha1 as u32, 0, 6),
            Err(NativeError::InvalidParameter)
        );
        crate::protected_secret::destroy(invalid).unwrap();

        let short = credential("A");
        assert_eq!(
            calculate_base32_credential(short, HmacAlgorithm::Sha1 as u32, 0, 6),
            Err(NativeError::InvalidLength)
        );
        crate::protected_secret::destroy(short).unwrap();
    }

    fn credential(value: &str) -> u64 {
        let units = value.encode_utf16().collect::<Vec<_>>();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        crate::protected_secret::create_credential_utf16(
            units.as_ptr(),
            units.len(),
            value.len(),
            &mut handle,
            &mut protection,
        )
        .unwrap();
        handle
    }
}
