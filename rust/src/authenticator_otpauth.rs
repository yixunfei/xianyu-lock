//! Strict native `otpauth://` parser.
//!
//! The parser consumes a protected credential handle and returns only bounded
//! display metadata plus a newly-created protected Base32 seed handle. URI,
//! seed and decoding buffers never cross the FFI boundary.

use std::str;

use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::protected_secret;

const MAX_URI_BYTES: usize = 8 * 1024;
const MAX_LABEL_BYTES: usize = 512;
const MAX_ISSUER_BYTES: usize = 128;
const MAX_ACCOUNT_BYTES: usize = 256;
const MAX_QUERY_NAME_BYTES: usize = 64;
const MAX_QUERY_VALUE_BYTES: usize = 4096;
const MAX_UNKNOWN_PARAMETERS: usize = 16;
const MAX_SEED_BYTES: usize = 2048;
const MIN_SEED_BYTES: usize = 16;

pub(crate) const METADATA_MAGIC: &[u8; 4] = b"OAT1";
pub(crate) const METADATA_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OtpType {
    Totp = 0,
    Hotp = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Algorithm {
    Sha1 = 0,
    Sha256 = 1,
    Sha512 = 2,
}

#[derive(Debug, PartialEq)]
struct Parsed {
    otp_type: OtpType,
    algorithm: Algorithm,
    digits: u8,
    moving_factor: u64,
    issuer: Option<String>,
    account: String,
    seed: Zeroizing<Vec<u8>>,
    canonical_seed: Zeroizing<String>,
    unknown: Vec<String>,
}

pub(crate) fn parse_protected_uri(
    uri_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_seed_handle: *mut u64,
    output_seed_protection: *mut u8,
) -> NativeResult {
    if output_len.is_null() || output_seed_handle.is_null() || output_seed_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    if output_capacity > 0 && output.is_null() {
        return Err(NativeError::NullPointer);
    }
    protected_secret::with_credential_bytes(uri_handle, |uri| {
        if uri.len() > MAX_URI_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let text = str::from_utf8(uri).map_err(|_| NativeError::InvalidParameter)?;
        let parsed = parse(text)?;
        let mut metadata = Vec::with_capacity(1024);
        encode_metadata(&parsed, parsed.seed.len(), &mut metadata)?;
        // Querying the required size is intentionally side-effect free.
        unsafe { output_len.write(metadata.len()) };
        if output_capacity < metadata.len() || output.is_null() {
            return Err(NativeError::BufferTooSmall);
        }
        let mut seed_handle = 0_u64;
        let mut protection = 0_u8;
        protected_secret::create_credential_utf8(
            parsed.canonical_seed.as_ptr(),
            parsed.canonical_seed.len(),
            parsed.canonical_seed.len(),
            &mut seed_handle,
            &mut protection,
        )?;
        unsafe { output.copy_from_nonoverlapping(metadata.as_ptr(), metadata.len()) };
        unsafe {
            output_seed_handle.write(seed_handle);
            output_seed_protection.write(protection);
        }
        Ok(())
    })
}

fn parse(uri: &str) -> NativeResult<Parsed> {
    if uri.len() > MAX_URI_BYTES || !uri.starts_with("otpauth://") || uri.contains('#') {
        return Err(NativeError::InvalidParameter);
    }
    let rest = &uri[10..];
    let slash = rest.find('/').ok_or(NativeError::InvalidParameter)?;
    let host = &rest[..slash];
    let otp_type = match host {
        "totp" => OtpType::Totp,
        "hotp" => OtpType::Hotp,
        _ => return Err(NativeError::InvalidParameter),
    };
    if host.is_empty() || rest[..slash].contains(['@', ':', '?']) {
        return Err(NativeError::InvalidParameter);
    }
    let path_and_query = &rest[slash + 1..];
    let (raw_label, raw_query) = path_and_query
        .split_once('?')
        .ok_or(NativeError::InvalidParameter)?;
    if raw_label.is_empty()
        || raw_query.is_empty()
        || raw_label.contains('/')
        || raw_label.len() > MAX_LABEL_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    let label = percent_decode(raw_label, MAX_LABEL_BYTES)?;
    let (label_issuer, account) = match label.split_once(':') {
        Some((issuer, account)) => {
            let issuer = (!issuer.is_empty()).then(|| issuer.to_owned());
            (issuer, account.to_owned())
        }
        None => (None, label),
    };
    if account.is_empty() || account.len() > MAX_ACCOUNT_BYTES || account.as_bytes().contains(&0) {
        return Err(NativeError::InvalidParameter);
    }

    let mut secret: Option<String> = None;
    let mut issuer_query: Option<String> = None;
    let mut algorithm = Algorithm::Sha1;
    let mut digits = 6_u8;
    let mut moving_factor = if otp_type == OtpType::Totp { 30 } else { 0 };
    let mut unknown = Vec::new();
    let mut names = Vec::new();
    for pair in raw_query.split('&') {
        let (raw_name, raw_value) = pair.split_once('=').ok_or(NativeError::InvalidParameter)?;
        if raw_name.is_empty()
            || raw_name.len() > MAX_QUERY_NAME_BYTES
            || raw_value.len() > MAX_QUERY_VALUE_BYTES
        {
            return Err(NativeError::InvalidLength);
        }
        let name = percent_decode(raw_name, MAX_QUERY_NAME_BYTES)?;
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(NativeError::InvalidParameter);
        }
        if names.iter().any(|existing: &String| existing == &name) {
            return Err(NativeError::InvalidParameter);
        }
        names.push(name.clone());
        let value = percent_decode(raw_value, MAX_QUERY_VALUE_BYTES)?;
        match name.as_str() {
            "secret" => secret = Some(value),
            "issuer" => issuer_query = Some(value),
            "algorithm" => algorithm = parse_algorithm(&value)?,
            "digits" => digits = value.parse().map_err(|_| NativeError::InvalidParameter)?,
            "period" if otp_type == OtpType::Totp => {
                moving_factor = value.parse().map_err(|_| NativeError::InvalidParameter)?
            }
            "counter" if otp_type == OtpType::Hotp => {
                moving_factor = value.parse().map_err(|_| NativeError::InvalidParameter)?
            }
            _ => {
                if unknown.len() >= MAX_UNKNOWN_PARAMETERS {
                    return Err(NativeError::InvalidLength);
                }
                unknown.push(name);
            }
        }
    }
    let secret = Zeroizing::new(secret.ok_or(NativeError::InvalidParameter)?);
    let canonical = canonical_base32(secret.as_bytes())?;
    let seed = decode_base32(&canonical)?;
    if seed.len() < MIN_SEED_BYTES || seed.len() > MAX_SEED_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if !(6..=8).contains(&digits) {
        return Err(NativeError::InvalidParameter);
    }
    if otp_type == OtpType::Totp && !(1..=300).contains(&moving_factor) {
        return Err(NativeError::InvalidParameter);
    }
    if otp_type == OtpType::Hotp && moving_factor > 0x7fff_ffff_ffff_ffff {
        return Err(NativeError::InvalidParameter);
    }
    if label_issuer
        .as_ref()
        .is_some_and(|value| value.len() > MAX_ISSUER_BYTES)
        || issuer_query
            .as_ref()
            .is_some_and(|value| value.len() > MAX_ISSUER_BYTES)
    {
        return Err(NativeError::InvalidLength);
    }
    if let (Some(label), Some(query)) = (&label_issuer, &issuer_query)
        && label != query
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(Parsed {
        otp_type,
        algorithm,
        digits,
        moving_factor,
        issuer: issuer_query
            .filter(|value| !value.is_empty())
            .or_else(|| label_issuer.filter(|value| !value.is_empty())),
        account,
        seed: Zeroizing::new(seed),
        canonical_seed: Zeroizing::new(canonical),
        unknown,
    })
}

fn parse_algorithm(value: &str) -> NativeResult<Algorithm> {
    match value.to_ascii_uppercase().as_str() {
        "SHA1" => Ok(Algorithm::Sha1),
        "SHA256" => Ok(Algorithm::Sha256),
        "SHA512" => Ok(Algorithm::Sha512),
        _ => Err(NativeError::UnsupportedAlgorithm),
    }
}

fn percent_decode(input: &str, maximum: usize) -> NativeResult<String> {
    let mut output = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len() {
                return Err(NativeError::InvalidParameter);
            }
            let high = hex(bytes[index + 1]).ok_or(NativeError::InvalidParameter)?;
            let low = hex(bytes[index + 2]).ok_or(NativeError::InvalidParameter)?;
            output.push((high << 4) | low);
            index += 3;
        } else {
            output.push(byte);
            index += 1;
        }
        if output.len() > maximum || output.iter().any(|b| *b == 0 || *b < 0x20) {
            return Err(NativeError::InvalidParameter);
        }
    }
    String::from_utf8(output).map_err(|_| NativeError::InvalidParameter)
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn canonical_base32(input: impl AsRef<[u8]>) -> NativeResult<String> {
    let input = input.as_ref();
    if input.is_empty() || input.len() > MAX_QUERY_VALUE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let mut output = String::with_capacity(input.len());
    let mut padding_seen = false;
    for byte in input {
        match byte {
            b'=' => padding_seen = true,
            b'a'..=b'z' if !padding_seen => output.push(*byte as char),
            b'A'..=b'Z' | b'2'..=b'7' if !padding_seen => {
                output.push(byte.to_ascii_uppercase() as char)
            }
            _ => return Err(NativeError::InvalidParameter),
        }
    }
    if output.is_empty() || output.len() % 8 == 1 {
        return Err(NativeError::InvalidParameter);
    }
    // Padding is accepted only at the end and must match the encoded length.
    let pad = input.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 6 || (pad > 0 && !(output.len() + pad).is_multiple_of(8)) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(output)
}

fn decode_base32(input: &str) -> NativeResult<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(NativeError::InvalidParameter),
        } as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if bits > 0 && buffer != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(output)
}

fn encode_metadata(parsed: &Parsed, seed_bytes: usize, output: &mut Vec<u8>) -> NativeResult {
    output.extend_from_slice(METADATA_MAGIC);
    output.push(METADATA_VERSION);
    output.push(parsed.otp_type as u8);
    output.push(parsed.algorithm as u8);
    output.push(parsed.digits);
    output.extend_from_slice(&parsed.moving_factor.to_le_bytes());
    output.extend_from_slice(&(seed_bytes as u32).to_le_bytes());
    push_text(output, parsed.issuer.as_deref().unwrap_or(""), 512)?;
    push_text(output, &parsed.account, 512)?;
    output.push(parsed.unknown.len() as u8);
    for name in &parsed.unknown {
        push_text(output, name, MAX_QUERY_NAME_BYTES)?;
    }
    Ok(())
}

fn push_text(output: &mut Vec<u8>, value: &str, maximum: usize) -> NativeResult {
    if value.len() > maximum || value.len() > u16::MAX as usize {
        return Err(NativeError::InvalidLength);
    }
    output.extend_from_slice(&(value.len() as u16).to_le_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const URI: &str = "otpauth://totp/Example:alice%40example.test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=45&foo=bar";

    #[test]
    fn parses_standard_totp_and_rejects_duplicate_names() {
        let parsed = parse(URI).unwrap();
        assert_eq!(parsed.algorithm, Algorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.moving_factor, 45);
        assert_eq!(parsed.issuer.as_deref(), Some("Example"));
        assert_eq!(parsed.account, "alice@example.test");
        assert_eq!(parsed.seed.len(), 20);
        assert_eq!(
            parse(&format!("otpauth://totp/a?secret={SECRET}&secret={SECRET}")),
            Err(NativeError::InvalidParameter)
        );
    }

    #[test]
    fn parses_hotp_and_rejects_non_zero_padding_bits() {
        let parsed = parse(&format!(
            "otpauth://hotp/Token?secret={SECRET}&counter=7&digits=7"
        ))
        .unwrap();
        assert_eq!(parsed.otp_type, OtpType::Hotp);
        assert_eq!(parsed.moving_factor, 7);
        assert_eq!(
            parse("otpauth://totp/a?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PX0"),
            Err(NativeError::InvalidParameter)
        );
    }
}
