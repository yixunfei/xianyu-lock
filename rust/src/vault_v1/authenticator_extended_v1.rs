use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};

use super::format::{self, Record};
use super::session::{self, RecordDetails};

pub(super) const RECORD_MARKER: &str = "cvt.authenticator.extended.v1";
const CONFIGURATION_MAGIC: &str = "CVTAUEX1";
pub(super) const INDEX_MAGIC: &[u8; 8] = b"CVTAUTV1";
const MAX_ISSUER_BYTES: usize = 128;
const MAX_ACCOUNT_NAME_BYTES: usize = 256;
const MAX_GROUP_BYTES: usize = 64;
const MAX_ICON_KEY_BYTES: usize = 64;
const MAX_DART_DATETIME_UNIX_MICROS: u64 = 8_640_000_000_000_000_000;
const MAX_HOTP_COUNTER: u64 = 0x7fff_ffff_ffff_ffff;

pub(super) struct UpsertAccount {
    pub(super) issuer_handle: u64,
    pub(super) account_name_handle: u64,
    pub(super) account_type: u8,
    pub(super) algorithm_id: u32,
    pub(super) digits: u8,
    pub(super) moving_factor: u64,
    pub(super) created_at_unix_micros: u64,
    pub(super) updated_at_unix_micros: u64,
    pub(super) group_handle: u64,
    pub(super) icon_key_handle: u64,
    pub(super) favorite: bool,
    pub(super) secret_handle: u64,
}

pub(super) fn record_details(request: UpsertAccount) -> NativeResult<RecordDetails> {
    validate_account_scalars(
        request.account_type,
        request.algorithm_id,
        request.digits,
        request.moving_factor,
        request.created_at_unix_micros,
        request.updated_at_unix_micros,
    )?;
    let issuer = session::detail_from_handle(request.issuer_handle, MAX_ISSUER_BYTES)?;
    let account_name =
        session::detail_from_handle(request.account_name_handle, MAX_ACCOUNT_NAME_BYTES)?;
    if account_name.is_empty() {
        return Err(NativeError::InvalidLength);
    }
    let group = session::detail_from_handle(request.group_handle, MAX_GROUP_BYTES)?;
    let icon_key = session::detail_from_handle(request.icon_key_handle, MAX_ICON_KEY_BYTES)?;
    validate_display_value(&group, MAX_GROUP_BYTES)?;
    validate_display_value(&icon_key, MAX_ICON_KEY_BYTES)?;
    let account_type = if request.account_type == 0 { "T" } else { "H" };
    let flags = if request.favorite { 1 } else { 0 };
    let encoded_group = encode_component(&group)?;
    let encoded_icon_key = encode_component(&icon_key)?;
    let notes = Zeroizing::new(format!(
        "{CONFIGURATION_MAGIC};{account_type};{};{};{};{};{};{flags};{encoded_group};{encoded_icon_key}",
        request.algorithm_id,
        request.digits,
        request.moving_factor,
        request.created_at_unix_micros,
        request.updated_at_unix_micros,
    ));
    Ok(RecordDetails {
        title: issuer,
        username: account_name,
        url: Zeroizing::new(RECORD_MARKER.to_owned()),
        hint: Zeroizing::new(String::new()),
        notes,
    })
}

pub(super) fn encode_index(records: &[Record]) -> NativeResult<Vec<u8>> {
    if records.len() > format::MAX_RECORDS {
        return Err(NativeError::InvalidLength);
    }
    let mut output = Vec::with_capacity(16 * records.len() + 12);
    output.extend_from_slice(INDEX_MAGIC);
    push_u32(&mut output, records.len())?;
    for record in records {
        let account = parse_account(record)?;
        output.extend_from_slice(&record.id);
        output.extend_from_slice(&record.revision.to_le_bytes());
        output.push(account.account_type);
        output.extend_from_slice(&account.algorithm_id.to_le_bytes());
        output.push(account.digits);
        output.extend_from_slice(&[0_u8; 2]);
        output.extend_from_slice(&account.moving_factor.to_le_bytes());
        output.extend_from_slice(&account.created_at_unix_micros.to_le_bytes());
        output.extend_from_slice(&account.updated_at_unix_micros.to_le_bytes());
        output.push(u8::from(account.favorite));
        push_text(&mut output, record.title.as_str(), MAX_ISSUER_BYTES)?;
        push_text(
            &mut output,
            record.username.as_str(),
            MAX_ACCOUNT_NAME_BYTES,
        )?;
        push_text(&mut output, &account.group, MAX_GROUP_BYTES)?;
        push_text(&mut output, &account.icon_key, MAX_ICON_KEY_BYTES)?;
    }
    Ok(output)
}

pub(super) struct AccountScalars {
    pub(super) account_type: u8,
    pub(super) algorithm_id: u32,
    pub(super) digits: u8,
    pub(super) moving_factor: u64,
    pub(super) created_at_unix_micros: u64,
    pub(super) updated_at_unix_micros: u64,
    pub(super) favorite: bool,
    pub(super) group: String,
    pub(super) icon_key: String,
}

pub(super) fn parse_account(record: &Record) -> NativeResult<AccountScalars> {
    if record.url.as_str() != RECORD_MARKER || record.username.is_empty() {
        return Err(NativeError::InvalidParameter);
    }
    if record.title.len() > MAX_ISSUER_BYTES
        || record.username.len() > MAX_ACCOUNT_NAME_BYTES
        || !record.title.is_char_boundary(record.title.len())
        || !record.username.is_char_boundary(record.username.len())
    {
        return Err(NativeError::InvalidLength);
    }
    let fields: Vec<&str> = record.notes.split(';').collect();
    if fields.len() != 10 || fields[0] != CONFIGURATION_MAGIC {
        return Err(NativeError::InvalidParameter);
    }
    let account_type = match fields[1] {
        "T" => 0,
        "H" => 1,
        _ => return Err(NativeError::InvalidParameter),
    };
    let flags: u8 = parse_number(fields[7])?;
    if flags & !1 != 0 {
        return Err(NativeError::InvalidParameter);
    }
    let group = decode_component(fields[8], MAX_GROUP_BYTES)?;
    let icon_key = decode_component(fields[9], MAX_ICON_KEY_BYTES)?;
    validate_display_value(&group, MAX_GROUP_BYTES)?;
    validate_display_value(&icon_key, MAX_ICON_KEY_BYTES)?;
    let account = AccountScalars {
        account_type,
        algorithm_id: parse_number(fields[2])?,
        digits: parse_number(fields[3])?,
        moving_factor: parse_number(fields[4])?,
        created_at_unix_micros: parse_number(fields[5])?,
        updated_at_unix_micros: parse_number(fields[6])?,
        favorite: flags == 1,
        group,
        icon_key,
    };
    validate_account_scalars(
        account.account_type,
        account.algorithm_id,
        account.digits,
        account.moving_factor,
        account.created_at_unix_micros,
        account.updated_at_unix_micros,
    )?;
    Ok(account)
}

fn validate_account_scalars(
    account_type: u8,
    algorithm_id: u32,
    digits: u8,
    moving_factor: u64,
    created_at_unix_micros: u64,
    updated_at_unix_micros: u64,
) -> NativeResult {
    let valid_type = account_type <= 1;
    let valid_algorithm = matches!(algorithm_id, 0..=2);
    let valid_digits = (6..=8).contains(&digits);
    let valid_factor = if account_type == 0 {
        (1..=300).contains(&moving_factor)
    } else {
        moving_factor <= MAX_HOTP_COUNTER
    };
    let valid_timestamps = created_at_unix_micros > 0
        && created_at_unix_micros <= MAX_DART_DATETIME_UNIX_MICROS
        && updated_at_unix_micros >= created_at_unix_micros
        && updated_at_unix_micros <= MAX_DART_DATETIME_UNIX_MICROS;
    if !valid_type || !valid_algorithm || !valid_digits || !valid_factor || !valid_timestamps {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn validate_display_value(value: &str, maximum: usize) -> NativeResult {
    if value.len() > maximum
        || value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn encode_component(value: &str) -> NativeResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(value.as_bytes()))
}

fn decode_component(value: &str, maximum: usize) -> NativeResult<String> {
    if value.len() > maximum.saturating_mul(2) {
        return Err(NativeError::InvalidLength);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| NativeError::InvalidParameter)?;
    if bytes.len() > maximum {
        return Err(NativeError::InvalidLength);
    }
    String::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)
}

fn push_text(output: &mut Vec<u8>, value: &str, maximum: usize) -> NativeResult {
    if value.len() > maximum || value.len() > u16::MAX as usize {
        return Err(NativeError::InvalidLength);
    }
    output.extend_from_slice(&(value.len() as u16).to_le_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn push_u32(output: &mut Vec<u8>, value: usize) -> NativeResult {
    output.extend_from_slice(
        &u32::try_from(value)
            .map_err(|_| NativeError::InvalidLength)?
            .to_le_bytes(),
    );
    Ok(())
}

fn parse_number<T: std::str::FromStr>(value: &str) -> NativeResult<T> {
    value.parse().map_err(|_| NativeError::InvalidParameter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_marker_is_rejected_by_extended_parser() {
        let record = Record {
            id: [1_u8; format::RECORD_ID_BYTES],
            revision: 1,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            title: "issuer".to_owned().into(),
            username: "account".to_owned().into(),
            url: "cvt.authenticator.v1".to_owned().into(),
            hint: String::new().into(),
            notes: String::new().into(),
            password_nonce: [0_u8; format::NONCE_BYTES],
            password_ciphertext: vec![0_u8; format::TAG_BYTES],
        };
        assert_eq!(
            encode_index(&[record]).err(),
            Some(NativeError::InvalidParameter)
        );
    }

    #[test]
    fn component_encoding_is_delimiter_safe() {
        let value = "团队;blue";
        let encoded = encode_component(value).unwrap();
        assert!(!encoded.contains(';'));
        assert_eq!(decode_component(&encoded, 64).unwrap(), value);
    }

    #[test]
    fn valid_record_projection_contains_metadata_without_secret() {
        let record = Record {
            id: [7_u8; format::RECORD_ID_BYTES],
            revision: 3,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 2,
            title: "Example".to_owned().into(),
            username: "alice@example.test".to_owned().into(),
            url: RECORD_MARKER.to_owned().into(),
            hint: String::new().into(),
            notes: format!(
                "{CONFIGURATION_MAGIC};T;2;6;30;1000000;2000000;1;{};{}",
                encode_component("Personal").unwrap(),
                encode_component("example").unwrap(),
            )
            .into(),
            password_nonce: [8_u8; format::NONCE_BYTES],
            password_ciphertext: vec![0xAA_u8; format::TAG_BYTES + 32],
        };
        let output = encode_index(&[record]).unwrap();
        assert_eq!(&output[..8], INDEX_MAGIC);
        assert!(!output.windows(4).any(|window| window == b"seed"));
    }

    #[test]
    fn malformed_notes_fail_closed() {
        let mut record = Record {
            id: [9_u8; format::RECORD_ID_BYTES],
            revision: 1,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            title: String::new().into(),
            username: "account".to_owned().into(),
            url: RECORD_MARKER.to_owned().into(),
            hint: String::new().into(),
            notes: "CVTAUTH1;T;2;6;30;1;1;-".to_owned().into(),
            password_nonce: [0_u8; format::NONCE_BYTES],
            password_ciphertext: vec![0_u8; format::TAG_BYTES],
        };
        assert_eq!(
            encode_index(&[record.clone()]).err(),
            Some(NativeError::InvalidParameter)
        );
        record.notes = "CVTAUEX1;T;2;6;999;1;1;0;;".to_owned().into();
        assert_eq!(
            encode_index(&[record]).err(),
            Some(NativeError::InvalidParameter)
        );
    }
}
