use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};

use super::format::{self, Record};
use super::session::{self, RecordDetails};

const INDEX_MAGIC: &[u8; 8] = b"CVTAUTN1";
const RECORD_MARKER: &str = "cvt.authenticator.v1";
const CONFIGURATION_MAGIC: &str = "CVTAUTH1";
const MAX_ISSUER_BYTES: usize = 128;
const MAX_ACCOUNT_NAME_BYTES: usize = 256;
const MAX_DART_DATETIME_UNIX_MICROS: u64 = 8_640_000_000_000_000_000;

pub(super) struct UpsertAccount {
    pub(super) issuer_handle: u64,
    pub(super) account_name_handle: u64,
    pub(super) account_type: u8,
    pub(super) algorithm_id: u32,
    pub(super) digits: u8,
    pub(super) moving_factor: u64,
    pub(super) created_at_unix_micros: u64,
    pub(super) updated_at_unix_micros: u64,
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
    let account_type = if request.account_type == 0 { "T" } else { "H" };
    let notes = Zeroizing::new(format!(
        "{CONFIGURATION_MAGIC};{account_type};{};{};{};{};{};-",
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
    let mut output = Vec::with_capacity(12 + records.len() * 57);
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
        output.push(u8::from(!record.title.is_empty()) | 0x02);
    }
    Ok(output)
}

struct AccountScalars {
    account_type: u8,
    algorithm_id: u32,
    digits: u8,
    moving_factor: u64,
    created_at_unix_micros: u64,
    updated_at_unix_micros: u64,
}

fn parse_account(record: &Record) -> NativeResult<AccountScalars> {
    if record.url.as_str() != RECORD_MARKER || record.username.is_empty() {
        return Err(NativeError::InvalidParameter);
    }
    let fields: Vec<&str> = record.notes.split(';').collect();
    if fields.len() != 8 || fields[0] != CONFIGURATION_MAGIC || fields[7] != "-" {
        return Err(NativeError::InvalidParameter);
    }
    let account_type = match fields[1] {
        "T" => 0,
        "H" => 1,
        _ => return Err(NativeError::InvalidParameter),
    };
    let account = AccountScalars {
        account_type,
        algorithm_id: parse_number(fields[2])?,
        digits: parse_number(fields[3])?,
        moving_factor: parse_number(fields[4])?,
        created_at_unix_micros: parse_number(fields[5])?,
        updated_at_unix_micros: parse_number(fields[6])?,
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
        moving_factor <= 0x7fff_ffff_ffff_ffff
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

fn parse_number<T: std::str::FromStr>(value: &str) -> NativeResult<T> {
    value.parse().map_err(|_| NativeError::InvalidParameter)
}

fn push_u32(output: &mut Vec<u8>, value: usize) -> NativeResult {
    output.extend_from_slice(
        &u32::try_from(value)
            .map_err(|_| NativeError::InvalidLength)?
            .to_le_bytes(),
    );
    Ok(())
}
