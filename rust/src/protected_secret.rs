use std::char::decode_utf16;
use std::io::Write as _;
use std::slice;
use std::str;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{self, AeadRequest};
use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::mac::{self, HmacAlgorithm};
use crate::password_kdf::{self, SecureArgon2idParams};
use crate::secure_memory::{MemoryProtection, SecureRegion};

const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;
const MAX_BINARY_KEY_BYTES: usize = 4 * 1024;
const MAX_PROTECTED_VALUES: usize = 2048;
const MAX_KEY_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_KDF_CONTEXT_BYTES: usize = 1024;
const MIN_DERIVED_KEY_FILE_BYTES: usize = 32;
const MAX_DERIVED_KEY_FILE_BYTES: usize = 1024 * 1024;
const MAX_HKDF_SHA256_OUTPUT_BYTES: usize = 255 * 32;
const CRYPTO_SECRET_DOMAIN: &[u8] = b"cipher_vault_crypto_secret_v1";
const KEY_FILE_SALT_DOMAIN: &[u8] = b"cipher-vault/derived-key-file/v1/salt";
const KEY_FILE_EXPAND_DOMAIN: &[u8] = b"cipher-vault/derived-key-file/v1/expand";
const SALTED_PASSWORD_PREFIX: &[u8] = b"vspwd1:argon2id-v19";
const MIN_SALTED_PASSWORD_SALT_BYTES: usize = 16;
const MAX_SALTED_PASSWORD_SALT_BYTES: usize = 16 * 1024;
const SALTED_PASSWORD_OUTPUT_BYTES: usize = 32;
const GENERATED_PASSWORD_MIN_SCALARS: usize = 12;
const GENERATED_PASSWORD_MAX_SCALARS: usize = 128;
const CREDENTIAL_EDIT_INITIAL_CAPACITY: usize = 64;
const GENERATED_LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const GENERATED_UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const GENERATED_DIGITS: &[u8] = b"23456789";
const GENERATED_SYMBOLS: &[u8] = b"!#$%&*+-.:=?@^_~";
const GENERATED_ALPHABET: &[u8] =
    b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*+-.:=?@^_~";

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProtectedSecretKind {
    CredentialText = 1,
    BinaryKey = 2,
}

pub(crate) struct DeriveArgon2idKeyRequest {
    pub(crate) credential_handle: u64,
    pub(crate) salt: *const u8,
    pub(crate) salt_len: usize,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
    pub(crate) output_len: usize,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_key_protection: *mut u8,
    pub(crate) output_workspace_protection: *mut u8,
}

pub(crate) struct DeriveCryptoArgon2idKeyRequest {
    pub(crate) credential_handle: u64,
    pub(crate) key_file: *const u8,
    pub(crate) key_file_len: usize,
    pub(crate) salt: *const u8,
    pub(crate) salt_len: usize,
    pub(crate) context: *const u8,
    pub(crate) context_len: usize,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
    pub(crate) output_len: usize,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_key_protection: *mut u8,
    pub(crate) output_workspace_protection: *mut u8,
}

pub(crate) struct DeriveHkdfKeyRequest {
    pub(crate) key_handle: u64,
    pub(crate) salt: *const u8,
    pub(crate) salt_len: usize,
    pub(crate) info: *const u8,
    pub(crate) info_len: usize,
    pub(crate) output_len: usize,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_protection: *mut u8,
}

pub(crate) struct DeriveKeyFileMaterialRequest {
    pub(crate) credential_handle: u64,
    pub(crate) salt_text: *const u8,
    pub(crate) salt_text_len: usize,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) requested_output_len: usize,
    pub(crate) output_len: *mut usize,
    pub(crate) output_workspace_protection: *mut u8,
}

pub(crate) struct DeriveSaltedPasswordDefinitionRequest {
    pub(crate) credential_handle: u64,
    pub(crate) salt: *const u8,
    pub(crate) salt_len: usize,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) output_len: *mut usize,
    pub(crate) output_workspace_protection: *mut u8,
}

pub(crate) struct ProcessAeadKeyRequest {
    pub(crate) key_handle: u64,
    pub(crate) key_offset: usize,
    pub(crate) algorithm_id: u32,
    pub(crate) encrypt: bool,
    pub(crate) nonce: *const u8,
    pub(crate) nonce_len: usize,
    pub(crate) associated_data: *const u8,
    pub(crate) associated_data_len: usize,
    pub(crate) input: *const u8,
    pub(crate) input_len: usize,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) output_len: *mut usize,
}

pub(crate) struct CalculateHmacKeyRequest {
    pub(crate) key_handle: u64,
    pub(crate) algorithm_id: u32,
    pub(crate) input: *const u8,
    pub(crate) input_len: usize,
    pub(crate) output: *mut u8,
    pub(crate) output_len: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CredentialEditResult {
    pub(crate) utf16_len: usize,
    pub(crate) scalar_len: usize,
    pub(crate) cursor_scalar_offset: usize,
}

impl ProtectedSecretKind {
    const fn max_capacity(self) -> usize {
        match self {
            Self::CredentialText => MAX_CREDENTIAL_BYTES,
            Self::BinaryKey => MAX_BINARY_KEY_BYTES,
        }
    }
}

struct ProtectedSecret {
    kind: ProtectedSecretKind,
    max_capacity: usize,
    revoked: AtomicBool,
    operation_lock: Mutex<()>,
    region: Mutex<SecureRegion>,
}

impl ProtectedSecret {
    fn new(kind: ProtectedSecretKind, region: SecureRegion) -> Self {
        let max_capacity = region.capacity();
        Self::with_max_capacity(kind, region, max_capacity)
    }

    fn credential(region: SecureRegion, max_capacity: usize) -> Self {
        Self::with_max_capacity(ProtectedSecretKind::CredentialText, region, max_capacity)
    }

    fn with_max_capacity(
        kind: ProtectedSecretKind,
        region: SecureRegion,
        max_capacity: usize,
    ) -> Self {
        debug_assert!(region.capacity() <= max_capacity);
        Self {
            kind,
            max_capacity,
            revoked: AtomicBool::new(false),
            operation_lock: Mutex::new(()),
            region: Mutex::new(region),
        }
    }

    fn begin_operation(&self) -> NativeResult<MutexGuard<'_, ()>> {
        let guard = self
            .operation_lock
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(NativeError::InvalidHandle);
        }
        Ok(guard)
    }

    fn revoke(&self) -> NativeResult {
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        self.revoked.store(true, Ordering::Release);
        Ok(())
    }

    fn require_kind(&self, expected: ProtectedSecretKind) -> NativeResult {
        if self.kind == expected {
            Ok(())
        } else {
            Err(NativeError::InvalidHandle)
        }
    }
}

static PROTECTED_TABLE: OnceLock<Mutex<HandleTable<ProtectedSecret>>> = OnceLock::new();
#[cfg(test)]
thread_local! {
    static TEST_INSERT_FAILURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn fail_next_insert() {
    TEST_INSERT_FAILURES.set(1);
}

fn protected_table() -> &'static Mutex<HandleTable<ProtectedSecret>> {
    PROTECTED_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_PROTECTED_VALUES)))
}

pub(crate) fn create_credential_utf16(
    input: *const u16,
    input_len: usize,
    max_utf8_bytes: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> NativeResult {
    if output_handle.is_null() || output_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    validate_capacity(ProtectedSecretKind::CredentialText, max_utf8_bytes)?;
    if input_len > max_utf8_bytes || (input_len > 0 && input.is_null()) {
        return Err(NativeError::InvalidLength);
    }
    let input = input_u16_slice(input, input_len);
    let utf8_len = utf8_length(input)?;
    if utf8_len > max_utf8_bytes {
        return Err(NativeError::InvalidLength);
    }
    let mut region = SecureRegion::allocate(initial_credential_capacity(utf8_len, max_utf8_bytes))?;
    region.with_initialized_mut(utf8_len, |output| transcode_utf16(input, output))?;
    let protection = region.protection();
    let handle = insert(ProtectedSecret::credential(region, max_utf8_bytes))?;
    write_outputs(handle, protection, output_handle, output_protection);
    Ok(())
}

pub(crate) fn create_credential_utf8(
    input: *const u8,
    input_len: usize,
    max_utf8_bytes: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> NativeResult {
    if output_handle.is_null() || output_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    validate_capacity(ProtectedSecretKind::CredentialText, max_utf8_bytes)?;
    if input_len > max_utf8_bytes || (input_len > 0 && input.is_null()) {
        return Err(NativeError::InvalidLength);
    }
    let input = input_u8_slice(input, input_len);
    str::from_utf8(input).map_err(|_| NativeError::InvalidParameter)?;
    let mut region =
        SecureRegion::allocate(initial_credential_capacity(input_len, max_utf8_bytes))?;
    region.with_initialized_mut(input_len, |output| {
        output.copy_from_slice(input);
        Ok(())
    })?;
    let protection = region.protection();
    let handle = insert(ProtectedSecret::credential(region, max_utf8_bytes))?;
    write_outputs(handle, protection, output_handle, output_protection);
    Ok(())
}

pub(crate) fn generate_credential_password(
    scalar_len: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> NativeResult {
    if output_handle.is_null() || output_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(GENERATED_PASSWORD_MIN_SCALARS..=GENERATED_PASSWORD_MAX_SCALARS).contains(&scalar_len) {
        return Err(NativeError::InvalidLength);
    }
    let mut region = SecureRegion::allocate(scalar_len)?;
    region.with_initialized_mut(scalar_len, |output| {
        let required = [
            GENERATED_LOWER,
            GENERATED_UPPER,
            GENERATED_DIGITS,
            GENERATED_SYMBOLS,
        ];
        for (index, alphabet) in required.iter().enumerate() {
            output[index] = sample_ascii(alphabet)?;
        }
        for value in output.iter_mut().skip(required.len()) {
            *value = sample_ascii(GENERATED_ALPHABET)?;
        }
        for index in (1..output.len()).rev() {
            let swap = sample_bounded(index + 1)?;
            output.swap(index, swap);
        }
        Ok(())
    })?;
    let protection = region.protection();
    let handle = insert(ProtectedSecret::new(
        ProtectedSecretKind::CredentialText,
        region,
    ))?;
    write_outputs(handle, protection, output_handle, output_protection);
    Ok(())
}

fn sample_ascii(alphabet: &[u8]) -> NativeResult<u8> {
    Ok(alphabet[sample_bounded(alphabet.len())?])
}

fn sample_bounded(upper_bound: usize) -> NativeResult<usize> {
    let limit = (u16::from(u8::MAX) + 1) / upper_bound as u16 * upper_bound as u16;
    loop {
        let mut byte = [0_u8; 1];
        getrandom::getrandom(&mut byte).map_err(|_| NativeError::CryptoFailure)?;
        if u16::from(byte[0]) < limit {
            return Ok(usize::from(byte[0]) % upper_bound);
        }
    }
}

pub(crate) fn duplicate(
    handle: u64,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> NativeResult {
    if output_handle.is_null() || output_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    let source = get(handle)?;
    let _operation = source.begin_operation()?;
    let duplicate_region = source
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .duplicate()?;
    let protection = duplicate_region.protection();
    let duplicate_handle = insert(ProtectedSecret::with_max_capacity(
        source.kind,
        duplicate_region,
        source.max_capacity,
    ))?;
    write_outputs(
        duplicate_handle,
        protection,
        output_handle,
        output_protection,
    );
    Ok(())
}

pub(crate) fn edit_credential_scalar_range(
    handle: u64,
    start: usize,
    end: usize,
    replacement: *const u16,
    replacement_len: usize,
) -> NativeResult<CredentialEditResult> {
    if start > end
        || replacement_len > MAX_CREDENTIAL_BYTES
        || (replacement_len > 0 && replacement.is_null())
    {
        return Err(NativeError::InvalidLength);
    }
    let replacement = input_u16_slice(replacement, replacement_len);
    let replacement_utf8_len = utf8_length(replacement)?;
    let replacement_scalar_len = decode_utf16(replacement.iter().copied()).count();
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    let mut region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let (start_byte, end_byte, current_scalar_len) = region.with_bytes(|bytes| {
        let text = str::from_utf8(bytes).map_err(|_| NativeError::CryptoFailure)?;
        let scalar_len = text.chars().count();
        if end > scalar_len {
            return Err(NativeError::InvalidLength);
        }
        Ok((
            scalar_offset_to_byte_index(text, start)?,
            scalar_offset_to_byte_index(text, end)?,
            scalar_len,
        ))
    })?;
    let retained_utf8_len = region
        .len()
        .checked_sub(end_byte - start_byte)
        .ok_or(NativeError::InvalidLength)?;
    let next_utf8_len = retained_utf8_len
        .checked_add(replacement_utf8_len)
        .ok_or(NativeError::InvalidLength)?;
    if next_utf8_len > secret.max_capacity {
        return Err(NativeError::InvalidLength);
    }
    if next_utf8_len > region.capacity() {
        let current_capacity = region.capacity();
        let preferred =
            credential_growth_capacity(current_capacity, next_utf8_len, secret.max_capacity);
        match region.ensure_capacity(preferred) {
            Err(NativeError::MemoryLockUnavailable) if preferred > next_utf8_len => {
                // Spare capacity is optional. The exact replacement must still
                // meet the same protection requirement before any edit.
                region.ensure_capacity(next_utf8_len)?;
            }
            result => result?,
        }
    }
    region.replace_range_with(start_byte, end_byte, replacement_utf8_len, |output| {
        transcode_utf16(replacement, output)
            .expect("replacement was prevalidated and output is exact")
    })?;
    let utf16_len = region.with_bytes(|bytes| {
        str::from_utf8(bytes)
            .map(|text| text.encode_utf16().count())
            .map_err(|_| NativeError::CryptoFailure)
    })?;
    Ok(CredentialEditResult {
        utf16_len,
        scalar_len: current_scalar_len - (end - start) + replacement_scalar_len,
        cursor_scalar_offset: start + replacement_scalar_len,
    })
}

pub(crate) fn edit_credential_scalar(
    handle: u64,
    start: usize,
    end: usize,
    scalar: u32,
) -> NativeResult<CredentialEditResult> {
    let character = char::from_u32(scalar).ok_or(NativeError::InvalidParameter)?;
    let mut replacement = [0_u16; 2];
    let replacement = character.encode_utf16(&mut replacement);
    edit_credential_scalar_range(handle, start, end, replacement.as_ptr(), replacement.len())
}

pub(crate) fn compact_credential(handle: u64) -> NativeResult {
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .compact()
}

pub(crate) fn metadata(
    handle: u64,
    output_kind: *mut u8,
    output_utf8_len: *mut usize,
    output_utf16_len: *mut usize,
    output_scalar_len: *mut usize,
    output_protection: *mut u8,
) -> NativeResult {
    if output_kind.is_null()
        || output_utf8_len.is_null()
        || output_utf16_len.is_null()
        || output_scalar_len.is_null()
        || output_protection.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let (utf8_len, utf16_len, scalar_len) = region.with_bytes(|bytes| {
        if secret.kind != ProtectedSecretKind::CredentialText {
            return Ok((bytes.len(), 0, 0));
        }
        // A corrupted buffer is reported as a crypto failure instead of panicking,
        // so the FFI boundary stays panic-free.
        let text = str::from_utf8(bytes).map_err(|_| NativeError::CryptoFailure)?;
        Ok((
            bytes.len(),
            text.encode_utf16().count(),
            text.chars().count(),
        ))
    })?;
    // SAFETY: all output pointers were validated above.
    unsafe {
        output_kind.write(secret.kind as u8);
        output_utf8_len.write(utf8_len);
        output_utf16_len.write(utf16_len);
        output_scalar_len.write(scalar_len);
        output_protection.write(region.protection().code());
    }
    Ok(())
}

pub(crate) fn credential_strength(handle: u64, output_score: *mut u8) -> NativeResult {
    if output_score.is_null() {
        return Err(NativeError::NullPointer);
    }
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let score = region.with_bytes(|bytes| {
        str::from_utf8(bytes)
            .map(estimate_credential_strength)
            .map_err(|_| NativeError::CryptoFailure)
    })?;
    // SAFETY: the caller supplied writable storage for one score byte.
    unsafe { output_score.write(score) };
    Ok(())
}

fn estimate_credential_strength(text: &str) -> u8 {
    if is_common_credential(text) || resembles_short_numeric_date(text.as_bytes()) {
        return 0;
    }
    let mut scalar_count = 0_usize;
    let mut class_mask = 0_u8;
    let mut seen = [0_u64; 4];
    let mut unique_estimate = 0_usize;
    let mut repeated_adjacent = 0_usize;
    let mut previous = None;
    for character in text.chars() {
        scalar_count += 1;
        class_mask |= if character.is_lowercase() {
            1
        } else if character.is_uppercase() {
            2
        } else if character.is_numeric() {
            4
        } else if character.is_alphanumeric() {
            8
        } else {
            16
        };
        let hash = (character as u32).wrapping_mul(0x9e37_79b1);
        let bit = (hash & 0xff) as usize;
        let mask = 1_u64 << (bit & 63);
        if seen[bit >> 6] & mask == 0 {
            seen[bit >> 6] |= mask;
            unique_estimate += 1;
        }
        if previous == Some(character) {
            repeated_adjacent += 1;
        }
        previous = Some(character);
    }
    if scalar_count < 8 || unique_estimate < 4 {
        return 0;
    }
    let classes = class_mask.count_ones();
    let mut score = 1_u8;
    if (scalar_count >= 12 && unique_estimate >= 6) || (scalar_count >= 20 && unique_estimate >= 10)
    {
        score = 2;
    }
    if scalar_count >= 16 && classes >= 3 && unique_estimate >= 8 {
        score = 3;
    }
    if scalar_count >= 24 && classes >= 3 && unique_estimate >= 12 {
        score = 4;
    }
    if repeated_adjacent.saturating_mul(3) > scalar_count {
        score = score.saturating_sub(1);
    }
    if contains_keyboard_sequence(text.as_bytes()) || has_repeated_token(text.as_bytes()) {
        score = score.min(1);
    }
    score
}

fn is_common_credential(text: &str) -> bool {
    const COMMON: &[&str] = &[
        "password",
        "password123",
        "qwerty",
        "qwerty123",
        "12345678",
        "123456789",
        "letmein",
        "admin123",
        "welcome",
        "iloveyou",
        "monkey",
        "dragon",
        "sunshine",
        "abc123",
        "11111111",
    ];
    COMMON
        .iter()
        .any(|candidate| text.eq_ignore_ascii_case(candidate))
}

fn resembles_short_numeric_date(bytes: &[u8]) -> bool {
    (6..=10).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_digit)
}

fn contains_keyboard_sequence(bytes: &[u8]) -> bool {
    const SEQUENCES: &[&[u8]] = &[
        b"qwerty", b"asdfgh", b"zxcvbn", b"123456", b"654321", b"abcdef", b"fedcba",
    ];
    SEQUENCES.iter().any(|sequence| {
        bytes.windows(sequence.len()).any(|window| {
            window
                .iter()
                .zip(sequence.iter())
                .all(|(actual, expected)| actual.to_ascii_lowercase() == *expected)
        })
    })
}

fn has_repeated_token(bytes: &[u8]) -> bool {
    let maximum_period = 8.min(bytes.len() / 2);
    (1..=maximum_period).any(|period| {
        bytes.len().is_multiple_of(period)
            && bytes[period..]
                .iter()
                .enumerate()
                .all(|(index, byte)| *byte == bytes[index % period])
    })
}

pub(crate) fn equals(left: u64, right: u64, output_equal: *mut u8) -> NativeResult {
    if output_equal.is_null() {
        return Err(NativeError::NullPointer);
    }
    if left == right {
        let secret = get(left)?;
        let _operation = secret.begin_operation()?;
        // SAFETY: the caller supplied a validated writable result pointer.
        unsafe { output_equal.write(1) };
        return Ok(());
    }
    let (first, second, left_is_first) = if left < right {
        (get(left)?, get(right)?, true)
    } else {
        (get(right)?, get(left)?, false)
    };
    let _first_operation = first.begin_operation()?;
    let _second_operation = second.begin_operation()?;
    let first_region = first
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let second_region = second
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let (left_secret, right_secret) = if left_is_first {
        (&first, &second)
    } else {
        (&second, &first)
    };
    let equal = left_secret.kind == right_secret.kind
        && compare_regions(
            if left_is_first {
                &first_region
            } else {
                &second_region
            },
            if left_is_first {
                &second_region
            } else {
                &first_region
            },
        );
    // SAFETY: the caller supplied a validated writable result pointer.
    unsafe { output_equal.write(u8::from(equal)) };
    Ok(())
}

pub(crate) fn derive_argon2id_key(request: DeriveArgon2idKeyRequest) -> NativeResult {
    if request.output_handle.is_null()
        || request.output_key_protection.is_null()
        || request.output_workspace_protection.is_null()
        || (request.salt_len > 0 && request.salt.is_null())
    {
        return Err(NativeError::NullPointer);
    }
    validate_capacity(ProtectedSecretKind::BinaryKey, request.output_len)?;
    let salt = input_u8_slice(request.salt, request.salt_len);
    let credential = get(request.credential_handle)?;
    let _operation = credential.begin_operation()?;
    credential.require_kind(ProtectedSecretKind::CredentialText)?;
    let mut output_region = SecureRegion::allocate(request.output_len)?;
    let key_protection = output_region.protection();
    let workspace_protection = credential
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(|password| {
            password_kdf::derive_argon2id_secure_with_normalization(
                password,
                salt,
                SecureArgon2idParams {
                    memory_kib: request.memory_kib,
                    iterations: request.iterations,
                    parallelism: request.parallelism,
                    output_len: request.output_len,
                },
                &mut output_region,
                password_kdf::PasswordNormalization::Nfc,
            )
        })?;
    let handle = insert(ProtectedSecret::new(
        ProtectedSecretKind::BinaryKey,
        output_region,
    ))?;
    // SAFETY: all output pointers were validated above.
    unsafe {
        request.output_handle.write(handle);
        request.output_key_protection.write(key_protection.code());
        request
            .output_workspace_protection
            .write(workspace_protection.code());
    }
    Ok(())
}

pub(crate) fn derive_crypto_argon2id_key(request: DeriveCryptoArgon2idKeyRequest) -> NativeResult {
    if request.output_handle.is_null()
        || request.output_key_protection.is_null()
        || request.output_workspace_protection.is_null()
        || (request.key_file_len > 0 && request.key_file.is_null())
        || (request.salt_len > 0 && request.salt.is_null())
        || (request.context_len > 0 && request.context.is_null())
    {
        return Err(NativeError::NullPointer);
    }
    if request.key_file_len > MAX_KEY_FILE_BYTES
        || request.context_len > MAX_KDF_CONTEXT_BYTES
        || request.salt_len > MAX_KDF_CONTEXT_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    validate_capacity(ProtectedSecretKind::BinaryKey, request.output_len)?;
    let key_file = input_u8_slice(request.key_file, request.key_file_len);
    let salt = input_u8_slice(request.salt, request.salt_len);
    let context = input_u8_slice(request.context, request.context_len);
    let mut purpose_salt = Sha256::new()
        .chain_update(salt)
        .chain_update([0_u8])
        .chain_update(context)
        .finalize();
    let mut key_file_digest = (!key_file.is_empty()).then(|| Sha256::digest(key_file));

    let derive = |credential: &[u8]| {
        let normalized_credential =
            password_kdf::normalize_password(credential, password_kdf::PasswordNormalization::Nfc)?;
        let digest_len = key_file_digest.as_ref().map_or(0, |digest| digest.len());
        let composite_len = CRYPTO_SECRET_DOMAIN
            .len()
            .checked_add(1)
            .and_then(|length| length.checked_add(normalized_credential.len()))
            .and_then(|length| length.checked_add(1))
            .and_then(|length| length.checked_add(digest_len))
            .ok_or(NativeError::InvalidLength)?;
        let mut composite = SecureRegion::allocate(composite_len)?;
        composite.with_initialized_mut(composite_len, |output| {
            let mut offset = 0;
            output[offset..offset + CRYPTO_SECRET_DOMAIN.len()]
                .copy_from_slice(CRYPTO_SECRET_DOMAIN);
            offset += CRYPTO_SECRET_DOMAIN.len() + 1;
            output[offset..offset + normalized_credential.len()]
                .copy_from_slice(&normalized_credential);
            offset += normalized_credential.len() + 1;
            if let Some(digest) = key_file_digest.as_ref() {
                output[offset..offset + digest.len()].copy_from_slice(digest);
            }
            Ok(())
        })?;
        let composite_protection = composite.protection();
        let mut output_region = SecureRegion::allocate(request.output_len)?;
        let key_protection = output_region.protection();
        let argon_protection = composite.with_bytes(|password| {
            password_kdf::derive_argon2id_secure(
                password,
                purpose_salt.as_slice(),
                SecureArgon2idParams {
                    memory_kib: request.memory_kib,
                    iterations: request.iterations,
                    parallelism: request.parallelism,
                    output_len: request.output_len,
                },
                &mut output_region,
            )
        })?;
        Ok((
            output_region,
            key_protection,
            weaker_protection(composite_protection, argon_protection),
        ))
    };

    let derived = if request.credential_handle == 0 {
        derive(&[])
    } else {
        with_credential_bytes(request.credential_handle, derive)
    };
    purpose_salt.zeroize();
    if let Some(digest) = key_file_digest.as_mut() {
        digest.zeroize();
    }
    let (output_region, key_protection, workspace_protection) = derived?;
    let handle = insert(ProtectedSecret::new(
        ProtectedSecretKind::BinaryKey,
        output_region,
    ))?;
    // SAFETY: all output pointers were validated above.
    unsafe {
        request.output_handle.write(handle);
        request.output_key_protection.write(key_protection.code());
        request
            .output_workspace_protection
            .write(workspace_protection.code());
    }
    Ok(())
}

pub(crate) fn derive_hkdf_key(request: DeriveHkdfKeyRequest) -> NativeResult {
    if request.output_handle.is_null()
        || request.output_protection.is_null()
        || (request.salt_len > 0 && request.salt.is_null())
        || (request.info_len > 0 && request.info.is_null())
    {
        return Err(NativeError::NullPointer);
    }
    if request.salt_len > MAX_KDF_CONTEXT_BYTES || request.info_len > MAX_KDF_CONTEXT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    validate_capacity(ProtectedSecretKind::BinaryKey, request.output_len)?;
    let salt = input_u8_slice(request.salt, request.salt_len);
    let info = input_u8_slice(request.info, request.info_len);
    let source = get(request.key_handle)?;
    let _operation = source.begin_operation()?;
    source.require_kind(ProtectedSecretKind::BinaryKey)?;
    let mut output_region = SecureRegion::allocate(request.output_len)?;
    let protection = output_region.protection();
    source
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(|key| {
            output_region.with_initialized_mut(request.output_len, |output| {
                Hkdf::<Sha256>::new((!salt.is_empty()).then_some(salt), key)
                    .expand(info, output)
                    .map_err(|_| NativeError::InvalidLength)
            })
        })?;
    let handle = insert(ProtectedSecret::new(
        ProtectedSecretKind::BinaryKey,
        output_region,
    ))?;
    // SAFETY: output pointers were validated above.
    unsafe {
        request.output_handle.write(handle);
        request.output_protection.write(protection.code());
    }
    Ok(())
}

pub(crate) fn derive_key_file_material(request: DeriveKeyFileMaterialRequest) -> NativeResult {
    if request.output_workspace_protection.is_null()
        || request.output_len.is_null()
        || request.salt_text.is_null()
        || (request.output_capacity > 0 && request.output.is_null())
    {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: both output metadata pointers were validated above.
    unsafe {
        request.output_len.write(0);
        request.output_workspace_protection.write(0);
    }
    if request.salt_text_len == 0
        || request.salt_text_len > 4 * 1024
        || !(MIN_DERIVED_KEY_FILE_BYTES..=MAX_DERIVED_KEY_FILE_BYTES)
            .contains(&request.requested_output_len)
    {
        return Err(NativeError::InvalidLength);
    }
    let query_only = request.output_capacity == 0 && request.output.is_null();
    if query_only {
        // The requested length is known before KDF work starts, so callers can
        // size their buffer without ever handing Rust an undersized allocation.
        unsafe { request.output_len.write(request.requested_output_len) };
        return Err(NativeError::BufferTooSmall);
    }
    if request.output_capacity < request.requested_output_len {
        return Err(NativeError::BufferTooSmall);
    }
    if request.output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let salt_text = input_u8_slice(request.salt_text, request.salt_text_len);
    str::from_utf8(salt_text).map_err(|_| NativeError::InvalidParameter)?;
    let mut purpose_salt = Sha256::new()
        .chain_update(KEY_FILE_SALT_DOMAIN)
        .chain_update([0_u8])
        .chain_update(salt_text)
        .finalize();
    let credential = get(request.credential_handle)?;
    let _operation = credential.begin_operation()?;
    credential.require_kind(ProtectedSecretKind::CredentialText)?;
    let mut root_key = SecureRegion::allocate(64)?;
    let root_protection = root_key.protection();
    let workspace_protection = credential
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(|password| {
            let normalized = password_kdf::normalize_password(
                password,
                password_kdf::PasswordNormalization::Nfc,
            )?;
            let text = str::from_utf8(&normalized).map_err(|_| NativeError::CryptoFailure)?;
            if text.trim().is_empty() {
                return Err(NativeError::InvalidParameter);
            }
            password_kdf::derive_argon2id_secure(
                &normalized,
                purpose_salt.as_slice(),
                SecureArgon2idParams {
                    memory_kib: request.memory_kib,
                    iterations: request.iterations,
                    parallelism: request.parallelism,
                    output_len: 64,
                },
                &mut root_key,
            )
        });
    purpose_salt.zeroize();
    let workspace_protection = workspace_protection?;
    // SAFETY: the capacity and requested output length were validated above;
    // the caller retains exclusive access for the duration of this call.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.requested_output_len) };
    let expanded = root_key.with_bytes(|root| {
        let hkdf = Hkdf::<Sha256>::new(None, root);
        for (chunk_index, chunk) in output.chunks_mut(MAX_HKDF_SHA256_OUTPUT_BYTES).enumerate() {
            let chunk_index = u32::try_from(chunk_index).map_err(|_| NativeError::InvalidLength)?;
            let mut info = Vec::with_capacity(KEY_FILE_EXPAND_DOMAIN.len() + 1 + 4);
            info.extend_from_slice(KEY_FILE_EXPAND_DOMAIN);
            info.push(0);
            info.extend_from_slice(&chunk_index.to_be_bytes());
            let result = hkdf
                .expand(&info, chunk)
                .map_err(|_| NativeError::InvalidLength);
            info.zeroize();
            result?;
        }
        Ok(())
    });
    if let Err(error) = expanded {
        output.zeroize();
        return Err(error);
    }
    // SAFETY: the result pointer was checked before starting the KDF.
    unsafe {
        request.output_len.write(request.requested_output_len);
        request
            .output_workspace_protection
            .write(weaker_protection(root_protection, workspace_protection).code());
    }
    Ok(())
}

pub(crate) fn derive_salted_password_definition(
    request: DeriveSaltedPasswordDefinitionRequest,
) -> NativeResult {
    if request.salt.is_null()
        || request.output.is_null()
        || request.output_len.is_null()
        || request.output_workspace_protection.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    if !(MIN_SALTED_PASSWORD_SALT_BYTES..=MAX_SALTED_PASSWORD_SALT_BYTES)
        .contains(&request.salt_len)
        || request.output_capacity == 0
    {
        return Err(NativeError::InvalidLength);
    }
    let salt = input_u8_slice(request.salt, request.salt_len);
    str::from_utf8(salt).map_err(|_| NativeError::InvalidParameter)?;
    let credential = get(request.credential_handle)?;
    let _operation = credential.begin_operation()?;
    credential.require_kind(ProtectedSecretKind::CredentialText)?;
    let mut derived = SecureRegion::allocate(SALTED_PASSWORD_OUTPUT_BYTES)?;
    let derived_protection = derived.protection();
    let workspace_protection = credential
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(|password| {
            let normalized = password_kdf::normalize_password(
                password,
                password_kdf::PasswordNormalization::Nfc,
            )?;
            let text = str::from_utf8(&normalized).map_err(|_| NativeError::CryptoFailure)?;
            if text.trim().is_empty() {
                return Err(NativeError::InvalidParameter);
            }
            password_kdf::derive_argon2id_secure(
                &normalized,
                salt,
                SecureArgon2idParams {
                    memory_kib: request.memory_kib,
                    iterations: request.iterations,
                    parallelism: request.parallelism,
                    output_len: SALTED_PASSWORD_OUTPUT_BYTES,
                },
                &mut derived,
            )
        })?;

    let mut definition = Vec::with_capacity(request.salt_len.saturating_mul(2).saturating_add(128));
    definition.extend_from_slice(SALTED_PASSWORD_PREFIX);
    write!(
        definition,
        ":{}:{}:{}:",
        request.memory_kib, request.iterations, request.parallelism
    )
    .map_err(|_| NativeError::CryptoFailure)?;
    append_base64_url_no_padding(&mut definition, salt)?;
    definition.push(b':');
    let encoded = derived.with_bytes(|bytes| {
        append_base64_url_no_padding(&mut definition, bytes)?;
        definition.push(b':');
        let mut fingerprint = Sha256::new()
            .chain_update(salt)
            .chain_update(bytes)
            .finalize();
        for byte in &fingerprint[..6] {
            write!(definition, "{byte:02x}").map_err(|_| NativeError::CryptoFailure)?;
        }
        fingerprint.zeroize();
        Ok(())
    });
    if let Err(error) = encoded {
        definition.zeroize();
        return Err(error);
    }

    // SAFETY: the output length pointer was validated above.
    unsafe { request.output_len.write(definition.len()) };
    if definition.len() > request.output_capacity {
        definition.zeroize();
        return Err(NativeError::BufferTooSmall);
    }
    // SAFETY: the caller supplied a non-null output region with the declared
    // capacity and retains exclusive access for the duration of the call.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_capacity) };
    output[..definition.len()].copy_from_slice(&definition);
    definition.zeroize();
    // SAFETY: all result pointers were validated before the KDF started.
    unsafe {
        request
            .output_workspace_protection
            .write(weaker_protection(derived_protection, workspace_protection).code());
    }
    Ok(())
}

fn append_base64_url_no_padding(output: &mut Vec<u8>, input: &[u8]) -> NativeResult {
    let encoded_len = input
        .len()
        .checked_mul(4)
        .and_then(|length| length.checked_add(2))
        .map(|length| length / 3)
        .ok_or(NativeError::InvalidLength)?;
    let start = output.len();
    let end = start
        .checked_add(encoded_len)
        .ok_or(NativeError::InvalidLength)?;
    output.resize(end, 0);
    let written = URL_SAFE_NO_PAD
        .encode_slice(input, &mut output[start..end])
        .map_err(|_| NativeError::InvalidLength)?;
    output.truncate(start + written);
    Ok(())
}

pub(crate) fn process_aead_key(request: ProcessAeadKeyRequest) -> NativeResult {
    let algorithm = aead::AeadAlgorithm::try_from(request.algorithm_id)?;
    let source = get(request.key_handle)?;
    let _operation = source.begin_operation()?;
    source.require_kind(ProtectedSecretKind::BinaryKey)?;
    source
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(|key_material| {
            let key_end = request
                .key_offset
                .checked_add(algorithm.key_bytes())
                .ok_or(NativeError::InvalidLength)?;
            let key = key_material
                .get(request.key_offset..key_end)
                .ok_or(NativeError::InvalidLength)?;
            aead::process(AeadRequest {
                algorithm_id: request.algorithm_id,
                encrypt: request.encrypt,
                key: key.as_ptr(),
                key_len: key.len(),
                nonce: request.nonce,
                nonce_len: request.nonce_len,
                associated_data: request.associated_data,
                associated_data_len: request.associated_data_len,
                input: request.input,
                input_len: request.input_len,
                output: request.output,
                output_capacity: request.output_capacity,
                output_len: request.output_len,
            })
        })
}

pub(crate) fn calculate_hmac_key(request: CalculateHmacKeyRequest) -> NativeResult {
    let algorithm = HmacAlgorithm::try_from(request.algorithm_id)?;
    if request.output_len != algorithm.output_bytes() {
        return Err(NativeError::InvalidLength);
    }
    let source = get(request.key_handle)?;
    let _operation = source.begin_operation()?;
    source.require_kind(ProtectedSecretKind::BinaryKey)?;
    source
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(|key| {
            mac::calculate(crate::mac::HmacRequest {
                algorithm_id: request.algorithm_id,
                key: key.as_ptr(),
                key_len: key.len(),
                input: request.input,
                input_len: request.input_len,
                output: request.output,
                output_len: request.output_len,
            })
        })
}

fn weaker_protection(left: MemoryProtection, right: MemoryProtection) -> MemoryProtection {
    if left.code() >= right.code() {
        left
    } else {
        right
    }
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    let secret = {
        let mut table = protected_table()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        match table.get(handle) {
            Ok(secret) => secret,
            Err(NativeError::InvalidHandle) => return table.destroy(handle),
            Err(error) => return Err(error),
        }
    };
    secret.revoke()?;
    protected_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

pub(crate) fn with_credential_bytes<T>(
    handle: u64,
    operation: impl FnOnce(&[u8]) -> NativeResult<T>,
) -> NativeResult<T> {
    let secret = get(handle)?;
    let _operation_guard = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(operation)
}

pub(crate) fn with_binary_key_bytes<T>(
    handle: u64,
    operation: impl FnOnce(&[u8]) -> NativeResult<T>,
) -> NativeResult<T> {
    let secret = get(handle)?;
    let _operation_guard = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::BinaryKey)?;
    secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .with_bytes(operation)
}

pub(crate) fn insert_credential_region(
    region: SecureRegion,
) -> NativeResult<(u64, MemoryProtection)> {
    if region.capacity() > MAX_CREDENTIAL_BYTES {
        return Err(NativeError::InvalidLength);
    }
    region.with_bytes(|bytes| {
        str::from_utf8(bytes)
            .map(|_| ())
            .map_err(|_| NativeError::InvalidParameter)
    })?;
    let protection = region.protection();
    let handle = insert(ProtectedSecret::new(
        ProtectedSecretKind::CredentialText,
        region,
    ))?;
    Ok((handle, protection))
}

/// Preallocates and inserts an empty credential slot before a stateful
/// operation consumes its input. Committing only replaces bytes inside the
/// already protected region, so allocation or handle-table exhaustion cannot
/// strand an advanced protocol state without an output handle.
#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) struct ReservedCredential {
    handle: u64,
    protection: MemoryProtection,
    committed: bool,
}

#[cfg(feature = "secure-communication-openmls-provider")]
impl ReservedCredential {
    pub(crate) fn reserve(capacity: usize) -> NativeResult<Self> {
        validate_capacity(ProtectedSecretKind::CredentialText, capacity)?;
        let region = SecureRegion::allocate(capacity)?;
        let protection = region.protection();
        let handle = insert(ProtectedSecret::credential(region, capacity))?;
        Ok(Self {
            handle,
            protection,
            committed: false,
        })
    }

    pub(crate) fn commit(mut self, bytes: &[u8]) -> NativeResult<(u64, MemoryProtection)> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(NativeError::InvalidLength);
        }
        str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
        let secret = get(self.handle)?;
        let _operation = secret.begin_operation()?;
        secret.require_kind(ProtectedSecretKind::CredentialText)?;
        if bytes.len() > secret.max_capacity {
            return Err(NativeError::InvalidLength);
        }
        secret
            .region
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .replace(bytes)?;
        self.committed = true;
        Ok((self.handle, self.protection))
    }
}

#[cfg(feature = "secure-communication-openmls-provider")]
impl Drop for ReservedCredential {
    fn drop(&mut self) {
        if !self.committed {
            let _ = destroy(self.handle);
        }
    }
}

#[cfg(all(test, feature = "secure-communication-openmls-provider"))]
pub(crate) fn insert_binary_key_for_test(bytes: &[u8]) -> NativeResult<u64> {
    validate_capacity(ProtectedSecretKind::BinaryKey, bytes.len())?;
    let mut region = SecureRegion::allocate(bytes.len())?;
    region.replace(bytes)?;
    insert(ProtectedSecret::new(ProtectedSecretKind::BinaryKey, region))
}

pub(crate) fn credential_utf16_len(handle: u64) -> NativeResult<usize> {
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    region.with_bytes(|bytes| {
        str::from_utf8(bytes)
            .map(|text| text.encode_utf16().count())
            .map_err(|_| NativeError::CryptoFailure)
    })
}

pub(crate) fn credential_utf8_len(handle: u64) -> NativeResult<usize> {
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    Ok(region.len())
}

pub(crate) fn write_credential_utf8(handle: u64, output: &mut [u8]) -> NativeResult {
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    region.with_bytes(|bytes| {
        if bytes.len() != output.len() {
            return Err(NativeError::InvalidLength);
        }
        output.copy_from_slice(bytes);
        Ok(())
    })
}

pub(crate) fn write_credential_utf16(handle: u64, output: &mut [u16]) -> NativeResult {
    let secret = get(handle)?;
    let _operation = secret.begin_operation()?;
    secret.require_kind(ProtectedSecretKind::CredentialText)?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    region.with_bytes(|bytes| {
        let text = str::from_utf8(bytes).map_err(|_| NativeError::CryptoFailure)?;
        let mut offset = 0_usize;
        for character in text.chars() {
            let mut encoded = [0_u16; 2];
            let units = character.encode_utf16(&mut encoded);
            let end = offset
                .checked_add(units.len())
                .ok_or(NativeError::InvalidLength)?;
            output
                .get_mut(offset..end)
                .ok_or(NativeError::InvalidLength)?
                .copy_from_slice(units);
            offset = end;
        }
        if offset == output.len() {
            Ok(())
        } else {
            Err(NativeError::InvalidLength)
        }
    })
}

#[cfg(test)]
pub(crate) fn with_bytes<T>(
    handle: u64,
    expected_kind: ProtectedSecretKind,
    operation: impl FnOnce(&[u8]) -> NativeResult<T>,
) -> NativeResult<T> {
    let secret = get(handle)?;
    let _operation_guard = secret.begin_operation()?;
    secret.require_kind(expected_kind)?;
    let region = secret
        .region
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    region.with_bytes(operation)
}

fn compare_regions(left: &SecureRegion, right: &SecureRegion) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.with_bytes(|left_bytes| {
        right.with_bytes(|right_bytes| bool::from(left_bytes.ct_eq(right_bytes)))
    })
}

fn validate_capacity(kind: ProtectedSecretKind, capacity: usize) -> NativeResult {
    if capacity == 0 || capacity > kind.max_capacity() {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

/// Reserve the first edit growth step, without treating the input limit as
/// current content. Callers with known byte counts use an exact probe.
pub(crate) fn credential_edit_reserve(maximum: usize) -> usize {
    if maximum == 0 || maximum > MAX_CREDENTIAL_BYTES {
        return 0;
    }
    let initial = initial_credential_capacity(0, maximum);
    credential_growth_capacity(initial, initial, maximum)
}

fn initial_credential_capacity(length: usize, maximum: usize) -> usize {
    length
        .max(1)
        .max(CREDENTIAL_EDIT_INITIAL_CAPACITY.min(maximum))
}

fn credential_growth_capacity(current: usize, required: usize, maximum: usize) -> usize {
    current
        .checked_mul(2)
        .unwrap_or(maximum)
        .max(required)
        .min(maximum)
}

fn utf8_length(input: &[u16]) -> NativeResult<usize> {
    let mut length = 0_usize;
    for character in decode_utf16(input.iter().copied()) {
        let character = character.map_err(|_| NativeError::InvalidParameter)?;
        length = length
            .checked_add(character.len_utf8())
            .ok_or(NativeError::InvalidLength)?;
    }
    Ok(length)
}

fn transcode_utf16(input: &[u16], output: &mut [u8]) -> NativeResult {
    let mut offset = 0_usize;
    for character in decode_utf16(input.iter().copied()) {
        let character = character.map_err(|_| NativeError::InvalidParameter)?;
        let mut encoded = [0_u8; 4];
        let bytes = character.encode_utf8(&mut encoded).as_bytes();
        let end = offset
            .checked_add(bytes.len())
            .ok_or(NativeError::InvalidLength)?;
        output
            .get_mut(offset..end)
            .ok_or(NativeError::InvalidLength)?
            .copy_from_slice(bytes);
        offset = end;
    }
    if offset != output.len() {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn scalar_offset_to_byte_index(text: &str, target: usize) -> NativeResult<usize> {
    if target == text.chars().count() {
        return Ok(text.len());
    }
    text.char_indices()
        .nth(target)
        .map(|(offset, _)| offset)
        .ok_or(NativeError::InvalidLength)
}

fn insert(secret: ProtectedSecret) -> NativeResult<u64> {
    #[cfg(test)]
    if TEST_INSERT_FAILURES.get() > 0 {
        TEST_INSERT_FAILURES.set(0);
        return Err(NativeError::InvalidLength);
    }
    protected_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(secret))
}

fn get(handle: u64) -> NativeResult<Arc<ProtectedSecret>> {
    protected_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

fn write_outputs(
    handle: u64,
    protection: MemoryProtection,
    output_handle: *mut u64,
    output_protection: *mut u8,
) {
    // SAFETY: callers validate both writable pointers before insertion.
    unsafe {
        output_handle.write(handle);
        output_protection.write(protection.code());
    }
}

fn input_u16_slice<'a>(input: *const u16, input_len: usize) -> &'a [u16] {
    if input_len == 0 {
        return &[];
    }
    // SAFETY: callers validate the bounded, non-null input region.
    unsafe { slice::from_raw_parts(input, input_len) }
}

fn input_u8_slice<'a>(input: *const u8, input_len: usize) -> &'a [u8] {
    if input_len == 0 {
        return &[];
    }
    // SAFETY: callers validate the bounded, non-null input region.
    unsafe { slice::from_raw_parts(input, input_len) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_memory::set_unlocked_session_consent;

    #[test]
    fn editor_preflight_reserves_growth_without_claiming_the_entire_limit() {
        assert_eq!(credential_edit_reserve(0), 0);
        assert_eq!(credential_edit_reserve(MAX_CREDENTIAL_BYTES + 1), 0);
        assert_eq!(credential_edit_reserve(43), 43);
        let initial = initial_credential_capacity(0, MAX_CREDENTIAL_BYTES);
        assert_eq!(
            credential_edit_reserve(MAX_CREDENTIAL_BYTES),
            credential_growth_capacity(initial, initial + 1, MAX_CREDENTIAL_BYTES)
        );
        assert!(credential_edit_reserve(MAX_CREDENTIAL_BYTES) < MAX_CREDENTIAL_BYTES);
    }

    #[test]
    fn editable_credential_allocates_for_content_and_compacts_after_edits() {
        let input: Vec<u16> = "abc".encode_utf16().collect();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            input.as_ptr(),
            input.len(),
            1024,
            &mut handle,
            &mut protection,
        )
        .unwrap();

        {
            let secret = get(handle).unwrap();
            assert_eq!(secret.max_capacity, 1024);
            assert_eq!(secret.region.lock().unwrap().capacity(), 64);
        }

        let inserted: Vec<u16> = std::iter::repeat_n('x' as u16, 100).collect();
        edit_credential_scalar_range(handle, 3, 3, inserted.as_ptr(), inserted.len()).unwrap();
        {
            let secret = get(handle).unwrap();
            assert_eq!(secret.region.lock().unwrap().capacity(), 128);
        }
        edit_credential_scalar_range(handle, 3, 103, std::ptr::null(), 0).unwrap();
        compact_credential(handle).unwrap();
        {
            let secret = get(handle).unwrap();
            let region = secret.region.lock().unwrap();
            assert_eq!(region.capacity(), 3);
            region.with_bytes(|bytes| assert_eq!(bytes, b"abc"));
        }
        destroy(handle).unwrap();
    }

    #[test]
    fn utf8_device_unseal_round_trip_restores_credential_handle() {
        let input = "device-bound-口令".as_bytes();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf8(
            input.as_ptr(),
            input.len(),
            MAX_CREDENTIAL_BYTES,
            &mut handle,
            &mut protection,
        )
        .unwrap();
        assert_ne!(handle, 0);
        assert!((1..=4).contains(&protection));
        assert_eq!(credential_utf8_len(handle).unwrap(), input.len());
        let mut output = vec![0_u8; input.len()];
        write_credential_utf8(handle, &mut output).unwrap();
        assert_eq!(output, input);
        output.fill(0);
        destroy(handle).unwrap();
    }

    #[test]
    fn destroy_waits_for_in_flight_operations_and_revokes_future_access() {
        let input = b"credential";
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf8(
            input.as_ptr(),
            input.len(),
            MAX_CREDENTIAL_BYTES,
            &mut handle,
            &mut protection,
        )
        .unwrap();

        let secret = get(handle).unwrap();
        let operation = secret.begin_operation().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let destroy_thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            done_tx.send(destroy(handle)).unwrap();
        });

        started_rx.recv().unwrap();
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "destroy returned before the active operation released its guard"
        );
        drop(operation);
        assert_eq!(
            done_rx.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(Ok(()))
        );
        destroy_thread.join().unwrap();
        assert_eq!(
            secret.begin_operation().err(),
            Some(NativeError::InvalidHandle)
        );
    }

    #[test]
    fn utf8_device_unseal_rejects_invalid_text_without_allocating_handle() {
        let input = [0xff_u8, 0xfe];
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        let result = create_credential_utf8(
            input.as_ptr(),
            input.len(),
            MAX_CREDENTIAL_BYTES,
            &mut handle,
            &mut protection,
        );
        assert_eq!(result, Err(NativeError::InvalidParameter));
        assert_eq!(handle, 0);
        assert_eq!(protection, 0);
    }

    #[test]
    fn credential_strength_is_evaluated_inside_the_opaque_handle() {
        fn score(value: &str) -> u8 {
            let mut handle = 0_u64;
            let mut protection = 0_u8;
            create_credential_utf8(
                value.as_ptr(),
                value.len(),
                MAX_CREDENTIAL_BYTES,
                &mut handle,
                &mut protection,
            )
            .unwrap();
            let mut output = u8::MAX;
            credential_strength(handle, &mut output).unwrap();
            destroy(handle).unwrap();
            output
        }

        assert_eq!(score("1234567"), 0);
        assert_eq!(score("Password123"), 0);
        assert!(score("Qwerty-Account-2026") <= 1);
        assert!(score("Ab1!Ab1!Ab1!Ab1!") <= 1);
        assert!(score("correct horse battery staple") >= 2);
        assert!(score("V3ry-L0ng!Device-Bound#Credential") >= 3);
    }

    #[test]
    fn generated_password_is_strong_and_remains_an_opaque_credential() {
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        generate_credential_password(32, &mut handle, &mut protection).unwrap();
        let mut score = 0_u8;
        credential_strength(handle, &mut score).unwrap();
        assert!(score >= 3);
        with_bytes(handle, ProtectedSecretKind::CredentialText, |bytes| {
            assert_eq!(bytes.len(), 32);
            assert!(bytes.iter().all(u8::is_ascii));
            Ok(())
        })
        .unwrap();
        destroy(handle).unwrap();
    }

    #[test]
    fn utf16_transcoding_rejects_unpaired_surrogates() {
        let invalid = [0xD800_u16];
        assert_eq!(utf8_length(&invalid), Err(NativeError::InvalidParameter));
    }

    #[test]
    fn scalar_mask_editing_never_splits_a_surrogate_pair() {
        let initial: Vec<u16> = "a\u{1f510}b".encode_utf16().collect();
        let replacement: Vec<u16> = "\u{5bc6}".encode_utf16().collect();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            initial.as_ptr(),
            initial.len(),
            64,
            &mut handle,
            &mut protection,
        )
        .unwrap();

        let edited =
            edit_credential_scalar_range(handle, 1, 2, replacement.as_ptr(), replacement.len())
                .unwrap();

        assert_eq!(edited.utf16_len, 3);
        assert_eq!(edited.scalar_len, 3);
        assert_eq!(edited.cursor_scalar_offset, 2);
        with_bytes(handle, ProtectedSecretKind::CredentialText, |bytes| {
            assert_eq!(bytes, "a\u{5bc6}b".as_bytes());
            Ok(())
        })
        .unwrap();
        destroy(handle).unwrap();
    }

    #[test]
    fn credential_metadata_never_requires_a_string_copy() {
        let utf16: Vec<u16> = "vault-密码-🔐".encode_utf16().collect();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            128,
            &mut handle,
            &mut protection,
        )
        .unwrap();
        let mut kind = 0_u8;
        let mut utf8_len = 0_usize;
        let mut utf16_len = 0_usize;
        let mut scalar_len = 0_usize;
        metadata(
            handle,
            &mut kind,
            &mut utf8_len,
            &mut utf16_len,
            &mut scalar_len,
            &mut protection,
        )
        .unwrap();
        assert_eq!(kind, ProtectedSecretKind::CredentialText as u8);
        assert_eq!(utf16_len, utf16.len());
        assert_eq!(scalar_len, 10);
        assert!(utf8_len > scalar_len);
        destroy(handle).unwrap();
    }

    #[test]
    fn scalar_edit_supports_unicode_and_rejects_invalid_values() {
        set_unlocked_session_consent(true);
        let mut handle = 0;
        let mut protection = 0;
        create_credential_utf16(std::ptr::null(), 0, 8, &mut handle, &mut protection).unwrap();

        let first = edit_credential_scalar(handle, 0, 0, u32::from('A')).unwrap();
        assert_eq!(first.scalar_len, 1);
        assert_eq!(first.cursor_scalar_offset, 1);
        let second = edit_credential_scalar(handle, 1, 1, 0x1f512).unwrap();
        assert_eq!(second.scalar_len, 2);
        assert_eq!(second.utf16_len, 3);
        assert_eq!(credential_utf8_len(handle).unwrap(), 5);
        assert_eq!(
            edit_credential_scalar(handle, 2, 2, 0xd800),
            Err(NativeError::InvalidParameter),
        );
        destroy(handle).unwrap();
        set_unlocked_session_consent(false);
    }

    #[test]
    fn derived_key_file_keeps_credential_and_root_material_native() {
        let utf16: Vec<u16> = "derived-key-file-credential".encode_utf16().collect();
        let mut credential = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            128,
            &mut credential,
            &mut protection,
        )
        .unwrap();
        let salt = b"public-user-export-context";
        let other_salt = b"different-user-export-context";
        let mut first = [0_u8; 64];
        let mut repeated = [0_u8; 64];
        let mut separated = [0_u8; 64];
        let mut workspace_protection = 0_u8;

        for (salt, output) in [
            (salt.as_slice(), first.as_mut_slice()),
            (salt.as_slice(), repeated.as_mut_slice()),
            (other_salt.as_slice(), separated.as_mut_slice()),
        ] {
            let mut output_len = 0_usize;
            derive_key_file_material(DeriveKeyFileMaterialRequest {
                credential_handle: credential,
                salt_text: salt.as_ptr(),
                salt_text_len: salt.len(),
                memory_kib: 32,
                iterations: 1,
                parallelism: 1,
                requested_output_len: output.len(),
                output: output.as_mut_ptr(),
                output_capacity: output.len(),
                output_len: &mut output_len,
                output_workspace_protection: &mut workspace_protection,
            })
            .unwrap();
            assert_eq!(output_len, output.len());
        }

        assert_eq!(first, repeated);
        assert_ne!(first, separated);
        assert!(first.iter().any(|byte| *byte != 0));
        assert!(workspace_protection > 0);
        destroy(credential).unwrap();
    }

    #[test]
    fn derived_key_file_rejects_undersized_output_before_kdf() {
        let utf16: Vec<u16> = "undersized-derived-key-file".encode_utf16().collect();
        let mut credential = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            128,
            &mut credential,
            &mut protection,
        )
        .unwrap();
        let salt = b"public-user-export-context";
        let mut output = [0xa5_u8; 32];
        let mut output_len = 0_usize;
        let result = derive_key_file_material(DeriveKeyFileMaterialRequest {
            credential_handle: credential,
            salt_text: salt.as_ptr(),
            salt_text_len: salt.len(),
            memory_kib: 32,
            iterations: 1,
            parallelism: 1,
            requested_output_len: 64,
            output: output.as_mut_ptr(),
            output_capacity: output.len(),
            output_len: &mut output_len,
            output_workspace_protection: &mut protection,
        });
        assert_eq!(result, Err(NativeError::BufferTooSmall));
        assert_eq!(output_len, 0);
        assert_eq!(output, [0xa5_u8; 32]);
        destroy(credential).unwrap();
    }

    #[test]
    fn salted_password_definition_exports_only_the_functional_record() {
        let password = "salted-password-native-credential";
        let utf16: Vec<u16> = password.encode_utf16().collect();
        let mut credential = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            128,
            &mut credential,
            &mut protection,
        )
        .unwrap();
        let first_salt = b"public-salted-password-context";
        let second_salt = b"different-salted-password-context";
        let mut first = [0_u8; 512];
        let mut repeated = [0_u8; 512];
        let mut separated = [0_u8; 512];
        let mut first_len = 0_usize;
        let mut repeated_len = 0_usize;
        let mut separated_len = 0_usize;
        let mut workspace_protection = 0_u8;

        for (salt, output, output_len) in [
            (first_salt.as_slice(), first.as_mut_slice(), &mut first_len),
            (
                first_salt.as_slice(),
                repeated.as_mut_slice(),
                &mut repeated_len,
            ),
            (
                second_salt.as_slice(),
                separated.as_mut_slice(),
                &mut separated_len,
            ),
        ] {
            derive_salted_password_definition(DeriveSaltedPasswordDefinitionRequest {
                credential_handle: credential,
                salt: salt.as_ptr(),
                salt_len: salt.len(),
                memory_kib: 32,
                iterations: 1,
                parallelism: 1,
                output: output.as_mut_ptr(),
                output_capacity: output.len(),
                output_len,
                output_workspace_protection: &mut workspace_protection,
            })
            .unwrap();
        }

        assert_eq!(&first[..first_len], &repeated[..repeated_len]);
        assert_ne!(&first[..first_len], &separated[..separated_len]);
        let definition = str::from_utf8(&first[..first_len]).unwrap();
        assert!(definition.starts_with("vspwd1:argon2id-v19:32:1:1:"));
        assert!(!definition.contains(password));
        assert_eq!(definition.split(':').count(), 8);
        assert!(workspace_protection > 0);
        first.zeroize();
        repeated.zeroize();
        separated.zeroize();
        destroy(credential).unwrap();
    }

    #[test]
    fn secure_argon2_output_remains_an_opaque_binary_key() {
        let utf16: Vec<u16> = "password".encode_utf16().collect();
        let mut credential = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            64,
            &mut credential,
            &mut protection,
        )
        .unwrap();
        let salt = b"somesalt-16bytes";
        let mut key = 0_u64;
        let mut workspace_protection = 0_u8;
        derive_argon2id_key(DeriveArgon2idKeyRequest {
            credential_handle: credential,
            salt: salt.as_ptr(),
            salt_len: salt.len(),
            memory_kib: 32,
            iterations: 3,
            parallelism: 1,
            output_len: 32,
            output_handle: &mut key,
            output_key_protection: &mut protection,
            output_workspace_protection: &mut workspace_protection,
        })
        .unwrap();
        let derived = with_bytes(key, ProtectedSecretKind::BinaryKey, |bytes| {
            Ok(bytes.to_vec())
        })
        .unwrap();
        assert_eq!(
            derived,
            [
                0x4b, 0xbf, 0x25, 0x4f, 0xd7, 0xeb, 0x56, 0x32, 0x8f, 0x97, 0xb6, 0x6c, 0xe0, 0x35,
                0x70, 0xe5, 0x81, 0x22, 0x5f, 0x1e, 0x74, 0x92, 0x55, 0xd7, 0x5b, 0xcb, 0x3b, 0xf1,
                0x1b, 0x5a, 0x0a, 0xe2,
            ]
        );
        destroy(key).unwrap();
        destroy(credential).unwrap();
    }

    #[test]
    fn crypto_key_chain_never_exports_derived_key_bytes() {
        let utf16: Vec<u16> = "native-only-passphrase".encode_utf16().collect();
        let mut credential = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            128,
            &mut credential,
            &mut protection,
        )
        .unwrap();
        let key_file = b"test-key-file-material";
        let salt = b"crypto-root-salt";
        let context = b"cipher-vault-root-v1-sha256";
        let mut root_key = 0_u64;
        let mut workspace_protection = 0_u8;
        derive_crypto_argon2id_key(DeriveCryptoArgon2idKeyRequest {
            credential_handle: credential,
            key_file: key_file.as_ptr(),
            key_file_len: key_file.len(),
            salt: salt.as_ptr(),
            salt_len: salt.len(),
            context: context.as_ptr(),
            context_len: context.len(),
            memory_kib: 32,
            iterations: 2,
            parallelism: 1,
            output_len: 64,
            output_handle: &mut root_key,
            output_key_protection: &mut protection,
            output_workspace_protection: &mut workspace_protection,
        })
        .unwrap();

        let info = b"stage-key-aes";
        let mut stage_key = 0_u64;
        derive_hkdf_key(DeriveHkdfKeyRequest {
            key_handle: root_key,
            salt: std::ptr::null(),
            salt_len: 0,
            info: info.as_ptr(),
            info_len: info.len(),
            output_len: 32,
            output_handle: &mut stage_key,
            output_protection: &mut protection,
        })
        .unwrap();

        let nonce = [7_u8; 12];
        let aad = b"public-associated-data";
        let plaintext = b"protected key handle payload";
        let mut ciphertext = vec![0_u8; plaintext.len() + aead::TAG_BYTES];
        let mut ciphertext_len = 0_usize;
        process_aead_key(ProcessAeadKeyRequest {
            key_handle: stage_key,
            key_offset: 0,
            algorithm_id: aead::AeadAlgorithm::Aes256Gcm as u32,
            encrypt: true,
            nonce: nonce.as_ptr(),
            nonce_len: nonce.len(),
            associated_data: aad.as_ptr(),
            associated_data_len: aad.len(),
            input: plaintext.as_ptr(),
            input_len: plaintext.len(),
            output: ciphertext.as_mut_ptr(),
            output_capacity: ciphertext.len(),
            output_len: &mut ciphertext_len,
        })
        .unwrap();
        assert_eq!(ciphertext_len, ciphertext.len());

        let mut restored = vec![0_u8; plaintext.len()];
        let mut restored_len = 0_usize;
        process_aead_key(ProcessAeadKeyRequest {
            key_handle: stage_key,
            key_offset: 0,
            algorithm_id: aead::AeadAlgorithm::Aes256Gcm as u32,
            encrypt: false,
            nonce: nonce.as_ptr(),
            nonce_len: nonce.len(),
            associated_data: aad.as_ptr(),
            associated_data_len: aad.len(),
            input: ciphertext.as_ptr(),
            input_len: ciphertext.len(),
            output: restored.as_mut_ptr(),
            output_capacity: restored.len(),
            output_len: &mut restored_len,
        })
        .unwrap();
        assert_eq!(&restored[..restored_len], plaintext);

        let mut tag = [0_u8; 32];
        calculate_hmac_key(CalculateHmacKeyRequest {
            key_handle: stage_key,
            algorithm_id: HmacAlgorithm::Sha256 as u32,
            input: ciphertext.as_ptr(),
            input_len: ciphertext.len(),
            output: tag.as_mut_ptr(),
            output_len: tag.len(),
        })
        .unwrap();
        assert!(tag.iter().any(|byte| *byte != 0));
        assert_eq!(
            process_aead_key(ProcessAeadKeyRequest {
                key_handle: credential,
                key_offset: 0,
                algorithm_id: aead::AeadAlgorithm::Aes256Gcm as u32,
                encrypt: true,
                nonce: nonce.as_ptr(),
                nonce_len: nonce.len(),
                associated_data: aad.as_ptr(),
                associated_data_len: aad.len(),
                input: plaintext.as_ptr(),
                input_len: plaintext.len(),
                output: ciphertext.as_mut_ptr(),
                output_capacity: ciphertext.len(),
                output_len: &mut ciphertext_len,
            }),
            Err(NativeError::InvalidHandle)
        );

        destroy(stage_key).unwrap();
        destroy(root_key).unwrap();
        destroy(credential).unwrap();
    }
}
