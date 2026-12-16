use std::slice;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::secure_memory::{MemoryProtection, SecureRegion};

const MIN_SALT_BYTES: usize = 16;
const MAX_SALT_BYTES: usize = 64;
const MAX_PASSWORD_BYTES: usize = 64 * 1024;
const MIN_OUTPUT_BYTES: usize = 16;
const MAX_OUTPUT_BYTES: usize = 192;
pub(crate) const MAX_MEMORY_KIB: u32 = 256 * 1024;
pub(crate) const MAX_ITERATIONS: u32 = 20;
pub(crate) const MAX_PARALLELISM: u32 = 4;

/// Specifies how a text password is converted to KDF input bytes.
///
/// `Raw` is retained for containers written before password normalization was
/// introduced. It must not be used for binary KDF composites.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PasswordNormalization {
    Raw,
    Nfc,
}

pub(crate) fn normalize_password(
    password: &[u8],
    normalization: PasswordNormalization,
) -> NativeResult<Zeroizing<Vec<u8>>> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(NativeError::InvalidLength);
    }
    match normalization {
        PasswordNormalization::Raw => Ok(Zeroizing::new(password.to_vec())),
        PasswordNormalization::Nfc => {
            let text = std::str::from_utf8(password).map_err(|_| NativeError::InvalidParameter)?;
            let normalized_text = Zeroizing::new(text.nfc().collect::<String>());
            let normalized = normalized_text.as_bytes().to_vec();
            if normalized.len() > MAX_PASSWORD_BYTES {
                return Err(NativeError::InvalidLength);
            }
            Ok(Zeroizing::new(normalized))
        }
    }
}

pub(crate) fn validate_device_cost(
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> NativeResult {
    if memory_kib == 0
        || memory_kib > MAX_MEMORY_KIB
        || iterations == 0
        || iterations > MAX_ITERATIONS
        || parallelism == 0
        || parallelism > MAX_PARALLELISM
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct SecureArgon2idParams {
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
    pub(crate) output_len: usize,
}

pub struct Argon2idRequest {
    pub password: *const u8,
    pub password_len: usize,
    pub salt: *const u8,
    pub salt_len: usize,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub output: *mut u8,
    pub output_len: usize,
}

pub fn derive_argon2id(request: Argon2idRequest) -> NativeResult {
    validate(&request)?;
    // SAFETY: validation established non-null, bounded input regions.
    let password = unsafe { slice::from_raw_parts(request.password, request.password_len) };
    // SAFETY: validation established a non-null, bounded salt region.
    let salt = unsafe { slice::from_raw_parts(request.salt, request.salt_len) };
    // SAFETY: validation established a non-null, bounded output region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };
    let normalized = normalize_password(password, PasswordNormalization::Nfc)?;
    derive_argon2id_raw(
        &normalized,
        salt,
        request.memory_kib,
        request.iterations,
        request.parallelism,
        output,
    )
}

pub(crate) fn derive_argon2id_slices(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output: &mut [u8],
) -> NativeResult {
    derive_argon2id_slices_with_normalization(
        password,
        salt,
        memory_kib,
        iterations,
        parallelism,
        output,
        PasswordNormalization::Nfc,
    )
}

pub(crate) fn derive_argon2id_slices_with_normalization(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output: &mut [u8],
    normalization: PasswordNormalization,
) -> NativeResult {
    let normalized = normalize_password(password, normalization)?;
    validate_slices(
        &normalized,
        salt,
        SecureArgon2idParams {
            memory_kib,
            iterations,
            parallelism,
            output_len: output.len(),
        },
    )?;
    derive_argon2id_raw(
        &normalized,
        salt,
        memory_kib,
        iterations,
        parallelism,
        output,
    )
}

fn derive_argon2id_raw(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output: &mut [u8],
) -> NativeResult {
    let params = Params::new(memory_kib, iterations, parallelism, Some(output.len()))
        .map_err(|_| NativeError::InvalidParameter)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, output)
        .map_err(|_| NativeError::CryptoFailure)
}

/// Derives directly into a locked region while keeping Argon2's large memory
/// matrix in a separately tracked, page-backed region.
pub(crate) fn derive_argon2id_secure(
    password: &[u8],
    salt: &[u8],
    request: SecureArgon2idParams,
    output: &mut SecureRegion,
) -> NativeResult<MemoryProtection> {
    validate_slices(password, salt, request)?;
    if output.capacity() < request.output_len {
        return Err(NativeError::InvalidLength);
    }
    let params = Params::new(
        request.memory_kib,
        request.iterations,
        request.parallelism,
        Some(request.output_len),
    )
    .map_err(|_| NativeError::InvalidParameter)?;
    let block_count = params.block_count();
    let workspace_len = block_count
        .checked_mul(Block::SIZE)
        .ok_or(NativeError::InvalidLength)?;
    let mut workspace = SecureRegion::allocate_argon2_workspace(workspace_len)?;
    let workspace_protection = workspace.protection();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    output.with_initialized_mut(request.output_len, |output_bytes| {
        workspace.with_initialized_mut(workspace_len, |workspace_bytes| {
            if !(workspace_bytes.as_ptr() as usize).is_multiple_of(std::mem::align_of::<Block>()) {
                return Err(NativeError::CryptoFailure);
            }
            // SAFETY: SecureRegion is page-aligned, the byte length is exactly
            // `block_count * Block::SIZE`, and Block has no invalid bit patterns.
            let blocks = unsafe {
                std::slice::from_raw_parts_mut(
                    workspace_bytes.as_mut_ptr().cast::<Block>(),
                    block_count,
                )
            };
            argon2
                .hash_password_into_with_memory(password, salt, output_bytes, blocks)
                .map_err(|_| NativeError::CryptoFailure)
        })
    })?;
    Ok(workspace_protection)
}

/// Derives an Argon2 key from a text credential using the requested wire
/// normalization policy. Binary composite inputs must call the raw function
/// above and perform their text normalization before constructing the binary
/// composite.
pub(crate) fn derive_argon2id_secure_with_normalization(
    password: &[u8],
    salt: &[u8],
    request: SecureArgon2idParams,
    output: &mut SecureRegion,
    normalization: PasswordNormalization,
) -> NativeResult<MemoryProtection> {
    if normalization == PasswordNormalization::Raw {
        return derive_argon2id_secure(password, salt, request, output);
    }
    let normalized = normalize_password(password, normalization)?;
    derive_argon2id_secure(&normalized, salt, request, output)
}

fn validate_slices(password: &[u8], salt: &[u8], request: SecureArgon2idParams) -> NativeResult {
    validate_device_cost(request.memory_kib, request.iterations, request.parallelism)?;
    if password.len() > MAX_PASSWORD_BYTES
        || !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt.len())
        || !(MIN_OUTPUT_BYTES..=MAX_OUTPUT_BYTES).contains(&request.output_len)
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn validate(request: &Argon2idRequest) -> NativeResult {
    validate_device_cost(request.memory_kib, request.iterations, request.parallelism)?;
    if request.password_len > MAX_PASSWORD_BYTES
        || !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&request.salt_len)
        || !(MIN_OUTPUT_BYTES..=MAX_OUTPUT_BYTES).contains(&request.output_len)
    {
        return Err(NativeError::InvalidParameter);
    }
    if (request.password_len > 0 && request.password.is_null())
        || request.salt.is_null()
        || request.output.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_argon2id_v19_vector() {
        let password = b"password";
        let salt = b"somesalt-16bytes";
        let mut output = [0_u8; 32];
        let request = Argon2idRequest {
            password: password.as_ptr(),
            password_len: password.len(),
            salt: salt.as_ptr(),
            salt_len: salt.len(),
            memory_kib: 32,
            iterations: 3,
            parallelism: 1,
            output: output.as_mut_ptr(),
            output_len: output.len(),
        };

        derive_argon2id(request).unwrap();

        assert_eq!(
            output,
            [
                0x4b, 0xbf, 0x25, 0x4f, 0xd7, 0xeb, 0x56, 0x32, 0x8f, 0x97, 0xb6, 0x6c, 0xe0, 0x35,
                0x70, 0xe5, 0x81, 0x22, 0x5f, 0x1e, 0x74, 0x92, 0x55, 0xd7, 0x5b, 0xcb, 0x3b, 0xf1,
                0x1b, 0x5a, 0x0a, 0xe2,
            ]
        );
    }

    #[test]
    fn rejects_mobile_memory_cost_above_hard_limit() {
        let salt = [0_u8; MIN_SALT_BYTES];
        let mut output = [0_u8; MIN_OUTPUT_BYTES];
        let request = Argon2idRequest {
            password: std::ptr::null(),
            password_len: 0,
            salt: salt.as_ptr(),
            salt_len: salt.len(),
            memory_kib: MAX_MEMORY_KIB + 1,
            iterations: 1,
            parallelism: 1,
            output: output.as_mut_ptr(),
            output_len: output.len(),
        };

        assert_eq!(derive_argon2id(request), Err(NativeError::InvalidParameter));
    }

    #[test]
    fn nfc_normalization_makes_composed_and_decomposed_passwords_equal() {
        let composed = normalize_password("é".as_bytes(), PasswordNormalization::Nfc).unwrap();
        let decomposed =
            normalize_password("e\u{301}".as_bytes(), PasswordNormalization::Nfc).unwrap();
        assert_eq!(&*composed, &*decomposed);
    }

    #[test]
    fn raw_normalization_preserves_legacy_bytes() {
        let raw = normalize_password("e\u{301}".as_bytes(), PasswordNormalization::Raw).unwrap();
        assert_eq!(&*raw, "e\u{301}".as_bytes());
        assert_ne!(
            &*raw,
            &*normalize_password("e\u{301}".as_bytes(), PasswordNormalization::Nfc).unwrap()
        );
    }

    #[test]
    fn nfc_normalization_rejects_non_utf8_input() {
        assert_eq!(
            normalize_password(&[0xff], PasswordNormalization::Nfc).unwrap_err(),
            NativeError::InvalidParameter
        );
    }

    #[test]
    fn normalized_derivation_is_equal_while_raw_derivation_remains_distinct() {
        fn derive(password: &[u8], normalization: PasswordNormalization) -> Vec<u8> {
            let mut output = SecureRegion::allocate(32).unwrap();
            derive_argon2id_secure_with_normalization(
                password,
                b"somesalt-16bytes",
                SecureArgon2idParams {
                    memory_kib: 32,
                    iterations: 2,
                    parallelism: 1,
                    output_len: 32,
                },
                &mut output,
                normalization,
            )
            .unwrap();
            output
                .with_bytes(|bytes| Ok::<Vec<u8>, NativeError>(bytes.to_vec()))
                .unwrap()
        }

        let composed = "é".as_bytes();
        let decomposed = "e\u{301}".as_bytes();
        assert_eq!(
            derive(composed, PasswordNormalization::Nfc),
            derive(decomposed, PasswordNormalization::Nfc)
        );
        assert_ne!(
            derive(composed, PasswordNormalization::Raw),
            derive(decomposed, PasswordNormalization::Raw)
        );
    }
}
