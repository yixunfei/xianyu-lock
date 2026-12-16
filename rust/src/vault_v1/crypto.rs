use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{NativeError, NativeResult};
use crate::password_kdf::{self, PasswordNormalization, SecureArgon2idParams};
use crate::protected_secret;
use crate::secure_memory::{MemoryProtection, SecureRegion};

use super::format::{
    self, CredentialSlot, KEY_BYTES, KdfParams, NONCE_BYTES, RECORD_ID_BYTES, VAULT_ID_BYTES,
};
use super::suite::CryptoSuite;

const SLOT_DOMAIN: &[u8] = b"cvt-vault1-slot-key-v1";
const VIEW_DOMAIN: &[u8] = b"cvt-vault1-view-v1";
const RECORD_DOMAIN: &[u8] = b"cvt-vault1-record-key-v1";
const RECORD_AAD_DOMAIN: &[u8] = b"cvt-vault1-record-aad-v1";

pub(crate) fn random_array<const N: usize>() -> NativeResult<[u8; N]> {
    let mut output = [0_u8; N];
    getrandom::getrandom(&mut output).map_err(|_| NativeError::CryptoFailure)?;
    Ok(output)
}

pub(crate) fn random_key_region() -> NativeResult<SecureRegion> {
    let mut region = SecureRegion::allocate(KEY_BYTES)?;
    region.with_initialized_mut(KEY_BYTES, |bytes| {
        getrandom::getrandom(bytes).map_err(|_| NativeError::CryptoFailure)
    })?;
    Ok(region)
}

pub(crate) fn derive_root(
    credential_handle: u64,
    salt: &[u8],
    params: KdfParams,
    normalization: PasswordNormalization,
) -> NativeResult<(SecureRegion, MemoryProtection)> {
    params.validate_for_device()?;
    let mut output = SecureRegion::allocate(KEY_BYTES)?;
    let workspace_protection =
        protected_secret::with_credential_bytes(credential_handle, |password| {
            password_kdf::derive_argon2id_secure_with_normalization(
                password,
                salt,
                SecureArgon2idParams {
                    memory_kib: params.memory_kib,
                    iterations: params.iterations,
                    parallelism: params.parallelism,
                    output_len: KEY_BYTES,
                },
                &mut output,
                normalization,
            )
        })?;
    Ok((output, workspace_protection))
}

pub(crate) fn encrypt_slot(
    suite: &CryptoSuite,
    root: &SecureRegion,
    view_key: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    salt: &[u8],
    params: KdfParams,
    index: usize,
    format_revision: u8,
    normalization: PasswordNormalization,
) -> NativeResult<CredentialSlot> {
    let slot_key = derive_slot_key(root, vault_id, index)?;
    let nonce = random_array()?;
    let aad = slot_aad(
        vault_id,
        salt,
        params,
        index,
        format_revision,
        normalization,
    )?;
    let ciphertext =
        view_key.with_bytes(|plaintext| suite.encrypt(&slot_key, &nonce, &aad, plaintext))?;
    Ok(CredentialSlot {
        present: true,
        nonce,
        ciphertext,
    })
}

pub(crate) fn decrypt_slot(
    suite: &CryptoSuite,
    root: &SecureRegion,
    slot: &CredentialSlot,
    vault_id: &[u8; VAULT_ID_BYTES],
    salt: &[u8],
    params: KdfParams,
    index: usize,
    format_revision: u8,
    normalization: PasswordNormalization,
) -> NativeResult<SecureRegion> {
    if !slot.present {
        return Err(NativeError::AuthenticationFailed);
    }
    let slot_key = derive_slot_key(root, vault_id, index)?;
    let aad = slot_aad(
        vault_id,
        salt,
        params,
        index,
        format_revision,
        normalization,
    )?;
    let mut view_key = SecureRegion::allocate(KEY_BYTES)?;
    let result = view_key.with_initialized_mut(KEY_BYTES, |output| {
        suite.decrypt_into(&slot_key, &slot.nonce, &aad, &slot.ciphertext, output)
    });
    match result {
        Ok(()) => Ok(view_key),
        Err(NativeError::AuthenticationFailed) => Err(NativeError::AuthenticationFailed),
        Err(error) => Err(error),
    }
}

pub(crate) fn encrypt_view(
    suite: &CryptoSuite,
    view_key: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    index: usize,
    revision: u64,
    plaintext: &[u8],
) -> NativeResult<([u8; NONCE_BYTES], Vec<u8>)> {
    let nonce = random_array()?;
    let aad = view_aad(vault_id, index, revision)?;
    let ciphertext = suite.encrypt(view_key, &nonce, &aad, plaintext)?;
    Ok((nonce, ciphertext))
}

pub(crate) fn decrypt_view(
    suite: &CryptoSuite,
    view_key: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    index: usize,
    revision: u64,
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
) -> NativeResult<zeroize::Zeroizing<Vec<u8>>> {
    let aad = view_aad(vault_id, index, revision)?;
    suite
        .decrypt(view_key, nonce, &aad, ciphertext)
        .map_err(|_| NativeError::AuthenticationFailed)
}

pub(crate) fn encrypt_record_password(
    suite: &CryptoSuite,
    view_key: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    record_id: &[u8; RECORD_ID_BYTES],
    revision: u64,
    credential_handle: u64,
) -> NativeResult<([u8; NONCE_BYTES], Vec<u8>)> {
    let record_key = derive_record_key(view_key, vault_id, record_id)?;
    let nonce = random_array()?;
    let aad = record_aad(vault_id, record_id, revision);
    let ciphertext = protected_secret::with_credential_bytes(credential_handle, |plaintext| {
        suite.encrypt(&record_key, &nonce, &aad, plaintext)
    })?;
    Ok((nonce, ciphertext))
}

pub(crate) fn decrypt_record_password(
    suite: &CryptoSuite,
    view_key: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    record_id: &[u8; RECORD_ID_BYTES],
    revision: u64,
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
) -> NativeResult<(u64, MemoryProtection)> {
    if ciphertext.len() < suite.tag_bytes()? {
        return Err(NativeError::InvalidLength);
    }
    let plaintext_len = ciphertext.len() - suite.tag_bytes()?;
    let record_key = derive_record_key(view_key, vault_id, record_id)?;
    let aad = record_aad(vault_id, record_id, revision);
    let mut plaintext = SecureRegion::allocate(plaintext_len.max(1))?;
    let result = plaintext.with_initialized_mut(plaintext_len, |output| {
        suite.decrypt_into(&record_key, nonce, &aad, ciphertext, output)
    });
    if result.is_err() {
        return Err(NativeError::AuthenticationFailed);
    }
    protected_secret::insert_credential_region(plaintext)
}

fn derive_slot_key(
    root: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    index: usize,
) -> NativeResult<SecureRegion> {
    let index = u8::try_from(index).map_err(|_| NativeError::InvalidParameter)?;
    let mut info = Vec::with_capacity(SLOT_DOMAIN.len() + 1);
    info.extend_from_slice(SLOT_DOMAIN);
    info.push(index);
    derive_hkdf_region(root, vault_id, &info)
}

fn derive_record_key(
    view_key: &SecureRegion,
    vault_id: &[u8; VAULT_ID_BYTES],
    record_id: &[u8; RECORD_ID_BYTES],
) -> NativeResult<SecureRegion> {
    let mut info = Vec::with_capacity(RECORD_DOMAIN.len() + record_id.len());
    info.extend_from_slice(RECORD_DOMAIN);
    info.extend_from_slice(record_id);
    derive_hkdf_region(view_key, vault_id, &info)
}

pub(super) fn derive_hkdf_region(
    input: &SecureRegion,
    salt: &[u8],
    info: &[u8],
) -> NativeResult<SecureRegion> {
    let mut output = SecureRegion::allocate(KEY_BYTES)?;
    output.with_initialized_mut(KEY_BYTES, |destination| {
        input.with_bytes(|input_bytes| {
            Hkdf::<Sha256>::new(Some(salt), input_bytes)
                .expand(info, destination)
                .map_err(|_| NativeError::CryptoFailure)
        })
    })?;
    Ok(output)
}

fn slot_aad(
    vault_id: &[u8; VAULT_ID_BYTES],
    salt: &[u8],
    params: KdfParams,
    index: usize,
    format_revision: u8,
    normalization: PasswordNormalization,
) -> NativeResult<Vec<u8>> {
    let index = u8::try_from(index).map_err(|_| NativeError::InvalidParameter)?;
    let mut aad = Vec::with_capacity(SLOT_DOMAIN.len() + vault_id.len() + salt.len() + 15);
    aad.extend_from_slice(SLOT_DOMAIN);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&params.memory_kib.to_le_bytes());
    aad.extend_from_slice(&params.iterations.to_le_bytes());
    aad.extend_from_slice(&params.parallelism.to_le_bytes());
    aad.push(index);
    match format_revision {
        format::CURRENT_FORMAT_REVISION => {
            aad.push(format_revision);
            aad.push(match normalization {
                PasswordNormalization::Raw => 0,
                PasswordNormalization::Nfc => 1,
            });
        }
        _ => return Err(NativeError::InvalidParameter),
    }
    Ok(aad)
}

fn view_aad(vault_id: &[u8; VAULT_ID_BYTES], index: usize, revision: u64) -> NativeResult<Vec<u8>> {
    let index = u8::try_from(index).map_err(|_| NativeError::InvalidParameter)?;
    let mut aad = Vec::with_capacity(VIEW_DOMAIN.len() + vault_id.len() + 9);
    aad.extend_from_slice(VIEW_DOMAIN);
    aad.extend_from_slice(vault_id);
    aad.push(index);
    aad.extend_from_slice(&revision.to_le_bytes());
    Ok(aad)
}

fn record_aad(
    vault_id: &[u8; VAULT_ID_BYTES],
    record_id: &[u8; RECORD_ID_BYTES],
    revision: u64,
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(RECORD_AAD_DOMAIN.len() + vault_id.len() + record_id.len() + 8);
    aad.extend_from_slice(RECORD_AAD_DOMAIN);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(record_id);
    aad.extend_from_slice(&revision.to_le_bytes());
    aad
}

pub(crate) fn weaker_protection(
    left: MemoryProtection,
    right: MemoryProtection,
) -> MemoryProtection {
    if left == MemoryProtection::Locked && right == MemoryProtection::Locked {
        MemoryProtection::Locked
    } else {
        MemoryProtection::UnlockedWithSessionConsent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_domain_changes_with_identity_and_revision() {
        let vault_id = [1_u8; VAULT_ID_BYTES];
        let first = [2_u8; RECORD_ID_BYTES];
        let second = [3_u8; RECORD_ID_BYTES];
        assert_ne!(
            record_aad(&vault_id, &first, 1),
            record_aad(&vault_id, &second, 1)
        );
        assert_ne!(
            record_aad(&vault_id, &first, 1),
            record_aad(&vault_id, &first, 2)
        );
    }
}
