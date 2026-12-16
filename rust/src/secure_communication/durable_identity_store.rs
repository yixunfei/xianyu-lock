//! Device-bound durable identity composition.
//!
//! The platform host yields one installation-bound root directly into native
//! memory. Independent HKDF outputs protect the encrypted identity records,
//! the inner recovery blob, and the external rollback checkpoint. Dart sees
//! only an opaque identity handle and public certificate facts.

use std::error::Error;
use std::fmt;
use std::path::Path;

use cipher_vault_secure_comm_core::secure_communication::{
    DurableIdentityRegistry, IdentityRecoveryKey, RollbackAnchorStore, RollbackAnchorV1,
    SecureCommunicationError, StdFileDurabilityBarrier, StorageRootKey,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::checkpoint_host::{
    JOURNAL_BYTES, RegisteredReadStatus, STORAGE_KEY_BYTES, WRITE_STATUS_CONFLICT,
    WRITE_STATUS_INDETERMINATE, WRITE_STATUS_UNAVAILABLE, WRITE_STATUS_WRITTEN,
    compare_and_write_registered, read_registered,
};
use super::device_key_host::{PROTECTION_OS_BOUND, PURPOSE_IDENTITY_RECOVERY, load_registered};

const KEY_BYTES: usize = 32;
const IDENTITY_ROOT_KEY_ID_DOMAIN: &[u8] = b"cvt.secure-comm/durable-identity-root-id/v1";
const IDENTITY_KEY_SCHEDULE_SALT: &[u8] = b"cvt.secure-comm/identity-key-schedule/v1";
const RECORD_STORAGE_KEY_INFO: &[u8] = b"cvt.secure-comm/identity-record-storage-key/v1";
const RECOVERY_KEY_INFO: &[u8] = b"cvt.secure-comm/identity-recovery-wrapping-key/v1";
const CHECKPOINT_STORAGE_KEY_INFO: &[u8] = b"cvt.secure-comm/identity-checkpoint-storage-key/v1";
const CHECKPOINT_AUTH_KEY_INFO: &[u8] = b"cvt.secure-comm/identity-checkpoint-auth-key/v1";
const CHECKPOINT_JOURNAL_DOMAIN: &[u8] = b"cvt.secure-comm/identity-checkpoint-journal/v1";
const CHECKPOINT_MAGIC: [u8; 8] = *b"CVTIDR01";
const CHECKPOINT_VERSION: u16 = 1;
const CHECKPOINT_HEADER_BYTES: usize = 12;
const ROLLBACK_ANCHOR_BYTES: usize = 74;
const CHECKPOINT_TAG_BYTES: usize = 32;
const CHECKPOINT_TAG_OFFSET: usize = CHECKPOINT_HEADER_BYTES + ROLLBACK_ANCHOR_BYTES;
const CHECKPOINT_RESERVED_OFFSET: usize = CHECKPOINT_TAG_OFFSET + CHECKPOINT_TAG_BYTES;

type CheckpointMac = Hmac<Sha256>;

#[derive(Debug)]
pub enum NativeDurableIdentityError {
    DeviceKeyUnavailable,
    DeviceKeyRejected,
    KeyDerivationFailed,
    Identity(SecureCommunicationError),
}

impl fmt::Display for NativeDurableIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceKeyUnavailable => {
                formatter.write_str("platform identity wrapping key is unavailable")
            }
            Self::DeviceKeyRejected => {
                formatter.write_str("platform identity wrapping key was rejected")
            }
            Self::KeyDerivationFailed => {
                formatter.write_str("device-bound identity key derivation failed")
            }
            Self::Identity(error) => error.fmt(formatter),
        }
    }
}

impl Error for NativeDurableIdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Identity(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SecureCommunicationError> for NativeDurableIdentityError {
    fn from(error: SecureCommunicationError) -> Self {
        Self::Identity(error)
    }
}

struct DeviceBoundIdentityKeys {
    storage: Zeroizing<[u8; KEY_BYTES]>,
    recovery: Zeroizing<[u8; KEY_BYTES]>,
    checkpoint_storage: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
    checkpoint_auth: Zeroizing<[u8; KEY_BYTES]>,
}

pub struct NativeIdentityAnchorStore {
    storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
    authentication_key: Zeroizing<[u8; KEY_BYTES]>,
}

impl NativeIdentityAnchorStore {
    fn new(
        storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
        authentication_key: Zeroizing<[u8; KEY_BYTES]>,
    ) -> Self {
        Self {
            storage_key,
            authentication_key,
        }
    }

    fn encode_anchor(
        &self,
        anchor: &RollbackAnchorV1,
    ) -> Result<[u8; JOURNAL_BYTES], SecureCommunicationError> {
        let encoded = anchor.encode()?;
        if encoded.len() != ROLLBACK_ANCHOR_BYTES {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let mut journal = [0_u8; JOURNAL_BYTES];
        journal[..CHECKPOINT_MAGIC.len()].copy_from_slice(&CHECKPOINT_MAGIC);
        journal[8..10].copy_from_slice(&CHECKPOINT_VERSION.to_be_bytes());
        journal[10..12].copy_from_slice(&(ROLLBACK_ANCHOR_BYTES as u16).to_be_bytes());
        journal[CHECKPOINT_HEADER_BYTES..CHECKPOINT_TAG_OFFSET].copy_from_slice(&encoded);
        let tag = checkpoint_tag(&self.authentication_key, &journal[..CHECKPOINT_TAG_OFFSET])?;
        journal[CHECKPOINT_TAG_OFFSET..CHECKPOINT_RESERVED_OFFSET].copy_from_slice(&tag);
        Ok(journal)
    }

    fn decode_anchor(
        &self,
        journal: &[u8; JOURNAL_BYTES],
    ) -> Result<RollbackAnchorV1, SecureCommunicationError> {
        if journal[..CHECKPOINT_MAGIC.len()] != CHECKPOINT_MAGIC
            || journal[8..10] != CHECKPOINT_VERSION.to_be_bytes()
            || journal[10..12] != (ROLLBACK_ANCHOR_BYTES as u16).to_be_bytes()
            || journal[CHECKPOINT_RESERVED_OFFSET..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        verify_checkpoint_tag(
            &self.authentication_key,
            &journal[..CHECKPOINT_TAG_OFFSET],
            &journal[CHECKPOINT_TAG_OFFSET..CHECKPOINT_RESERVED_OFFSET],
        )?;
        RollbackAnchorV1::decode(&journal[CHECKPOINT_HEADER_BYTES..CHECKPOINT_TAG_OFFSET])
            .map_err(|_| SecureCommunicationError::StorageCorrupt)
    }
}

impl RollbackAnchorStore for NativeIdentityAnchorStore {
    fn read_anchor(&mut self) -> Result<Option<RollbackAnchorV1>, SecureCommunicationError> {
        match read_registered(&self.storage_key) {
            RegisteredReadStatus::Missing => Ok(None),
            RegisteredReadStatus::Found(value) => self.decode_anchor(&value).map(Some),
            RegisteredReadStatus::Corrupt => Err(SecureCommunicationError::StorageCorrupt),
            RegisteredReadStatus::Unavailable => Err(SecureCommunicationError::Unavailable),
        }
    }

    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> Result<(), SecureCommunicationError> {
        let expected = expected
            .map(|value| self.encode_anchor(value))
            .transpose()?;
        let replacement = self.encode_anchor(replacement)?;
        match compare_and_write_registered(&self.storage_key, expected.as_ref(), &replacement) {
            WRITE_STATUS_WRITTEN => Ok(()),
            WRITE_STATUS_CONFLICT => Err(SecureCommunicationError::Conflict),
            WRITE_STATUS_INDETERMINATE | WRITE_STATUS_UNAVAILABLE => {
                Err(SecureCommunicationError::Unavailable)
            }
            _ => Err(SecureCommunicationError::Unavailable),
        }
    }
}

pub type NativeDurableIdentityRegistry = DurableIdentityRegistry<NativeIdentityAnchorStore>;

pub fn create_native_durable_identity(
    directory: &Path,
    not_before_slot: u64,
    not_after_slot: u64,
) -> Result<NativeDurableIdentityRegistry, NativeDurableIdentityError> {
    let (root_key, recovery_key, anchor_store) = load_registry_inputs()?;
    Ok(DurableIdentityRegistry::create(
        directory,
        root_key,
        anchor_store,
        &recovery_key,
        not_before_slot,
        not_after_slot,
    )?)
}

pub fn recover_native_durable_identity(
    directory: &Path,
) -> Result<NativeDurableIdentityRegistry, NativeDurableIdentityError> {
    let (root_key, recovery_key, anchor_store) = load_registry_inputs()?;
    Ok(DurableIdentityRegistry::recover(
        directory,
        root_key,
        anchor_store,
        &recovery_key,
    )?)
}

pub fn import_native_durable_identity(
    directory: &Path,
    portable_recovery_key: &cipher_vault_secure_comm_core::secure_communication::IdentityRecoveryKey,
    portable_blob: &[u8],
) -> Result<NativeDurableIdentityRegistry, NativeDurableIdentityError> {
    let (root_key, recovery_key, anchor_store) = load_registry_inputs()?;
    Ok(NativeDurableIdentityRegistry::import_portable_with_barrier(
        directory,
        root_key,
        anchor_store,
        portable_recovery_key,
        portable_blob,
        &recovery_key,
        cipher_vault_secure_comm_core::secure_communication::DurableStoreLimits::default(),
        StdFileDurabilityBarrier,
    )?)
}

pub fn rotate_native_durable_identity(
    registry: &mut NativeDurableIdentityRegistry,
    not_before_slot: u64,
    not_after_slot: u64,
) -> Result<(), NativeDurableIdentityError> {
    let keys = load_device_bound_identity_keys()?;
    let recovery_key = IdentityRecoveryKey::from_bytes(*keys.recovery)?;
    Ok(registry.rotate_device(&recovery_key, not_before_slot, not_after_slot)?)
}

pub fn revalidate_native_durable_identity(
    registry: &mut NativeDurableIdentityRegistry,
) -> Result<(), NativeDurableIdentityError> {
    let (storage_key, recovery_key, _) = load_registry_inputs()?;
    Ok(registry.revalidate_persisted(&storage_key, &recovery_key)?)
}

fn load_registry_inputs() -> Result<
    (
        StorageRootKey,
        IdentityRecoveryKey,
        NativeIdentityAnchorStore,
    ),
    NativeDurableIdentityError,
> {
    let keys = load_device_bound_identity_keys()?;
    let root_key = StorageRootKey::from_bytes(*keys.storage)?;
    let recovery_key = IdentityRecoveryKey::from_bytes(*keys.recovery)?;
    let anchor_store =
        NativeIdentityAnchorStore::new(keys.checkpoint_storage, keys.checkpoint_auth);
    Ok((root_key, recovery_key, anchor_store))
}

fn load_device_bound_identity_keys() -> Result<DeviceBoundIdentityKeys, NativeDurableIdentityError>
{
    let key_id: [u8; KEY_BYTES] = Sha256::digest(IDENTITY_ROOT_KEY_ID_DOMAIN).into();
    let root = load_registered(&key_id, PURPOSE_IDENTITY_RECOVERY, PROTECTION_OS_BOUND).map_err(
        |error| match error {
            crate::error::NativeError::Unavailable => {
                NativeDurableIdentityError::DeviceKeyUnavailable
            }
            _ => NativeDurableIdentityError::DeviceKeyRejected,
        },
    )?;
    derive_device_bound_identity_keys(&root)
}

fn derive_device_bound_identity_keys(
    root: &[u8; KEY_BYTES],
) -> Result<DeviceBoundIdentityKeys, NativeDurableIdentityError> {
    let schedule = Hkdf::<Sha256>::new(Some(IDENTITY_KEY_SCHEDULE_SALT), root);
    Ok(DeviceBoundIdentityKeys {
        storage: expand_key(&schedule, RECORD_STORAGE_KEY_INFO)?,
        recovery: expand_key(&schedule, RECOVERY_KEY_INFO)?,
        checkpoint_storage: expand_key(&schedule, CHECKPOINT_STORAGE_KEY_INFO)?,
        checkpoint_auth: expand_key(&schedule, CHECKPOINT_AUTH_KEY_INFO)?,
    })
}

fn expand_key(
    schedule: &Hkdf<Sha256>,
    info: &[u8],
) -> Result<Zeroizing<[u8; KEY_BYTES]>, NativeDurableIdentityError> {
    let mut output = Zeroizing::new([0_u8; KEY_BYTES]);
    schedule
        .expand(info, output.as_mut())
        .map_err(|_| NativeDurableIdentityError::KeyDerivationFailed)?;
    Ok(output)
}

fn checkpoint_tag(
    key: &[u8; KEY_BYTES],
    encoded: &[u8],
) -> Result<[u8; CHECKPOINT_TAG_BYTES], SecureCommunicationError> {
    let mut mac =
        CheckpointMac::new_from_slice(key).map_err(|_| SecureCommunicationError::CryptoFailure)?;
    mac.update(CHECKPOINT_JOURNAL_DOMAIN);
    mac.update(encoded);
    Ok(mac.finalize().into_bytes().into())
}

fn verify_checkpoint_tag(
    key: &[u8; KEY_BYTES],
    encoded: &[u8],
    tag: &[u8],
) -> Result<(), SecureCommunicationError> {
    let mut mac =
        CheckpointMac::new_from_slice(key).map_err(|_| SecureCommunicationError::CryptoFailure)?;
    mac.update(CHECKPOINT_JOURNAL_DOMAIN);
    mac.update(encoded);
    mac.verify_slice(tag)
        .map_err(|_| SecureCommunicationError::StorageCorrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor() -> RollbackAnchorV1 {
        RollbackAnchorV1 {
            generation: 7,
            state_hash: [0x31; 32],
            authenticator: [0x32; 32],
        }
    }

    #[test]
    fn identity_key_schedule_is_stable_separated_and_device_bound() {
        let first = derive_device_bound_identity_keys(&[0x41; KEY_BYTES]).unwrap();
        let same = derive_device_bound_identity_keys(&[0x41; KEY_BYTES]).unwrap();
        let other = derive_device_bound_identity_keys(&[0x42; KEY_BYTES]).unwrap();

        assert_eq!(*first.storage, *same.storage);
        assert_eq!(*first.recovery, *same.recovery);
        assert_eq!(*first.checkpoint_storage, *same.checkpoint_storage);
        assert_eq!(*first.checkpoint_auth, *same.checkpoint_auth);
        assert_ne!(*first.storage, *first.recovery);
        assert_ne!(*first.storage, *first.checkpoint_storage);
        assert_ne!(*first.recovery, *first.checkpoint_auth);
        assert_ne!(*first.checkpoint_storage, *first.checkpoint_auth);
        assert_ne!(*first.storage, *other.storage);
        assert_ne!(*first.recovery, *other.recovery);
        assert_ne!(*first.checkpoint_storage, *other.checkpoint_storage);
        assert_ne!(*first.checkpoint_auth, *other.checkpoint_auth);
    }

    #[test]
    fn checkpoint_journal_is_exact_authenticated_and_canonical() {
        let store = NativeIdentityAnchorStore::new(
            Zeroizing::new([0x51; STORAGE_KEY_BYTES]),
            Zeroizing::new([0x52; KEY_BYTES]),
        );
        let encoded = store.encode_anchor(&anchor()).unwrap();
        assert_eq!(store.decode_anchor(&encoded).unwrap(), anchor());

        let mut tampered = encoded;
        tampered[CHECKPOINT_HEADER_BYTES + 5] ^= 1;
        assert_eq!(
            store.decode_anchor(&tampered),
            Err(SecureCommunicationError::StorageCorrupt)
        );
        let mut noncanonical = encoded;
        noncanonical[JOURNAL_BYTES - 1] = 1;
        assert_eq!(
            store.decode_anchor(&noncanonical),
            Err(SecureCommunicationError::StorageCorrupt)
        );
    }
}
