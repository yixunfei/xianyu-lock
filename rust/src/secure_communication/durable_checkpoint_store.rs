//! Product-native durable provider bound to the registered platform key host.
//!
//! Callers provide only the database path. The platform root, its identifier,
//! and every derived SQLCipher/authenticator/checkpoint key stay inside the
//! native boundary.

use std::error::Error;
use std::fmt;
use std::path::{Component, Path};

use cipher_vault_secure_comm_durable::{
    DURABLE_CHECKPOINT_JOURNAL_BYTES, DurableCheckpointStore, DurableCheckpointStoreRead,
    DurableCheckpointStoreWriteStatus, DurableProviderCoordinator, DurableProviderError,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::checkpoint_host::{
    JOURNAL_BYTES, RegisteredReadStatus, STORAGE_KEY_BYTES, WRITE_STATUS_CONFLICT,
    WRITE_STATUS_INDETERMINATE, WRITE_STATUS_UNAVAILABLE, WRITE_STATUS_WRITTEN,
    compare_and_write_registered, read_registered,
};
use super::device_key_host::{PROTECTION_OS_BOUND, PURPOSE_STORAGE_ROOT, load_registered};

const _: () = assert!(DURABLE_CHECKPOINT_JOURNAL_BYTES == JOURNAL_BYTES);
const KEY_BYTES: usize = 32;
const STORAGE_ROOT_KEY_ID_DOMAIN: &[u8] = b"cvt.secure-comm/durable-storage-root-id/v1";
const KEY_SCHEDULE_SALT: &[u8] = b"cvt.secure-comm/durable-key-schedule/v1";
const DATABASE_KEY_INFO: &[u8] = b"cvt.secure-comm/sqlcipher-database-key/v1";
const ANCHOR_KEY_INFO: &[u8] = b"cvt.secure-comm/provider-anchor-auth-key/v1";
const CHECKPOINT_KEY_INFO: &[u8] = b"cvt.secure-comm/checkpoint-storage-key/v1";

#[derive(Debug)]
pub enum NativeDurableProviderError {
    DeviceKeyUnavailable,
    DeviceKeyRejected,
    KeyDerivationFailed,
    Provider(DurableProviderError),
}

impl fmt::Display for NativeDurableProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceKeyUnavailable => {
                formatter.write_str("platform device-bound storage key is unavailable")
            }
            Self::DeviceKeyRejected => {
                formatter.write_str("platform device-bound storage key was rejected")
            }
            Self::KeyDerivationFailed => {
                formatter.write_str("device-bound durable key derivation failed")
            }
            Self::Provider(error) => error.fmt(formatter),
        }
    }
}

impl Error for NativeDurableProviderError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DurableProviderError> for NativeDurableProviderError {
    fn from(error: DurableProviderError) -> Self {
        Self::Provider(error)
    }
}

struct DeviceBoundDurableKeys {
    database: Zeroizing<[u8; KEY_BYTES]>,
    anchor: Zeroizing<[u8; KEY_BYTES]>,
    checkpoint: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
}

pub struct NativeCheckpointStore {
    storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
}

impl NativeCheckpointStore {
    fn new(storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>) -> Self {
        Self { storage_key }
    }
}

impl DurableCheckpointStore for NativeCheckpointStore {
    fn read(&mut self) -> DurableCheckpointStoreRead {
        match read_registered(&self.storage_key) {
            RegisteredReadStatus::Missing => DurableCheckpointStoreRead::Missing,
            RegisteredReadStatus::Found(value) => DurableCheckpointStoreRead::Found(value),
            RegisteredReadStatus::Corrupt => DurableCheckpointStoreRead::Corrupt,
            RegisteredReadStatus::Unavailable => DurableCheckpointStoreRead::Unavailable,
        }
    }

    fn compare_and_write(
        &mut self,
        expected: Option<&[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]>,
        replacement: &[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES],
    ) -> DurableCheckpointStoreWriteStatus {
        match compare_and_write_registered(&self.storage_key, expected, replacement) {
            WRITE_STATUS_WRITTEN => DurableCheckpointStoreWriteStatus::Written,
            WRITE_STATUS_CONFLICT => DurableCheckpointStoreWriteStatus::Conflict,
            WRITE_STATUS_INDETERMINATE => DurableCheckpointStoreWriteStatus::Indeterminate,
            WRITE_STATUS_UNAVAILABLE => DurableCheckpointStoreWriteStatus::Unavailable,
            _ => DurableCheckpointStoreWriteStatus::Indeterminate,
        }
    }
}

pub type NativeDurableProviderCoordinator = DurableProviderCoordinator<NativeCheckpointStore>;

pub fn initialize_native_durable_provider(
    path: &Path,
) -> Result<NativeDurableProviderCoordinator, NativeDurableProviderError> {
    let keys = load_device_bound_keys(path)?;
    Ok(NativeDurableProviderCoordinator::initialize_empty(
        path,
        &keys.database,
        *keys.anchor,
        NativeCheckpointStore::new(keys.checkpoint),
    )?)
}

pub fn recover_native_durable_provider(
    path: &Path,
) -> Result<NativeDurableProviderCoordinator, NativeDurableProviderError> {
    let keys = load_device_bound_keys(path)?;
    Ok(NativeDurableProviderCoordinator::recover(
        path,
        &keys.database,
        *keys.anchor,
        NativeCheckpointStore::new(keys.checkpoint),
    )?)
}

fn load_device_bound_keys(
    path: &Path,
) -> Result<DeviceBoundDurableKeys, NativeDurableProviderError> {
    let scope = database_scope(path)?;
    let key_id: [u8; KEY_BYTES] = Sha256::digest(STORAGE_ROOT_KEY_ID_DOMAIN).into();
    let root =
        load_registered(&key_id, PURPOSE_STORAGE_ROOT, PROTECTION_OS_BOUND).map_err(|error| {
            match error {
                crate::error::NativeError::Unavailable => {
                    NativeDurableProviderError::DeviceKeyUnavailable
                }
                _ => NativeDurableProviderError::DeviceKeyRejected,
            }
        })?;
    // Each database, including the runtime probe, owns a separate checkpoint.
    // Binding the canonical location also rejects a copied database at a new path.
    let schedule = Hkdf::<Sha256>::new(Some(b"cvt.secure-comm/database-scope/v1"), &*root);
    let scoped_root = expand_key(&schedule, &scope)?;
    derive_device_bound_keys(&scoped_root)
}

pub(crate) fn database_scope(path: &Path) -> Result<[u8; 32], NativeDurableProviderError> {
    let invalid = || NativeDurableProviderError::Provider(DurableProviderError::InvalidInput);
    if !path.is_absolute()
        || path
            .components()
            .any(|v| matches!(v, Component::CurDir | Component::ParentDir))
    {
        return Err(invalid());
    }
    let parent = path
        .parent()
        .ok_or_else(invalid)?
        .canonicalize()
        .map_err(|_| invalid())?;
    let name = path.file_name().ok_or_else(invalid)?;
    let location = parent.join(name);
    let location = location.to_str().ok_or_else(invalid)?;
    #[cfg(target_os = "windows")]
    let location = location.to_ascii_lowercase();
    Ok(Sha256::digest(location.as_bytes()).into())
}

fn derive_device_bound_keys(
    root: &[u8; KEY_BYTES],
) -> Result<DeviceBoundDurableKeys, NativeDurableProviderError> {
    let schedule = Hkdf::<Sha256>::new(Some(KEY_SCHEDULE_SALT), root);
    Ok(DeviceBoundDurableKeys {
        database: expand_key(&schedule, DATABASE_KEY_INFO)?,
        anchor: expand_key(&schedule, ANCHOR_KEY_INFO)?,
        checkpoint: expand_key(&schedule, CHECKPOINT_KEY_INFO)?,
    })
}

fn expand_key(
    schedule: &Hkdf<Sha256>,
    info: &[u8],
) -> Result<Zeroizing<[u8; KEY_BYTES]>, NativeDurableProviderError> {
    let mut output = Zeroizing::new([0_u8; KEY_BYTES]);
    schedule
        .expand(info, output.as_mut())
        .map_err(|_| NativeDurableProviderError::KeyDerivationFailed)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn key_schedule_is_stable_domain_separated_and_root_bound() {
        let first = derive_device_bound_keys(&[0x31; KEY_BYTES]).unwrap();
        let same = derive_device_bound_keys(&[0x31; KEY_BYTES]).unwrap();
        let other = derive_device_bound_keys(&[0x32; KEY_BYTES]).unwrap();

        assert_eq!(*first.database, *same.database);
        assert_eq!(*first.anchor, *same.anchor);
        assert_eq!(*first.checkpoint, *same.checkpoint);
        assert_ne!(*first.database, *first.anchor);
        assert_ne!(*first.database, *first.checkpoint);
        assert_ne!(*first.anchor, *first.checkpoint);
        assert_ne!(*first.database, *other.database);
        assert_ne!(*first.anchor, *other.anchor);
        assert_ne!(*first.checkpoint, *other.checkpoint);
        assert!(first.database.iter().any(|byte| *byte != 0));
        assert!(first.anchor.iter().any(|byte| *byte != 0));
        assert!(first.checkpoint.iter().any(|byte| *byte != 0));
        assert_eq!(
            *first.database,
            hex!("8cf861e8acb7882488ebafea0e4a6b9cb7e6eb9ae22c1d415c6b38dbdba8a5b2")
        );
        assert_eq!(
            *first.anchor,
            hex!("791df0a4f73a76b79ff2f4a1b80b6b441adbf50e8b505b64230af813115b81e1")
        );
        assert_eq!(
            *first.checkpoint,
            hex!("ec892d7de23090f9060f3c1a926d133e0393ab0d6712e6a508e71a2ecf958474")
        );
        assert_eq!(
            <[u8; KEY_BYTES]>::from(Sha256::digest(STORAGE_ROOT_KEY_ID_DOMAIN)),
            hex!("d2329774db16922874fd65a1b4144f44dc3dc112808b87b35fffa51fdcf37d3f")
        );
    }
}
