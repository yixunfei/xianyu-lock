//! Volatile OpenMLS rows with an explicit wipe contract (not locked memory).
//! Stable schema adapted from OpenMLS 0.6.0; see README.md and LICENSE-MIT.
use std::{collections::HashMap, sync::RwLock};

use openmls_traits::storage::*;
use serde::Serialize;

mod bytes;
mod provider;
#[cfg(test)]
mod tests;

pub(crate) use bytes::{SecretBytes, serialize};

/// Serialized secrets, keys and intermediate JSON buffers wipe on replacement,
/// removal, failure and destruction. No row values are exported through Debug.
#[derive(Default)]
pub struct MemoryStorage {
    pub(crate) values: RwLock<HashMap<SecretBytes, SecretBytes>>,
}

impl core::fmt::Debug for MemoryStorage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemoryStorage").finish_non_exhaustive()
    }
}

impl MemoryStorage {
    fn write<const V: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: SecretBytes,
    ) -> Result<(), MemoryStorageError> {
        let storage_key = build_key_from_slice::<V>(label, key)?;
        self.values
            .write()
            .map_err(|_| MemoryStorageError::LockPoisoned)?
            .insert(storage_key, value);
        Ok(())
    }

    fn append<const V: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: SecretBytes,
    ) -> Result<(), MemoryStorageError> {
        self.change_list::<V>(label, key, value, false)
    }

    fn remove_item<const V: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: SecretBytes,
    ) -> Result<(), MemoryStorageError> {
        self.change_list::<V>(label, key, value, true)
    }

    fn change_list<const V: u16>(
        &self,
        label: &[u8],
        key: &[u8],
        value: SecretBytes,
        remove: bool,
    ) -> Result<(), MemoryStorageError> {
        let storage_key = build_key_from_slice::<V>(label, key)?;
        let mut rows = self
            .values
            .write()
            .map_err(|_| MemoryStorageError::LockPoisoned)?;
        let mut list: Vec<SecretBytes> = match rows.get(&storage_key) {
            Some(bytes) => serde_json::from_slice(bytes)?,
            None => Vec::new(),
        };
        if remove {
            if let Some(index) = list.iter().position(|entry| entry == &value) {
                list.remove(index);
            }
        } else {
            list.push(value);
        }
        // Fully serialize before modifying the old row; errors preserve it.
        rows.insert(storage_key, serialize(&list)?);
        Ok(())
    }

    fn read<const V: u16, E: Entity<V>>(
        &self,
        label: &[u8],
        key: &[u8],
    ) -> Result<Option<E>, MemoryStorageError> {
        let storage_key = build_key_from_slice::<V>(label, key)?;
        let rows = self
            .values
            .read()
            .map_err(|_| MemoryStorageError::LockPoisoned)?;
        rows.get(&storage_key)
            .map(|bytes| serde_json::from_slice(bytes))
            .transpose()
            .map_err(Into::into)
    }

    fn read_list<const V: u16, E: Entity<V>>(
        &self,
        label: &[u8],
        key: &[u8],
    ) -> Result<Vec<E>, MemoryStorageError> {
        let storage_key = build_key_from_slice::<V>(label, key)?;
        let rows = self
            .values
            .read()
            .map_err(|_| MemoryStorageError::LockPoisoned)?;
        let list: Vec<SecretBytes> = match rows.get(&storage_key) {
            Some(bytes) => serde_json::from_slice(bytes)?,
            None => Vec::new(),
        };
        list.iter()
            .map(|bytes| serde_json::from_slice(bytes))
            .collect::<Result<_, _>>()
            .map_err(Into::into)
    }

    fn delete<const V: u16>(&self, label: &[u8], key: &[u8]) -> Result<(), MemoryStorageError> {
        let storage_key = build_key_from_slice::<V>(label, key)?;
        // SecretBytes::drop also erases the removed key, not just its value.
        self.values
            .write()
            .map_err(|_| MemoryStorageError::LockPoisoned)?
            .remove_entry(&storage_key);
        Ok(())
    }
}

#[derive(thiserror::Error, Debug, Copy, Clone, PartialEq, Eq)]
pub enum MemoryStorageError {
    #[error("Invalid or oversized serialized OpenMLS row")]
    SerializationError,
    #[error("OpenMLS memory storage lock poisoned")]
    LockPoisoned,
}

impl From<serde_json::Error> for MemoryStorageError {
    fn from(_: serde_json::Error) -> Self {
        Self::SerializationError
    }
}

fn build_key_from_slice<const V: u16>(
    label: &[u8],
    key: &[u8],
) -> Result<SecretBytes, MemoryStorageError> {
    SecretBytes::concat(&[label, key, &V.to_be_bytes()])
}

fn build_key_from_vec<const V: u16>(
    label: &[u8],
    key: SecretBytes,
) -> Result<SecretBytes, MemoryStorageError> {
    build_key_from_slice::<V>(label, &key)
}

fn build_key<const V: u16, K: Serialize>(
    label: &[u8],
    key: K,
) -> Result<SecretBytes, MemoryStorageError> {
    build_key_from_vec::<V>(label, serialize(&key)?)
}

fn epoch_key_pairs_id(
    group_id: &impl traits::GroupId<CURRENT_VERSION>,
    epoch: &impl traits::EpochKey<CURRENT_VERSION>,
    leaf_index: u32,
) -> Result<SecretBytes, MemoryStorageError> {
    SecretBytes::concat(&[
        &serialize(group_id)?,
        &serialize(epoch)?,
        &serialize(&leaf_index)?,
    ])
}
