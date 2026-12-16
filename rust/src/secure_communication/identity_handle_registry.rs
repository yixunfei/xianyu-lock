//! Shared process-local identity handle namespace.
//!
//! Transient identities retain their Rust-owned device/vault components.
//! Durable identities reserve only a marker: their signing state remains in
//! the device-bound registry and is cloned only after rollback verification.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;

use super::{DeviceIdentity, IdentityVaultKey, RootIdentityVault};

const MAX_IDENTITY_HANDLES: usize = 64;

struct IdentityHandleEntry {
    transient_device: Option<Arc<DeviceIdentity>>,
}

struct IdentityRegistry {
    devices: HandleTable<IdentityHandleEntry>,
    root_vaults: HandleTable<RootIdentityVault>,
    vault_keys: HandleTable<IdentityVaultKey>,
    vaults_by_device: HashMap<u64, (u64, u64)>,
}

impl IdentityRegistry {
    fn new() -> Self {
        Self {
            devices: HandleTable::new(MAX_IDENTITY_HANDLES),
            root_vaults: HandleTable::new(MAX_IDENTITY_HANDLES),
            vault_keys: HandleTable::new(MAX_IDENTITY_HANDLES),
            vaults_by_device: HashMap::new(),
        }
    }

    fn insert_transient(
        &mut self,
        vault_key: IdentityVaultKey,
        root_vault: RootIdentityVault,
        device: DeviceIdentity,
    ) -> NativeResult<u64> {
        let vault_key_handle = self.vault_keys.insert(Arc::new(vault_key))?;
        let root_vault_handle = match self.root_vaults.insert(Arc::new(root_vault)) {
            Ok(handle) => handle,
            Err(error) => {
                self.vault_keys.destroy(vault_key_handle)?;
                return Err(error);
            }
        };
        let entry = IdentityHandleEntry {
            transient_device: Some(Arc::new(device)),
        };
        let device_handle = match self.devices.insert(Arc::new(entry)) {
            Ok(handle) => handle,
            Err(error) => {
                self.root_vaults.destroy(root_vault_handle)?;
                self.vault_keys.destroy(vault_key_handle)?;
                return Err(error);
            }
        };
        self.vaults_by_device
            .insert(device_handle, (root_vault_handle, vault_key_handle));
        Ok(device_handle)
    }

    #[cfg(any(
        all(
            feature = "secure-communication-durable-provider",
            not(target_os = "linux")
        ),
        test
    ))]
    fn reserve_persistent(&mut self) -> NativeResult<u64> {
        self.devices.insert(Arc::new(IdentityHandleEntry {
            transient_device: None,
        }))
    }

    fn get_transient_device(&self, handle: u64) -> NativeResult<Arc<DeviceIdentity>> {
        self.devices
            .get(handle)?
            .transient_device
            .clone()
            .ok_or(NativeError::InvalidHandle)
    }

    fn get_components(
        &self,
        handle: u64,
    ) -> NativeResult<(
        Arc<DeviceIdentity>,
        Arc<RootIdentityVault>,
        Arc<IdentityVaultKey>,
    )> {
        let (root_vault_handle, vault_key_handle) = self
            .vaults_by_device
            .get(&handle)
            .copied()
            .ok_or(NativeError::InvalidHandle)?;
        let device = self.get_transient_device(handle)?;
        let root_vault = self.root_vaults.get(root_vault_handle)?;
        let vault_key = self.vault_keys.get(vault_key_handle)?;
        Ok((device, root_vault, vault_key))
    }

    fn destroy(&mut self, handle: u64) -> NativeResult {
        if let Some((root_vault_handle, vault_key_handle)) =
            self.vaults_by_device.get(&handle).copied()
        {
            self.devices.get(handle)?;
            self.root_vaults.get(root_vault_handle)?;
            self.vault_keys.get(vault_key_handle)?;
            self.devices.destroy(handle)?;
            self.root_vaults.destroy(root_vault_handle)?;
            self.vault_keys.destroy(vault_key_handle)?;
            self.vaults_by_device.remove(&handle);
            return Ok(());
        }
        self.devices.destroy(handle)
    }
}

static IDENTITIES: OnceLock<Mutex<IdentityRegistry>> = OnceLock::new();

pub(crate) fn insert_transient(
    vault_key: IdentityVaultKey,
    root_vault: RootIdentityVault,
    device: DeviceIdentity,
) -> NativeResult<u64> {
    lock_identities()?.insert_transient(vault_key, root_vault, device)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn reserve_persistent() -> NativeResult<u64> {
    lock_identities()?.reserve_persistent()
}

pub(crate) fn get_device(handle: u64) -> NativeResult<Arc<DeviceIdentity>> {
    if let Some(identity) = super::durable_identity_ffi::get_verified_device(handle)? {
        return Ok(identity);
    }
    lock_identities()?.get_transient_device(handle)
}

/// Returns whether a handle owns an in-memory identity. The software
/// ephemeral ABI uses this as a hard boundary so a durable identity can never
/// be routed into a session that intentionally has no recovery or rollback
/// protection.
pub(crate) fn is_transient(handle: u64) -> NativeResult<bool> {
    let identities = lock_identities()?;
    Ok(identities
        .devices
        .get(handle)
        .map(|entry| entry.transient_device.is_some())
        .unwrap_or(false))
}

pub(crate) fn get_components(
    handle: u64,
) -> NativeResult<(
    Arc<DeviceIdentity>,
    Arc<RootIdentityVault>,
    Arc<IdentityVaultKey>,
)> {
    lock_identities()?.get_components(handle)
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    lock_identities()?.destroy(handle)
}

fn identities() -> &'static Mutex<IdentityRegistry> {
    IDENTITIES.get_or_init(|| Mutex::new(IdentityRegistry::new()))
}

fn lock_identities() -> NativeResult<MutexGuard<'static, IdentityRegistry>> {
    identities()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::provision_first_device;

    #[test]
    fn destroy_is_atomic_when_a_transient_association_is_corrupt() {
        let (vault_key, root_vault, device) = provision_first_device(1, 100).unwrap();
        let mut registry = IdentityRegistry::new();
        let device_handle = registry
            .insert_transient(vault_key, root_vault, device)
            .unwrap();
        let (root_handle, vault_key_handle) = registry
            .vaults_by_device
            .get(&device_handle)
            .copied()
            .unwrap();
        registry.vault_keys.destroy(vault_key_handle).unwrap();

        assert_eq!(
            registry.destroy(device_handle),
            Err(NativeError::InvalidHandle)
        );
        assert!(registry.get_transient_device(device_handle).is_ok());
        assert!(registry.vaults_by_device.contains_key(&device_handle));
        assert!(registry.root_vaults.get(root_handle).is_ok());
    }

    #[test]
    fn persistent_marker_never_contains_a_device_secret() {
        let mut registry = IdentityRegistry::new();
        let handle = registry.reserve_persistent().unwrap();
        assert_eq!(
            registry.get_transient_device(handle).err(),
            Some(NativeError::InvalidHandle)
        );
        registry.destroy(handle).unwrap();
    }
}
