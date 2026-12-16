//! Crash-consistent identity registry candidate.
//!
//! The native FFI handle table is intentionally process-local: opaque handles
//! cannot be persisted safely and must never be treated as an identity
//! backup.  This module provides the missing storage-facing boundary.  It
//! stores the authenticated [`IdentityRecoveryBlobV1`] in the encrypted
//! two-slot record store and restores a fresh in-memory handle set after a
//! restart.  The caller still has to supply the platform-bound storage root,
//! recovery key and rollback anchor; without those providers this remains a
//! candidate and does not enable a product capability.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use super::durable_pairing::{
    DURABLE_PAIRING_REGISTRY_RECORD_ID, DurableInvitationDirection, DurableInvitationFacts,
    DurablePairingRegistryV1,
};
#[cfg(feature = "openmls-provider")]
use super::durable_pairing::{PairingTrustMethod, TrustedPeerBinding, TrustedPeerContext};
use super::durable_record_store::{
    DurableEncryptedRecordStore, DurableStoreLimits, FileDurabilityBarrier, RollbackAnchorStore,
    StdFileDurabilityBarrier,
};
use super::error::{SecureCommunicationError, SecureResult};
use super::identity::{
    DeviceCertificateV1, DeviceIdentity, IdentityRecoveryBlobV1, IdentityRecoveryKey,
    IdentityVaultKey, RootIdentityVault, provision_first_device,
};
use super::limits::OBJECT_ID_BYTES;
use super::record_store::{RecordDomain, StorageRootKey};

mod clock;
mod setup;
pub use setup::{PAIRING_SETUP_BYTES, PendingPairingSetup};

/// Stable encrypted-record id for the one active local identity.  The id is
/// a namespace marker only; it contains no key material and is not a public
/// contact identifier.
pub const IDENTITY_REGISTRY_RECORD_ID: [u8; OBJECT_ID_BYTES] = *b"cvt.identity/v02";

/// A durable identity registry whose handles can be recreated after process
/// termination.  Root/vault/device objects stay Rust-owned for the lifetime
/// of this value; only the encrypted recovery blob crosses the storage API.
pub struct DurableIdentityRegistry<
    A: RollbackAnchorStore,
    B: FileDurabilityBarrier = StdFileDurabilityBarrier,
> {
    pub(super) store: DurableEncryptedRecordStore<A, B>,
    vault_key: IdentityVaultKey,
    root_vault: RootIdentityVault,
    device: DeviceIdentity,
    pairing: DurablePairingRegistryV1,
}

impl<A: RollbackAnchorStore> DurableIdentityRegistry<A, StdFileDurabilityBarrier> {
    /// Creates the one local identity and fails if a committed registry
    /// already exists. The initial identity record and rollback anchor share
    /// the first durable publication.
    pub fn create(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        recovery_key: &IdentityRecoveryKey,
        not_before_slot: u64,
        not_after_slot: u64,
    ) -> SecureResult<Self> {
        Self::create_with_barrier(
            directory,
            root_key,
            anchor_store,
            recovery_key,
            not_before_slot,
            not_after_slot,
            DurableStoreLimits::default(),
            StdFileDurabilityBarrier,
        )
    }

    /// Recovers an existing registry and never creates an empty replacement
    /// when the external anchor is missing.
    pub fn recover(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        recovery_key: &IdentityRecoveryKey,
    ) -> SecureResult<Self> {
        Self::recover_with_barrier(
            directory,
            root_key,
            anchor_store,
            recovery_key,
            DurableStoreLimits::default(),
            StdFileDurabilityBarrier,
        )
    }

    /// Opens an existing registry or atomically creates the first identity
    /// record.  `recovery_key` is borrowed and is never retained by the
    /// registry; callers should obtain it from a platform-bound secret store
    /// for each explicit recovery/rotation operation.
    pub fn open_or_create(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        recovery_key: &IdentityRecoveryKey,
        not_before_slot: u64,
        not_after_slot: u64,
    ) -> SecureResult<Self> {
        Self::open_or_create_with_barrier(
            directory,
            root_key,
            anchor_store,
            recovery_key,
            not_before_slot,
            not_after_slot,
            DurableStoreLimits::default(),
            StdFileDurabilityBarrier,
        )
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableIdentityRegistry<A, B> {
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the explicit platform durability inputs"
    )]
    pub fn create_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        recovery_key: &IdentityRecoveryKey,
        not_before_slot: u64,
        not_after_slot: u64,
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        validate_validity_window(not_before_slot, not_after_slot)?;
        let initial_blob = create_initial_blob(recovery_key, not_before_slot, not_after_slot)?;
        let created = Arc::new(AtomicBool::new(false));
        let closure_flag = Arc::clone(&created);
        let store = DurableEncryptedRecordStore::open_or_create_with_initial_record(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            move || {
                closure_flag.store(true, Ordering::Release);
                Ok((
                    RecordDomain::Identity,
                    IDENTITY_REGISTRY_RECORD_ID,
                    initial_blob,
                ))
            },
        )?;
        if !created.load(Ordering::Acquire) {
            return Err(SecureCommunicationError::Conflict);
        }
        Self::restore_from_store(store, recovery_key)
    }

    /// Recovery checks the external anchor before opening the file store so a
    /// missing identity can never be converted into a committed empty store.
    pub fn recover_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        mut anchor_store: A,
        recovery_key: &IdentityRecoveryKey,
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        if anchor_store.read_anchor()?.is_none() {
            return if dedicated_directory_is_empty(directory.as_ref())? {
                Err(SecureCommunicationError::NotFound)
            } else {
                Err(SecureCommunicationError::RollbackDetected)
            };
        }
        let store = DurableEncryptedRecordStore::open_with_barrier(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
        )?;
        Self::restore_from_store(store, recovery_key)
    }

    /// Variant used by platform probes to inject an explicit directory
    /// durability implementation and smaller test limits.
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the explicit platform durability inputs"
    )]
    pub fn open_or_create_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        recovery_key: &IdentityRecoveryKey,
        not_before_slot: u64,
        not_after_slot: u64,
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        validate_validity_window(not_before_slot, not_after_slot)?;

        // Build candidate bytes before entering the store, but let the
        // durable store decide whether to publish them while holding its
        // process lock. Reading the external anchor here and then deciding
        // whether to create would let two processes both observe an empty
        // registry and mint different roots before either CAS wins. Losing
        // candidates are never exposed and are discarded after the locked
        // open observes the winner.
        let initial_blob = create_initial_blob(recovery_key, not_before_slot, not_after_slot)?;
        let store = DurableEncryptedRecordStore::open_or_create_with_initial_record(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            move || {
                Ok((
                    RecordDomain::Identity,
                    IDENTITY_REGISTRY_RECORD_ID,
                    initial_blob,
                ))
            },
        )?;
        Self::restore_from_store(store, recovery_key)
    }

    /// Imports a portable recovery blob into a new durable registry.
    ///
    /// The portable key is used only to decrypt the candidate identity. The
    /// committed record is immediately re-encrypted with the device-bound
    /// recovery key, and the store publishes its first record and rollback
    /// anchor as one create transaction. Existing state is never replaced.
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the explicit durability inputs"
    )]
    pub fn import_portable_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        portable_recovery_key: &IdentityRecoveryKey,
        portable_blob: &[u8],
        recovery_key: &IdentityRecoveryKey,
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        let portable = IdentityRecoveryBlobV1::decode(portable_blob)?;
        let (vault_key, root_vault, device) = portable.restore(portable_recovery_key)?;
        let durable_blob =
            IdentityRecoveryBlobV1::create(recovery_key, &vault_key, &root_vault, &device)?
                .encode()?;
        let created = Arc::new(AtomicBool::new(false));
        let closure_flag = Arc::clone(&created);
        let store = DurableEncryptedRecordStore::open_or_create_with_initial_record(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            move || {
                closure_flag.store(true, Ordering::Release);
                Ok((
                    RecordDomain::Identity,
                    IDENTITY_REGISTRY_RECORD_ID,
                    durable_blob,
                ))
            },
        )?;
        if !created.load(Ordering::Acquire) {
            return Err(SecureCommunicationError::Conflict);
        }
        Self::restore_from_store(store, recovery_key)
    }

    fn restore_from_store(
        mut store: DurableEncryptedRecordStore<A, B>,
        recovery_key: &IdentityRecoveryKey,
    ) -> SecureResult<Self> {
        let encoded = store
            .get(RecordDomain::Identity, &IDENTITY_REGISTRY_RECORD_ID)
            .map_err(|error| match error {
                SecureCommunicationError::NotFound => SecureCommunicationError::StorageCorrupt,
                other => other,
            })?;
        let blob = IdentityRecoveryBlobV1::decode(&encoded)?;
        let (vault_key, root_vault, device) = blob.restore(recovery_key)?;
        if device.root_public_key() != blob.root_public_key()
            || device.certificate().device_id != blob.device_id()
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let pairing = match store.get(RecordDomain::Contact, &DURABLE_PAIRING_REGISTRY_RECORD_ID) {
            Ok(encoded) => DurablePairingRegistryV1::decode(&encoded, device.root_public_key())?,
            Err(SecureCommunicationError::NotFound) => {
                DurablePairingRegistryV1::new(device.root_public_key())?
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            store,
            vault_key,
            root_vault,
            device,
            pairing,
        })
    }

    /// Verifies the platform rollback anchor immediately before a caller uses
    /// the registry as an identity admission source.
    pub fn verify_anchor(&mut self) -> SecureResult {
        self.store.verify_anchor()
    }

    /// Rechecks disk state and restores the sealed credential with freshly
    /// acquired platform keys while keeping the current identity handle alive.
    pub fn revalidate_persisted(
        &mut self,
        storage_key: &StorageRootKey,
        recovery_key: &IdentityRecoveryKey,
    ) -> SecureResult {
        self.store.verify_persisted_snapshot(storage_key)?;
        let encoded = self.export_recovery_blob()?;
        let blob = IdentityRecoveryBlobV1::decode(&encoded)?;
        let (_, _, device) = blob.restore(recovery_key)?;
        if device.root_public_key() != self.device.root_public_key()
            || device.mls_leaf_public_key() != self.device.mls_leaf_public_key()
            || device.certificate().canonical_hash()?
                != self.device.certificate().canonical_hash()?
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        self.verify_anchor()
    }

    pub fn generation(&self) -> u64 {
        self.store.generation()
    }

    pub fn anchor(&self) -> super::record_store::RollbackAnchorV1 {
        self.store.anchor()
    }

    pub fn device(&self) -> &DeviceIdentity {
        &self.device
    }

    pub fn certificate(&self) -> &DeviceCertificateV1 {
        self.device.certificate()
    }

    pub fn root_public_key(&self) -> [u8; 32] {
        self.device.root_public_key()
    }

    /// Returns the encrypted recovery artifact currently committed in the
    /// registry. The bytes are copied into zeroizing storage and are never a
    /// plaintext export of the root or device seeds.
    pub fn export_recovery_blob(&mut self) -> SecureResult<Zeroizing<Vec<u8>>> {
        let encoded = self
            .store
            .get(RecordDomain::Identity, &IDENTITY_REGISTRY_RECORD_ID)?;
        let blob = IdentityRecoveryBlobV1::decode(&encoded)?;
        Ok(Zeroizing::new(blob.encode()?))
    }

    /// Rewraps identity material for a portable backup without exporting the
    /// installation wrapping key, pairings or sessions. The caller supplies a
    /// fresh high-entropy key that remains in native protected memory.
    pub fn export_portable_recovery(
        &mut self,
        recovery_key: &IdentityRecoveryKey,
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.verify_anchor()?;
        let blob = IdentityRecoveryBlobV1::create(
            recovery_key,
            &self.vault_key,
            &self.root_vault,
            &self.device,
        )?;
        self.verify_anchor()?;
        Ok(Zeroizing::new(blob.encode()?))
    }

    /// Persists an invitation created by this identity. The invitation and
    /// its future peer admission share the identity store's external rollback
    /// anchor; callers receive no new facts until that publication succeeds.
    pub fn store_local_invitation(
        &mut self,
        encoded: &[u8],
        current_slot: u64,
    ) -> SecureResult<(DurableInvitationFacts, bool)> {
        self.store_invitation(encoded, DurableInvitationDirection::Local, current_slot)
    }

    /// Persists an authenticated-but-not-yet-trusted peer invitation. Trust
    /// is published separately by [`Self::admit_peer`] after the user-visible
    /// comparison has completed.
    pub fn store_peer_invitation(
        &mut self,
        encoded: &[u8],
        current_slot: u64,
    ) -> SecureResult<(DurableInvitationFacts, bool)> {
        self.store_invitation(encoded, DurableInvitationDirection::Peer, current_slot)
    }

    /// Restores an exact invitation only after rechecking the live rollback
    /// anchor and its current validity window. The secret-bearing bytes remain
    /// in zeroizing Rust storage and must not be returned through product FFI.
    pub fn recover_invitation(
        &mut self,
        invitation_id: &[u8; 16],
        current_slot: u64,
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.observe_time_slot(current_slot)?;
        self.store.verify_anchor()?;
        self.pairing.invitation_at(invitation_id, current_slot)
    }

    /// Loads a persisted invitation after checking the live rollback anchor.
    /// The caller is responsible for the operation-time validity check; this
    /// narrow native-only primitive exists so an opaque legacy handle can be
    /// cloned into a durable pairing operation without retaining plaintext in
    /// the process-local handle table.
    pub fn load_invitation(
        &mut self,
        invitation_id: &[u8; 16],
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.store.verify_anchor()?;
        self.pairing.invitation(invitation_id)
    }

    /// Converts a persisted peer invitation into a durable trusted binding.
    /// The OpenMLS KeyPackage credential is checked inside Rust before the
    /// candidate aggregate and external rollback anchor are published.
    #[cfg(feature = "openmls-provider")]
    pub fn admit_peer_confirmed(
        &mut self,
        invitation_id: [u8; 16],
        current_slot: u64,
        trust_method: PairingTrustMethod,
        confirmation: &super::pairing_confirmation::PairingConfirmation,
    ) -> SecureResult<(TrustedPeerBinding, bool)> {
        // Advancing the clock is this call's own publication, not a change to
        // the identity the user confirmed. Other intervening writes still fail
        // the generation comparison below.
        let confirmed_generation = self.generation();
        self.observe_time_slot(current_slot)?;
        self.store.verify_anchor()?;
        let encoded = self.pairing.invitation_at(&invitation_id, current_slot)?;
        let facts = DurableInvitationFacts::inspect(&encoded, current_slot)?;
        confirmation.verify(confirmed_generation, &facts)?;
        self.admit_peer(invitation_id, current_slot, trust_method)
    }

    #[cfg(feature = "openmls-provider")]
    fn admit_peer(
        &mut self,
        invitation_id: [u8; 16],
        current_slot: u64,
        trust_method: PairingTrustMethod,
    ) -> SecureResult<(TrustedPeerBinding, bool)> {
        self.observe_time_slot(current_slot)?;
        self.store.verify_anchor()?;
        let mut candidate = self.pairing.clone();
        let (binding, changed) = candidate.admit_peer(invitation_id, current_slot, trust_method)?;
        if changed {
            self.publish_pairing(candidate)?;
        }
        Ok((binding, changed))
    }

    /// Reopens the exact KeyPackage and credential binding for an admitted
    /// peer. This is an internal native-session input and must remain opaque
    /// to Dart.
    #[cfg(feature = "openmls-provider")]
    pub fn trusted_peer_context(
        &mut self,
        admission_id: &[u8; 16],
        current_slot: u64,
    ) -> SecureResult<TrustedPeerContext> {
        self.observe_time_slot(current_slot)?;
        self.store.verify_anchor()?;
        self.pairing
            .trusted_peer_context(admission_id, current_slot)
    }

    /// Issues a new device certificate under the same root and atomically
    /// replaces the persisted recovery record. The in-memory device changes
    /// only after the encrypted record and external rollback anchor commit.
    pub fn rotate_device(
        &mut self,
        recovery_key: &IdentityRecoveryKey,
        not_before_slot: u64,
        not_after_slot: u64,
    ) -> SecureResult {
        validate_validity_window(not_before_slot, not_after_slot)?;
        // Prove possession of the key that currently protects the durable
        // identity before preparing a replacement.  Otherwise a caller that
        // accidentally supplies a different key could publish an unrecoverable
        // record and strand the identity after a successful rotation.
        let current_encoded = self
            .store
            .get(RecordDomain::Identity, &IDENTITY_REGISTRY_RECORD_ID)?;
        let current_blob = IdentityRecoveryBlobV1::decode(&current_encoded)?;
        let (_, _, persisted_device) = current_blob.restore(recovery_key)?;
        if persisted_device.certificate().canonical_hash()?
            != self.device.certificate().canonical_hash()?
            || persisted_device.root_public_key() != self.device.root_public_key()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let current = self.device.certificate();
        let serial = current
            .serial
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        let predecessor = current.canonical_hash()?;
        let next = self.root_vault.issue_device(
            &self.vault_key,
            serial,
            predecessor,
            not_before_slot,
            not_after_slot,
        )?;
        let blob =
            IdentityRecoveryBlobV1::create(recovery_key, &self.vault_key, &self.root_vault, &next)?;
        let encoded = blob.encode()?;
        self.store.put_or_replace(
            RecordDomain::Identity,
            IDENTITY_REGISTRY_RECORD_ID,
            &encoded,
        )?;
        self.device = next;
        Ok(())
    }

    fn store_invitation(
        &mut self,
        encoded: &[u8],
        direction: DurableInvitationDirection,
        current_slot: u64,
    ) -> SecureResult<(DurableInvitationFacts, bool)> {
        self.observe_time_slot(current_slot)?;
        self.store.verify_anchor()?;
        let mut candidate = self.pairing.clone();
        let (facts, changed) = candidate.store_invitation(encoded, direction, current_slot)?;
        if changed {
            self.publish_pairing(candidate)?;
        }
        Ok((facts, changed))
    }

    fn publish_pairing(&mut self, candidate: DurablePairingRegistryV1) -> SecureResult {
        let encoded = Zeroizing::new(candidate.encode()?);
        self.store.put_or_replace(
            RecordDomain::Contact,
            DURABLE_PAIRING_REGISTRY_RECORD_ID,
            &encoded,
        )?;
        self.pairing = candidate;
        Ok(())
    }
}

fn validate_validity_window(not_before_slot: u64, not_after_slot: u64) -> SecureResult {
    use super::identity::MAX_DEVICE_VALIDITY_SLOTS;
    if not_after_slot <= not_before_slot || not_after_slot - not_before_slot > MAX_DEVICE_VALIDITY_SLOTS {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(())
}

fn create_initial_blob(
    recovery_key: &IdentityRecoveryKey,
    not_before_slot: u64,
    not_after_slot: u64,
) -> SecureResult<Vec<u8>> {
    let (vault_key, root_vault, device) = provision_first_device(not_before_slot, not_after_slot)?;
    IdentityRecoveryBlobV1::create(recovery_key, &vault_key, &root_vault, &device)?.encode()
}

fn dedicated_directory_is_empty(directory: &Path) -> SecureResult<bool> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(SecureCommunicationError::StorageCorrupt)
        }
        Ok(_) => Ok(fs::read_dir(directory)
            .map_err(|_| SecureCommunicationError::Unavailable)?
            .next()
            .is_none()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(SecureCommunicationError::Unavailable),
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> core::fmt::Debug
    for DurableIdentityRegistry<A, B>
{
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DurableIdentityRegistry")
            .field("generation", &self.generation())
            .field("root_public_key", &self.root_public_key())
            .field("certificate_serial", &self.certificate().serial)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    mod clock_tests;
    mod recovery_import_tests;
    #[cfg(feature = "openmls-provider")]
    mod setup_tests;
    mod workflow_tests;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::durable_record_store::RollbackAnchorStore;
    use super::super::record_store::RollbackAnchorV1;
    #[cfg(feature = "openmls-provider")]
    use super::super::{PairingInvitationV1, compute_key_package_ref};
    use super::*;
    #[cfg(feature = "openmls-provider")]
    use crate::secure_communication::openmls_provider::{OpenMlsSession, SessionRole};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new() -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cvt-secure-comm-identity-{}-{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Default)]
    struct SharedAnchor(Arc<Mutex<Option<RollbackAnchorV1>>>);

    impl RollbackAnchorStore for SharedAnchor {
        fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>> {
            Ok(*self.0.lock().unwrap())
        }

        fn compare_and_write_anchor(
            &mut self,
            expected: Option<&RollbackAnchorV1>,
            replacement: &RollbackAnchorV1,
        ) -> SecureResult {
            let mut current = self.0.lock().unwrap();
            let matches = match (*current, expected) {
                (None, None) => true,
                (Some(value), Some(expected)) => value == *expected,
                _ => false,
            };
            if !matches {
                return Err(SecureCommunicationError::Conflict);
            }
            *current = Some(*replacement);
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct RejectingAnchor {
        inner: SharedAnchor,
        reject_writes: Arc<AtomicBool>,
    }

    impl RejectingAnchor {
        #[allow(dead_code)]
        fn set_reject_writes(&self, reject: bool) {
            self.reject_writes.store(reject, Ordering::Release);
        }
    }

    impl RollbackAnchorStore for RejectingAnchor {
        fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>> {
            self.inner.read_anchor()
        }

        fn compare_and_write_anchor(
            &mut self,
            expected: Option<&RollbackAnchorV1>,
            replacement: &RollbackAnchorV1,
        ) -> SecureResult {
            if self.reject_writes.load(Ordering::Acquire) {
                return Err(SecureCommunicationError::Unavailable);
            }
            self.inner.compare_and_write_anchor(expected, replacement)
        }
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct TestDurability;

    impl FileDurabilityBarrier for TestDurability {
        fn sync_file(&self, file: &std::fs::File) -> SecureResult {
            file.sync_all()
                .map_err(|_| SecureCommunicationError::Unavailable)
        }

        fn sync_directory(&self, _directory: &Path) -> SecureResult {
            Ok(())
        }
    }

    fn key() -> StorageRootKey {
        StorageRootKey::from_bytes([0x41; 32]).unwrap()
    }

    fn recovery_key() -> IdentityRecoveryKey {
        IdentityRecoveryKey::from_bytes([0x42; 32]).unwrap()
    }

    #[cfg(feature = "openmls-provider")]
    fn encoded_peer_invitation(
        local: &DeviceIdentity,
        peer: &DeviceIdentity,
        marker: u8,
        tamper_key_package: bool,
    ) -> Vec<u8> {
        let mut session = OpenMlsSession::create_with_generation(
            Arc::new(peer.clone()),
            &local.certificate().encode().unwrap(),
            local.mls_leaf_public_key(),
            local.root_public_key(),
            None,
            [marker; 16],
            20,
            1,
            SessionRole::Recipient,
        )
        .unwrap();
        let (mut key_package, mut key_package_ref) = session.export_key_package().unwrap();
        if tamper_key_package {
            let last = key_package.len() - 1;
            key_package[last] ^= 1;
            key_package_ref = compute_key_package_ref(&key_package).unwrap();
        }
        PairingInvitationV1::create(peer, key_package_ref, &key_package, 20, 80, 0, &[])
            .unwrap()
            .encode()
            .unwrap()
    }

    #[test]
    fn identity_survives_drop_and_reopen_with_the_same_anchor() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let recovery_key = recovery_key();
        let registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let root = registry.root_public_key();
        let certificate = registry.certificate().encode().unwrap();
        let anchor_value = registry.anchor();
        assert_eq!(registry.generation(), 1);
        drop(registry);

        let reopened = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor,
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        assert_eq!(reopened.root_public_key(), root);
        assert_eq!(reopened.certificate().encode().unwrap(), certificate);
        assert_eq!(reopened.anchor(), anchor_value);
    }

    #[test]
    fn exclusive_create_conflicts_and_recover_restores_the_winner() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let recovery_key = recovery_key();
        let registry = DurableIdentityRegistry::create_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let root = registry.root_public_key();
        let committed = registry.anchor();
        drop(registry);

        assert!(matches!(
            DurableIdentityRegistry::create_with_barrier(
                &directory.0,
                key(),
                anchor.clone(),
                &recovery_key,
                1,
                100,
                DurableStoreLimits::default(),
                TestDurability,
            ),
            Err(SecureCommunicationError::Conflict)
        ));
        assert_eq!(*anchor.0.lock().unwrap(), Some(committed));

        let recovered = DurableIdentityRegistry::recover_with_barrier(
            &directory.0,
            key(),
            anchor,
            &recovery_key,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        assert_eq!(recovered.root_public_key(), root);
        assert_eq!(recovered.anchor(), committed);
    }

    #[test]
    fn recover_never_creates_and_missing_anchor_with_files_is_rollback() {
        let empty = TempDirectory::new();
        let empty_anchor = SharedAnchor::default();
        assert!(matches!(
            DurableIdentityRegistry::recover_with_barrier(
                &empty.0,
                key(),
                empty_anchor.clone(),
                &recovery_key(),
                DurableStoreLimits::default(),
                TestDurability,
            ),
            Err(SecureCommunicationError::NotFound)
        ));
        assert_eq!(*empty_anchor.0.lock().unwrap(), None);
        assert!(fs::read_dir(&empty.0).unwrap().next().is_none());

        let directory = TempDirectory::new();
        let registry = DurableIdentityRegistry::create_with_barrier(
            &directory.0,
            key(),
            SharedAnchor::default(),
            &recovery_key(),
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        drop(registry);
        assert!(matches!(
            DurableIdentityRegistry::recover_with_barrier(
                &directory.0,
                key(),
                SharedAnchor::default(),
                &recovery_key(),
                DurableStoreLimits::default(),
                TestDurability,
            ),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    }

    #[test]
    fn wrong_recovery_key_and_missing_record_fail_closed() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let recovery_key = recovery_key();
        let registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let trusted = registry.anchor();
        drop(registry);

        let wrong = IdentityRecoveryKey::from_bytes([0x43; 32]).unwrap();
        assert!(matches!(
            DurableIdentityRegistry::open_or_create_with_barrier(
                &directory.0,
                key(),
                anchor.clone(),
                &wrong,
                1,
                100,
                DurableStoreLimits::default(),
                TestDurability,
            ),
            Err(SecureCommunicationError::AuthenticationFailed)
                | Err(SecureCommunicationError::CryptoFailure)
        ));

        // A trusted generation without the identity record is ambiguous and
        // must never trigger automatic identity replacement.
        let empty_dir = TempDirectory::new();
        let empty_store = DurableEncryptedRecordStore::open_with_barrier(
            &empty_dir.0,
            key(),
            SharedAnchor::default(),
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let generation_zero_anchor = empty_store.anchor();
        drop(empty_store);
        let anchor_with_empty_generation =
            SharedAnchor(Arc::new(Mutex::new(Some(generation_zero_anchor))));
        assert_eq!(
            DurableIdentityRegistry::open_or_create_with_barrier(
                &empty_dir.0,
                key(),
                anchor_with_empty_generation,
                &recovery_key,
                1,
                100,
                DurableStoreLimits::default(),
                TestDurability,
            )
            .unwrap_err()
            .to_string(),
            "storage integrity failure"
        );

        let nonempty_dir = TempDirectory::new();
        let mut unrelated = DurableEncryptedRecordStore::open_with_barrier(
            &nonempty_dir.0,
            key(),
            SharedAnchor::default(),
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        unrelated
            .put(RecordDomain::Contact, [0x55; OBJECT_ID_BYTES], b"unrelated")
            .unwrap();
        let unrelated_anchor = unrelated.anchor();
        drop(unrelated);
        let unrelated_trusted = SharedAnchor(Arc::new(Mutex::new(Some(unrelated_anchor))));
        assert_eq!(
            DurableIdentityRegistry::open_or_create_with_barrier(
                &nonempty_dir.0,
                key(),
                unrelated_trusted,
                &recovery_key,
                1,
                100,
                DurableStoreLimits::default(),
                TestDurability,
            )
            .unwrap_err()
            .to_string(),
            "storage integrity failure"
        );
        // Keep the value live so the test documents the exact anchor being
        // used, rather than relying on the old registry's dropped state.
        assert!(trusted.generation > 0);
    }

    #[test]
    fn rotation_commits_before_publishing_the_new_in_memory_device() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let recovery_key = recovery_key();
        let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let old_serial = registry.certificate().serial;
        let old_root = registry.root_public_key();
        registry.rotate_device(&recovery_key, 20, 200).unwrap();
        assert_eq!(registry.certificate().serial, old_serial + 1);
        assert_eq!(registry.root_public_key(), old_root);
        let trusted = registry.anchor();
        drop(registry);

        let reopened = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor,
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        assert_eq!(reopened.certificate().serial, old_serial + 1);
        assert_eq!(reopened.anchor(), trusted);
    }

    #[test]
    fn rotation_rejects_a_different_recovery_key_before_publication() {
        let directory = TempDirectory::new();
        let recovery_key = recovery_key();
        let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            SharedAnchor::default(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let before = registry.anchor();
        let serial = registry.certificate().serial;
        let wrong = IdentityRecoveryKey::from_bytes([0x43; 32]).unwrap();
        assert!(matches!(
            registry.rotate_device(&wrong, 20, 200),
            Err(SecureCommunicationError::AuthenticationFailed)
                | Err(SecureCommunicationError::CryptoFailure)
        ));
        assert_eq!(registry.certificate().serial, serial);
        assert_eq!(registry.anchor(), before);
    }

    #[test]
    fn validity_window_is_bounded_to_one_year() {
        assert!(validate_validity_window(10, 10 + 366 * 24 * 60).is_ok());
        assert!(matches!(
            validate_validity_window(10, 10 + 366 * 24 * 60 + 1),
            Err(SecureCommunicationError::InvalidParameter)
        ));
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn pairing_invitation_and_admission_survive_restart() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let recovery_key = recovery_key();
        let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let (_, _, peer) = provision_first_device(1, 100).unwrap();
        let encoded = encoded_peer_invitation(registry.device(), &peer, 0x51, false);
        let (facts, stored) = registry.store_peer_invitation(&encoded, 20).unwrap();
        assert!(stored);
        let (binding, admitted) = registry
            .admit_peer(facts.invitation_id(), 20, PairingTrustMethod::QrFullMatch)
            .unwrap();
        assert!(admitted);
        let admission_id = binding.admission_id();
        let committed_anchor = registry.anchor();
        drop(registry);

        let mut reopened = DurableIdentityRegistry::recover_with_barrier(
            &directory.0,
            key(),
            anchor,
            &recovery_key,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        assert_eq!(reopened.anchor(), committed_anchor);
        assert_eq!(
            reopened
                .recover_invitation(&facts.invitation_id(), 21)
                .unwrap()
                .as_slice(),
            encoded
        );
        let context = reopened.trusted_peer_context(&admission_id, 21).unwrap();
        assert_eq!(
            context.binding().peer_root_public_key(),
            peer.root_public_key()
        );
        assert!(!context.key_package().is_empty());
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn failed_anchor_write_keeps_old_pairing_aggregate_and_anchor() {
        let directory = TempDirectory::new();
        let anchor = RejectingAnchor::default();
        let recovery_key = recovery_key();
        let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let (_, _, peer) = provision_first_device(1, 100).unwrap();
        let encoded = encoded_peer_invitation(registry.device(), &peer, 0x52, false);
        let (facts, _) = registry.store_peer_invitation(&encoded, 20).unwrap();
        let before_generation = registry.generation();
        let before_anchor = registry.anchor();

        anchor.set_reject_writes(true);
        assert!(matches!(
            registry.admit_peer(facts.invitation_id(), 20, PairingTrustMethod::QrFullMatch,),
            Err(SecureCommunicationError::Unavailable)
        ));
        assert_eq!(registry.generation(), before_generation);
        assert_eq!(registry.anchor(), before_anchor);
        anchor.set_reject_writes(false);
        drop(registry);

        let mut reopened = DurableIdentityRegistry::recover_with_barrier(
            &directory.0,
            key(),
            anchor.clone(),
            &recovery_key,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        assert_eq!(reopened.anchor(), before_anchor);
        let (binding, changed) = reopened
            .admit_peer(facts.invitation_id(), 21, PairingTrustMethod::QrFullMatch)
            .unwrap();
        assert!(changed);
        assert!(
            reopened
                .trusted_peer_context(&binding.admission_id(), 21)
                .is_ok()
        );
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn malformed_real_key_package_never_publishes_admission() {
        let directory = TempDirectory::new();
        let recovery_key = recovery_key();
        let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            SharedAnchor::default(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let (_, _, peer) = provision_first_device(1, 100).unwrap();
        let encoded = encoded_peer_invitation(registry.device(), &peer, 0x53, true);
        let (facts, _) = registry.store_peer_invitation(&encoded, 20).unwrap();
        let before_generation = registry.generation();
        let before_anchor = registry.anchor();

        assert!(
            registry
                .admit_peer(
                    facts.invitation_id(),
                    20,
                    PairingTrustMethod::SafetyCodeConfirmed,
                )
                .is_err()
        );
        assert_eq!(registry.generation(), before_generation);
        assert_eq!(registry.anchor(), before_anchor);
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn older_peer_certificate_cannot_replace_a_rotated_binding() {
        let directory = TempDirectory::new();
        let recovery_key = recovery_key();
        let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
            &directory.0,
            key(),
            SharedAnchor::default(),
            &recovery_key,
            1,
            100,
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let (peer_vault_key, peer_vault, first_peer) = provision_first_device(1, 100).unwrap();
        let first_encoded = encoded_peer_invitation(registry.device(), &first_peer, 0x54, false);
        let (first_facts, _) = registry.store_peer_invitation(&first_encoded, 20).unwrap();
        let (first_binding, _) = registry
            .admit_peer(
                first_facts.invitation_id(),
                20,
                PairingTrustMethod::QrFullMatch,
            )
            .unwrap();

        let predecessor_hash = first_peer.certificate().canonical_hash().unwrap();
        let second_peer = peer_vault
            .issue_device(&peer_vault_key, 2, predecessor_hash, 1, 100)
            .unwrap();
        let second_encoded = encoded_peer_invitation(registry.device(), &second_peer, 0x55, false);
        let (second_facts, _) = registry.store_peer_invitation(&second_encoded, 21).unwrap();
        let (second_binding, _) = registry
            .admit_peer(
                second_facts.invitation_id(),
                21,
                PairingTrustMethod::QrFullMatch,
            )
            .unwrap();
        assert_eq!(second_binding.admission_id(), first_binding.admission_id());
        assert_eq!(
            DeviceCertificateV1::decode(second_binding.certificate())
                .unwrap()
                .serial,
            2
        );
        registry.observe_time_slot(22).unwrap();
        let before_generation = registry.generation();
        let before_anchor = registry.anchor();

        assert!(matches!(
            registry.admit_peer(
                first_facts.invitation_id(),
                22,
                PairingTrustMethod::QrFullMatch,
            ),
            Err(SecureCommunicationError::RollbackDetected)
        ));
        assert_eq!(registry.generation(), before_generation);
        assert_eq!(registry.anchor(), before_anchor);
    }
}
