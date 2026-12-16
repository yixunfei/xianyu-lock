//! Encrypted durable adapter for the public contact-card lifecycle ledger.
//!
//! The lifecycle state is stored as one bounded encrypted `Contact` record in
//! [`DurableEncryptedRecordStore`].  Every mutation clones and validates the
//! ledger first, then publishes the replacement through the store's two-slot
//! protocol and external rollback anchor.  A failed publication therefore
//! leaves the previous ledger usable and never exposes a delete+put gap.
//!
//! This adapter proves the component boundary only.  A production session
//! provider must include the ledger in the same aggregate transaction as
//! KeyPackage/session consumption before advertising the public-card
//! capability.

use std::path::Path;

use super::durable_record_store::{
    DurableEncryptedRecordStore, DurableStoreLimits, FileDurabilityBarrier, RollbackAnchorStore,
    StdFileDurabilityBarrier,
};
use super::error::{SecureCommunicationError, SecureResult};
use super::public_card_lifecycle::{
    PUBLIC_CARD_ENTRY_ID_BYTES, PublicCardBurnReason, PublicCardEntryStatus,
    PublicCardLifecycleStore, PublicCardReservation, PublicContactCardLifecycleV1,
};
use super::record_store::{RecordDomain, StorageRootKey};

/// Stable record id used to locate the lifecycle aggregate across card
/// rotations.  It is a namespace marker, not a secret and never appears in a
/// public card route.
pub const PUBLIC_CARD_LIFECYCLE_RECORD_ID: [u8; PUBLIC_CARD_ENTRY_ID_BYTES] = *b"cvt.pc-lifecycle";

/// A public-card lifecycle ledger backed by the encrypted two-slot store.
pub struct DurablePublicContactCardLifecycle<
    A: RollbackAnchorStore,
    B: FileDurabilityBarrier = StdFileDurabilityBarrier,
> {
    store: DurableEncryptedRecordStore<A, B>,
    lifecycle: PublicContactCardLifecycleV1,
}

impl<A: RollbackAnchorStore> DurablePublicContactCardLifecycle<A, StdFileDurabilityBarrier> {
    /// Opens an existing ledger or creates one in a completely empty durable
    /// store.  `card_id` and `entry_ids` are used only for first creation; an
    /// existing authenticated ledger is authoritative on recovery.
    pub fn open_or_create(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        entry_ids: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
    ) -> SecureResult<Self> {
        Self::open_or_create_with_barrier(
            directory,
            root_key,
            anchor_store,
            card_id,
            entry_ids,
            DurableStoreLimits::default(),
            StdFileDurabilityBarrier,
        )
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurablePublicContactCardLifecycle<A, B> {
    /// Variant that lets platform tests inject a reviewed directory durability
    /// barrier and bounded store limits.
    pub fn open_or_create_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        entry_ids: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        // Build the candidate bytes once, but let the durable store decide
        // whether they are needed while holding its process lock.  A
        // check-then-create anchor read here would permit two creators to
        // race and replace a card after a crash.
        let initial = PublicContactCardLifecycleV1::new(card_id, entry_ids)?.encode()?;
        let mut store = DurableEncryptedRecordStore::open_or_create_with_initial_record(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            move || {
                Ok((
                    RecordDomain::Contact,
                    PUBLIC_CARD_LIFECYCLE_RECORD_ID,
                    initial,
                ))
            },
        )?;
        match store.get(RecordDomain::Contact, &PUBLIC_CARD_LIFECYCLE_RECORD_ID) {
            Ok(encoded) => {
                let lifecycle = PublicContactCardLifecycleV1::decode(&encoded)?;
                Ok(Self { store, lifecycle })
            }
            Err(SecureCommunicationError::NotFound) => {
                // A non-empty store without its lifecycle record is ambiguous:
                // silently creating a new card would discard replay history.
                // This also covers an anchored generation-zero store left by
                // an interrupted first installation; it must be repaired by
                // an explicit recovery workflow, never auto-replaced.
                Err(SecureCommunicationError::StorageCorrupt)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns the locally cached ledger. Call [`Self::verify_anchor`] before
    /// using this view as an admission decision; the external anchor provider
    /// may change independently of this Rust object.
    pub fn lifecycle(&self) -> &PublicContactCardLifecycleV1 {
        &self.lifecycle
    }

    pub fn generation(&self) -> u64 {
        self.store.generation()
    }

    /// Returns the card generation, distinct from the encrypted store
    /// publication generation. It is useful when rebuilding a provider's
    /// route index after restart.
    pub fn card_generation(&self) -> u64 {
        self.lifecycle.generation()
    }

    pub fn card_id(&self) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        self.lifecycle.card_id()
    }

    pub fn current_entry_ids(&self) -> Vec<[u8; PUBLIC_CARD_ENTRY_ID_BYTES]> {
        self.lifecycle.current_entry_ids()
    }

    pub fn verify_anchor(&mut self) -> SecureResult {
        self.store.verify_anchor()
    }

    /// Returns the durable store's current rollback anchor.  The value is
    /// metadata only; callers must not use it as a replacement for the
    /// platform anchor provider's own verification.
    pub fn anchor(&self) -> super::record_store::RollbackAnchorV1 {
        self.store.anchor()
    }

    pub fn reserve(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardReservation> {
        self.mutate(|candidate| candidate.reserve(entry_id))
    }

    pub fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        self.mutate(|candidate| candidate.burn(entry_id, reason))
            .map(|_| ())
    }

    pub fn mark_accepted(&mut self, entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES]) -> SecureResult {
        self.mutate(|candidate| candidate.mark_accepted(entry_id))
            .map(|_| ())
    }

    /// Reads the cached status. This method intentionally has an immutable
    /// receiver to match [`PublicCardLifecycleStore`]; callers handling an
    /// untrusted or concurrently updated anchor must call
    /// [`Self::verify_anchor`] immediately before the observation.
    pub fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        self.lifecycle.status(entry_id)
    }

    pub fn active_entry_count(&self) -> usize {
        self.lifecycle.active_entry_count()
    }

    pub fn needs_rotation(&self, low_water_mark: usize) -> SecureResult<bool> {
        self.lifecycle.needs_rotation(low_water_mark)
    }

    pub fn rotate(
        &mut self,
        new_card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        new_entry_ids: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
    ) -> SecureResult {
        self.mutate(|candidate| candidate.rotate(new_card_id, new_entry_ids))
            .map(|_| ())
    }

    fn mutate<T>(
        &mut self,
        operation: impl FnOnce(&mut PublicContactCardLifecycleV1) -> SecureResult<T>,
    ) -> SecureResult<T> {
        let mut candidate = self.lifecycle.clone();
        let result = operation(&mut candidate)?;
        let before = self.lifecycle.encode()?;
        let after = candidate.encode()?;
        if before != after {
            self.store.put_or_replace(
                RecordDomain::Contact,
                PUBLIC_CARD_LIFECYCLE_RECORD_ID,
                &after,
            )?;
            self.lifecycle = candidate;
        }
        Ok(result)
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> PublicCardLifecycleStore
    for DurablePublicContactCardLifecycle<A, B>
{
    fn reserve(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardReservation> {
        DurablePublicContactCardLifecycle::reserve(self, entry_id)
    }

    fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        DurablePublicContactCardLifecycle::burn(self, entry_id, reason)
    }

    fn mark_accepted(&mut self, entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES]) -> SecureResult {
        DurablePublicContactCardLifecycle::mark_accepted(self, entry_id)
    }

    fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        DurablePublicContactCardLifecycle::status(self, entry_id)
    }

    fn active_entry_count(&self) -> usize {
        DurablePublicContactCardLifecycle::active_entry_count(self)
    }

    fn needs_rotation(&self, low_water_mark: usize) -> SecureResult<bool> {
        DurablePublicContactCardLifecycle::needs_rotation(self, low_water_mark)
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> core::fmt::Debug
    for DurablePublicContactCardLifecycle<A, B>
{
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DurablePublicContactCardLifecycle")
            .field("generation", &self.generation())
            .field("card_generation", &self.lifecycle.generation())
            .field("active_entries", &self.active_entry_count())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::super::durable_record_store::RollbackAnchorStore;
    use super::super::record_store::RollbackAnchorV1;
    use super::*;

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

    static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    fn directory(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cvt-public-card-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed,)
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    fn key() -> StorageRootKey {
        StorageRootKey::from_bytes([0x5a; 32]).unwrap()
    }

    fn id(value: u8) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        [value; PUBLIC_CARD_ENTRY_ID_BYTES]
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct TestDurabilityBarrier;

    impl FileDurabilityBarrier for TestDurabilityBarrier {
        fn sync_file(&self, file: &std::fs::File) -> SecureResult {
            file.sync_all()
                .map_err(|_| SecureCommunicationError::Unavailable)
        }

        fn sync_directory(&self, _directory: &Path) -> SecureResult {
            Ok(())
        }
    }

    fn open(
        path: &Path,
        anchor: SharedAnchor,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        entry_ids: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
    ) -> SecureResult<DurablePublicContactCardLifecycle<SharedAnchor, TestDurabilityBarrier>> {
        DurablePublicContactCardLifecycle::open_or_create_with_barrier(
            path,
            key(),
            anchor,
            card_id,
            entry_ids,
            DurableStoreLimits::default(),
            TestDurabilityBarrier,
        )
    }

    #[test]
    fn reservation_and_terminal_reason_survive_reopen() {
        let path = directory("reopen");
        let anchor = SharedAnchor::default();
        let mut first = open(&path, anchor.clone(), id(1), &[id(2), id(3)]).unwrap();
        assert_eq!(
            first.reserve(id(2)).unwrap(),
            PublicCardReservation::Reserved
        );
        first
            .burn(id(2), PublicCardBurnReason::AuthenticationRejected)
            .unwrap();
        drop(first);

        let reopened = open(&path, anchor, id(9), &[id(9)]).unwrap();
        assert_eq!(reopened.generation(), 3);
        assert_eq!(
            reopened.status(id(2)).unwrap().reason,
            Some(PublicCardBurnReason::AuthenticationRejected)
        );
        assert_eq!(reopened.active_entry_count(), 1);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn missing_ledger_in_nonempty_store_fails_closed() {
        let path = directory("missing");
        let anchor = SharedAnchor::default();
        let mut raw = DurableEncryptedRecordStore::open_with_barrier(
            &path,
            key(),
            anchor.clone(),
            DurableStoreLimits::default(),
            TestDurabilityBarrier,
        )
        .unwrap();
        raw.put(RecordDomain::Identity, id(8), b"unrelated")
            .unwrap();
        drop(raw);
        assert_eq!(
            open(&path, anchor, id(1), &[id(2)]).unwrap_err(),
            SecureCommunicationError::StorageCorrupt
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn failed_rotation_does_not_publish_a_partial_ledger() {
        let path = directory("rotation");
        let anchor = SharedAnchor::default();
        let mut lifecycle = open(&path, anchor, id(1), &[id(2)]).unwrap();
        let before = lifecycle.lifecycle().encode().unwrap();
        assert_eq!(
            lifecycle.rotate(id(3), &[id(2)]),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(lifecycle.lifecycle().encode().unwrap(), before);
        let _ = std::fs::remove_dir_all(path);
    }
}
