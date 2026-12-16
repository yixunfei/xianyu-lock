//! Durable public-card admission aggregate candidate.
//!
//! A public contact card has two one-time resources that must not drift apart:
//! the visible route entry and the private KeyPackage it names.  The older
//! [`DurablePublicContactCardLifecycle`] adapter stores only the route ledger.
//! This aggregate stores both pieces, plus the authenticated card context, in
//! one encrypted record and publishes each reservation/burn/consumption as a
//! single two-slot transition.  It is still a host/platform boundary: a
//! production implementation must execute the final MLS session admission in
//! the same durable transaction before advertising the public-card capability.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::constant_time_equal;
use super::durable_record_store::{
    DurableEncryptedRecordStore, DurableStoreLimits, FileDurabilityBarrier, RollbackAnchorStore,
    StdFileDurabilityBarrier,
};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{KEY_PACKAGE_REF_BYTES, OBJECT_ID_BYTES, WIRE_FORMAT_VERSION_U16};
use super::public_card_lifecycle::{
    PUBLIC_CARD_ENTRY_ID_BYTES, PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES,
    PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES, PublicCardBurnReason, PublicCardEntryStatus,
    PublicCardLifecycleStore, PublicCardReservation, PublicContactCardLifecycleV1,
};
use super::record_store::{RecordDomain, StorageRootKey};

const AGGREGATE_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const MAX_AGGREGATE_BYTES: usize = 8 * 1024;

/// Stable record id for the route + KeyPackage admission aggregate.
pub const PUBLIC_CARD_ADMISSION_RECORD_ID: [u8; OBJECT_ID_BYTES] = *b"cvt.pc-admit-v02";

/// The caller supplies this binding only after verifying a signed
/// `PublicContactCardV1`.  Keeping the route id separate from the KeyPackage
/// reference prevents a hostile provider response from swapping one resource
/// for another after reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicCardEntryBinding {
    pub entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    pub key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
}

impl PublicCardEntryBinding {
    pub fn new(
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<Self> {
        nonzero_id(&entry_id)?;
        nonzero_id(&key_package_ref)?;
        Ok(Self {
            entry_id,
            key_package_ref,
        })
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyPackageDisposition {
    Available = 0,
    Retired = 1,
    Consumed = 2,
}

impl TryFrom<u8> for KeyPackageDisposition {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Available),
            1 => Ok(Self::Retired),
            2 => Ok(Self::Consumed),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EntryBindingState {
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    disposition: KeyPackageDisposition,
}

#[derive(Clone, Eq, PartialEq)]
struct AdmissionState {
    card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    card_digest: [u8; 32],
    created_slot: u64,
    expires_slot: u64,
    lifecycle: PublicContactCardLifecycleV1,
    bindings: BTreeMap<[u8; PUBLIC_CARD_ENTRY_ID_BYTES], EntryBindingState>,
    retired_key_packages: BTreeSet<[u8; KEY_PACKAGE_REF_BYTES]>,
}

impl core::fmt::Debug for AdmissionState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AdmissionState")
            .field("card_id", &self.card_id)
            .field("card_digest", &self.card_digest)
            .field("created_slot", &self.created_slot)
            .field("expires_slot", &self.expires_slot)
            .field("entry_count", &self.bindings.len())
            .field(
                "retired_key_package_count",
                &self.retired_key_packages.len(),
            )
            .finish_non_exhaustive()
    }
}

impl AdmissionState {
    fn new(
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        card_digest: [u8; 32],
        created_slot: u64,
        expires_slot: u64,
        entries: &[PublicCardEntryBinding],
    ) -> SecureResult<Self> {
        validate_card_context(&card_id, &card_digest, created_slot, expires_slot)?;
        if entries.is_empty() || entries.len() > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let entry_ids = entries
            .iter()
            .map(|entry| entry.entry_id)
            .collect::<Vec<_>>();
        let lifecycle = PublicContactCardLifecycleV1::new(card_id, &entry_ids)?;
        let mut bindings = BTreeMap::new();
        for entry in entries {
            nonzero_id(&entry.key_package_ref)?;
            if bindings
                .insert(
                    entry.entry_id,
                    EntryBindingState {
                        key_package_ref: entry.key_package_ref,
                        disposition: KeyPackageDisposition::Available,
                    },
                )
                .is_some()
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
        }
        let state = Self {
            card_id,
            card_digest,
            created_slot,
            expires_slot,
            lifecycle,
            bindings,
            retired_key_packages: BTreeSet::new(),
        };
        state.validate_shape()?;
        Ok(state)
    }

    fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let lifecycle = self.lifecycle.encode()?;
        let mut writer = Writer::new(MAX_AGGREGATE_BYTES);
        writer.put_u16(AGGREGATE_VERSION)?;
        writer.put_fixed(&self.card_id)?;
        writer.put_fixed(&self.card_digest)?;
        writer.put_u64(self.created_slot)?;
        writer.put_u64(self.expires_slot)?;
        writer.put_bounded_vec(
            &lifecycle,
            super::public_card_lifecycle::PUBLIC_CARD_LIFECYCLE_MAX_BYTES,
        )?;
        writer.put_u8(self.bindings.len() as u8)?;
        for (entry_id, binding) in &self.bindings {
            writer.put_fixed(entry_id)?;
            writer.put_fixed(&binding.key_package_ref)?;
            writer.put_u8(binding.disposition as u8)?;
        }
        writer.put_u8(self.retired_key_packages.len() as u8)?;
        for key_package_ref in &self.retired_key_packages {
            writer.put_fixed(key_package_ref)?;
        }
        Ok(writer.finish())
    }

    fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_AGGREGATE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != AGGREGATE_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let card_id = reader.fixed()?;
        let card_digest = reader.fixed()?;
        let created_slot = reader.u64()?;
        let expires_slot = reader.u64()?;
        let lifecycle_bytes =
            reader.bounded_vec(super::public_card_lifecycle::PUBLIC_CARD_LIFECYCLE_MAX_BYTES)?;
        let lifecycle = PublicContactCardLifecycleV1::decode(&lifecycle_bytes)?;
        let binding_count = reader.u8()? as usize;
        if binding_count == 0 || binding_count > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut bindings = BTreeMap::new();
        let mut previous_entry = None;
        for _ in 0..binding_count {
            let entry_id = reader.fixed()?;
            if previous_entry.is_some_and(|previous| previous >= entry_id) {
                return Err(SecureCommunicationError::NonCanonical);
            }
            let key_package_ref = reader.fixed()?;
            let disposition = KeyPackageDisposition::try_from(reader.u8()?)?;
            if bindings
                .insert(
                    entry_id,
                    EntryBindingState {
                        key_package_ref,
                        disposition,
                    },
                )
                .is_some()
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous_entry = Some(entry_id);
        }
        let retired_count = reader.u8()? as usize;
        if retired_count > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        let mut retired_key_packages = BTreeSet::new();
        let mut previous_key = None;
        for _ in 0..retired_count {
            let key_package_ref = reader.fixed()?;
            if previous_key.is_some_and(|previous| previous >= key_package_ref) {
                return Err(SecureCommunicationError::NonCanonical);
            }
            if !retired_key_packages.insert(key_package_ref) {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous_key = Some(key_package_ref);
        }
        reader.finish()?;
        let state = Self {
            card_id,
            card_digest,
            created_slot,
            expires_slot,
            lifecycle,
            bindings,
            retired_key_packages,
        };
        state.validate_shape()?;
        if state.encode()? != bytes {
            return Err(SecureCommunicationError::NonCanonical);
        }
        Ok(state)
    }

    fn validate_shape(&self) -> SecureResult {
        validate_card_context(
            &self.card_id,
            &self.card_digest,
            self.created_slot,
            self.expires_slot,
        )?;
        if self.lifecycle.card_id() != self.card_id
            || self.bindings.is_empty()
            || self.bindings.len() > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES
            || self.retired_key_packages.len() > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let lifecycle_bytes = self.lifecycle.encode()?;
        if lifecycle_bytes.len() > super::public_card_lifecycle::PUBLIC_CARD_LIFECYCLE_MAX_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        for (entry_id, binding) in &self.bindings {
            nonzero_id(entry_id)?;
            nonzero_id(&binding.key_package_ref)?;
            if self.retired_key_packages.contains(&binding.key_package_ref) {
                return Err(SecureCommunicationError::NonCanonical);
            }
            let status = self.lifecycle.status(*entry_id)?;
            match (status.reason, binding.disposition) {
                (None | Some(PublicCardBurnReason::Reserved), KeyPackageDisposition::Available) => {
                }
                (Some(PublicCardBurnReason::Accepted), KeyPackageDisposition::Consumed) => {}
                (Some(_), KeyPackageDisposition::Retired | KeyPackageDisposition::Consumed) => {}
                _ => return Err(SecureCommunicationError::Conflict),
            }
        }
        for key_package_ref in &self.retired_key_packages {
            nonzero_id(key_package_ref)?;
            if self
                .bindings
                .values()
                .any(|binding| binding.key_package_ref == *key_package_ref)
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
        }
        // Every current lifecycle entry must have exactly one binding.
        let mut active_count = 0_usize;
        for entry_id in self.bindings.keys() {
            if self.lifecycle.status(*entry_id).is_ok() {
                active_count = active_count.saturating_add(1);
            }
        }
        if active_count != self.lifecycle.entry_count() {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }
}

fn validate_card_context(
    card_id: &[u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    card_digest: &[u8; 32],
    created_slot: u64,
    expires_slot: u64,
) -> SecureResult {
    nonzero_id(card_id)?;
    if card_digest.iter().all(|byte| *byte == 0) || created_slot >= expires_slot {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(())
}

/// Durable route + KeyPackage admission state.
pub struct DurablePublicCardAdmissionAggregate<
    A: RollbackAnchorStore,
    B: FileDurabilityBarrier = StdFileDurabilityBarrier,
> {
    store: DurableEncryptedRecordStore<A, B>,
    state: AdmissionState,
}

impl<A: RollbackAnchorStore> DurablePublicCardAdmissionAggregate<A, StdFileDurabilityBarrier> {
    #[expect(
        clippy::too_many_arguments,
        reason = "convenience constructor mirrors the signed card and durable storage boundary"
    )]
    pub fn open_or_create(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        card_digest: [u8; 32],
        created_slot: u64,
        expires_slot: u64,
        entries: &[PublicCardEntryBinding],
    ) -> SecureResult<Self> {
        Self::open_or_create_with_barrier(
            directory,
            root_key,
            anchor_store,
            card_id,
            card_digest,
            created_slot,
            expires_slot,
            entries,
            DurableStoreLimits::default(),
            StdFileDurabilityBarrier,
        )
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurablePublicCardAdmissionAggregate<A, B> {
    #[expect(
        clippy::too_many_arguments,
        reason = "constructor mirrors the signed card and platform durability boundary"
    )]
    pub fn open_or_create_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        card_digest: [u8; 32],
        created_slot: u64,
        expires_slot: u64,
        entries: &[PublicCardEntryBinding],
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        let expected =
            AdmissionState::new(card_id, card_digest, created_slot, expires_slot, entries)?;
        // The candidate is supplied lazily to the store, which acquires the
        // process lock before reading the anchor.  This closes the race where
        // two ingress owners both observe an empty anchor and publish
        // different first card ledgers.
        let initial = expected.encode()?;
        let mut store = DurableEncryptedRecordStore::open_or_create_with_initial_record(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            move || {
                Ok((
                    RecordDomain::Contact,
                    PUBLIC_CARD_ADMISSION_RECORD_ID,
                    initial,
                ))
            },
        )?;
        let encoded = store
            .get(RecordDomain::Contact, &PUBLIC_CARD_ADMISSION_RECORD_ID)
            .map_err(|error| match error {
                SecureCommunicationError::NotFound => SecureCommunicationError::StorageCorrupt,
                other => other,
            })?;
        let state = AdmissionState::decode(&encoded)?;
        if state.card_id != expected.card_id
            || !constant_time_equal(&state.card_digest, &expected.card_digest)
            || state.created_slot != expected.created_slot
            || state.expires_slot != expected.expires_slot
            || state.bindings.len() != expected.bindings.len()
            || expected
                .bindings
                .iter()
                .any(|(entry_id, expected_binding)| {
                    state.bindings.get(entry_id).is_none_or(|binding| {
                        binding.key_package_ref != expected_binding.key_package_ref
                    })
                })
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(Self { store, state })
    }

    pub fn verify_anchor(&mut self) -> SecureResult {
        self.store.verify_anchor()
    }

    pub fn generation(&self) -> u64 {
        self.store.generation()
    }

    pub fn card_id(&self) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        self.state.card_id
    }

    pub fn card_digest(&self) -> [u8; 32] {
        self.state.card_digest
    }

    /// Returns the exact KeyPackage reference bound to a currently published
    /// route entry.
    ///
    /// The reference is public card metadata, not a private key.  Keeping the
    /// lookup on the aggregate is nevertheless important: callers must not
    /// reconstruct a binding from an untrusted provider response after they
    /// have reserved the route.  Retired entries deliberately return
    /// `AlreadyConsumed` so a replay cannot be mistaken for a fresh entry.
    pub fn key_package_reference(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<[u8; KEY_PACKAGE_REF_BYTES]> {
        nonzero_id(&entry_id)?;
        if let Some(binding) = self.state.bindings.get(&entry_id) {
            return if binding.disposition == KeyPackageDisposition::Available {
                Ok(binding.key_package_ref)
            } else {
                Err(SecureCommunicationError::AlreadyConsumed)
            };
        }
        match self.state.lifecycle.status(entry_id) {
            Ok(status) if status.burned => Err(SecureCommunicationError::AlreadyConsumed),
            Ok(_) => Err(SecureCommunicationError::StorageCorrupt),
            Err(error) => Err(error),
        }
    }

    /// Verifies the external rollback anchor before reading a binding.
    ///
    /// The plain [`Self::key_package_reference`] method is intentionally a
    /// cheap in-memory observation and is useful while composing one already
    /// verified transaction.  Callers rebuilding an ingress index after a
    /// callback, timer, or process-resume boundary must use this variant so a
    /// stale aggregate cannot hand out a binding after another writer has
    /// advanced the protected anchor.
    pub fn key_package_reference_verified(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<[u8; KEY_PACKAGE_REF_BYTES]> {
        self.verify_anchor()?;
        self.key_package_reference(entry_id)
    }

    /// Returns all current route/KeyPackage bindings in canonical entry-id
    /// order.  The returned values contain no private bootstrap material and
    /// are intended for rebuilding a platform ingress index after restart.
    pub fn current_bindings(&self) -> Vec<PublicCardEntryBinding> {
        self.state
            .bindings
            .iter()
            .map(|(entry_id, binding)| PublicCardEntryBinding {
                entry_id: *entry_id,
                key_package_ref: binding.key_package_ref,
            })
            .collect()
    }

    /// Returns current bindings only after the external anti-rollback anchor
    /// has been checked.  This is the safe restart/reconciliation entry point;
    /// the unverified accessor above must not be used as a capability probe.
    pub fn current_bindings_verified(&mut self) -> SecureResult<Vec<PublicCardEntryBinding>> {
        self.verify_anchor()?;
        Ok(self.current_bindings())
    }

    pub fn active_entry_count(&self) -> usize {
        self.state.lifecycle.active_entry_count()
    }

    pub fn needs_rotation(&self, low_water_mark: usize) -> SecureResult<bool> {
        self.state.lifecycle.needs_rotation(low_water_mark)
    }

    pub fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        self.state.lifecycle.status(entry_id)
    }

    pub fn key_package_is_consumed(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<bool> {
        if let Some(binding) = self.state.bindings.get(&entry_id) {
            return Ok(binding.disposition != KeyPackageDisposition::Available);
        }
        match self.state.lifecycle.status(entry_id) {
            Ok(status) if status.burned => Ok(true),
            Ok(_) => Err(SecureCommunicationError::StorageCorrupt),
            Err(error) => Err(error),
        }
    }

    /// Reserves a route before any object-provider read. Expired entries are
    /// retired in this same transition and return `AlreadyBurned`.
    pub fn reserve_at(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        current_slot: u64,
    ) -> SecureResult<PublicCardReservation> {
        if current_slot == u64::MAX {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        self.mutate(|state| {
            let binding = match state.bindings.get(&entry_id) {
                Some(binding) => binding,
                None => {
                    return match state.lifecycle.status(entry_id) {
                        Ok(status) if status.burned => {
                            Err(SecureCommunicationError::AlreadyConsumed)
                        }
                        Ok(_) => Err(SecureCommunicationError::StorageCorrupt),
                        Err(SecureCommunicationError::NotFound) => {
                            Err(SecureCommunicationError::NotFound)
                        }
                        Err(error) => Err(error),
                    };
                }
            };
            if binding.disposition != KeyPackageDisposition::Available {
                return Ok(PublicCardReservation::AlreadyBurned);
            }
            let reservation = state.lifecycle.reserve(entry_id)?;
            if reservation != PublicCardReservation::Reserved {
                return Ok(reservation);
            }
            if current_slot < state.created_slot || current_slot >= state.expires_slot {
                state
                    .lifecycle
                    .burn(entry_id, PublicCardBurnReason::Expired)?;
                state
                    .bindings
                    .get_mut(&entry_id)
                    .ok_or(SecureCommunicationError::StorageCorrupt)?
                    .disposition = KeyPackageDisposition::Retired;
                return Ok(PublicCardReservation::AlreadyBurned);
            }
            Ok(PublicCardReservation::Reserved)
        })
    }

    /// Refines a reserved route to a terminal failure and retires its private
    /// KeyPackage in the same encrypted publication.
    pub fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        self.mutate(|state| {
            // A callback from an old card must never be able to reach the
            // current binding map.  Preserve replay semantics explicitly
            // instead of turning a retired entry into an apparent storage
            // corruption error.
            if !state.bindings.contains_key(&entry_id) {
                return match state.lifecycle.status(entry_id) {
                    Ok(status) if status.burned => Err(SecureCommunicationError::AlreadyConsumed),
                    Ok(_) => Err(SecureCommunicationError::StorageCorrupt),
                    Err(error) => Err(error),
                };
            }
            state.lifecycle.burn(entry_id, reason)?;
            if reason != PublicCardBurnReason::Reserved {
                state
                    .bindings
                    .get_mut(&entry_id)
                    .ok_or(SecureCommunicationError::StorageCorrupt)?
                    .disposition = if reason == PublicCardBurnReason::Accepted {
                    KeyPackageDisposition::Consumed
                } else {
                    KeyPackageDisposition::Retired
                };
            }
            Ok(())
        })
    }

    /// Atomically consumes the route and its exact KeyPackage reference after
    /// the authenticated provider object has been accepted. A later MLS
    /// session failure cannot resurrect either one; callers must treat that
    /// as an availability loss and rotate the card.
    pub fn consume_reserved(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult {
        nonzero_id(&key_package_ref)?;
        self.mutate(|state| {
            let binding = match state.bindings.get(&entry_id).copied() {
                Some(binding) => binding,
                None => {
                    return match state.lifecycle.status(entry_id) {
                        Ok(status) if status.burned => {
                            Err(SecureCommunicationError::AlreadyConsumed)
                        }
                        Ok(_) => Err(SecureCommunicationError::StorageCorrupt),
                        Err(error) => Err(error),
                    };
                }
            };
            if binding.key_package_ref != key_package_ref {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
            if binding.disposition != KeyPackageDisposition::Available {
                return Err(SecureCommunicationError::AlreadyConsumed);
            }
            let status = state.lifecycle.status(entry_id)?;
            if status.reason != Some(PublicCardBurnReason::Reserved) {
                return Err(SecureCommunicationError::InvalidState);
            }
            state.lifecycle.mark_accepted(entry_id)?;
            state
                .bindings
                .get_mut(&entry_id)
                .ok_or(SecureCommunicationError::StorageCorrupt)?
                .disposition = KeyPackageDisposition::Consumed;
            Ok(())
        })
    }

    pub fn rotate(
        &mut self,
        new_card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        new_card_digest: [u8; 32],
        new_created_slot: u64,
        new_expires_slot: u64,
        new_entries: &[PublicCardEntryBinding],
    ) -> SecureResult {
        let replacement = AdmissionState::new(
            new_card_id,
            new_card_digest,
            new_created_slot,
            new_expires_slot,
            new_entries,
        )?;
        self.mutate(|state| {
            let mut next_retired = state.retired_key_packages.clone();
            for binding in state.bindings.values() {
                next_retired.insert(binding.key_package_ref);
            }
            if next_retired.len() > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES {
                return Err(SecureCommunicationError::CapacityExceeded);
            }
            for binding in replacement.bindings.values() {
                if next_retired.contains(&binding.key_package_ref) {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            // The replacement has already validated all ids; preserve the
            // canonical map order when passing them to the lifecycle.
            let replacement_entry_ids = replacement.bindings.keys().copied().collect::<Vec<_>>();
            state
                .lifecycle
                .rotate(new_card_id, &replacement_entry_ids)?;
            state.card_id = replacement.card_id;
            state.card_digest = replacement.card_digest;
            state.created_slot = replacement.created_slot;
            state.expires_slot = replacement.expires_slot;
            state.bindings = replacement.bindings.clone();
            state.retired_key_packages = next_retired;
            Ok(())
        })
    }

    fn mutate<T>(
        &mut self,
        operation: impl FnOnce(&mut AdmissionState) -> SecureResult<T>,
    ) -> SecureResult<T> {
        let mut candidate = self.state.clone();
        let result = operation(&mut candidate)?;
        candidate.validate_shape()?;
        let before = self.state.encode()?;
        let after = candidate.encode()?;
        if before != after {
            self.store.put_or_replace(
                RecordDomain::Contact,
                PUBLIC_CARD_ADMISSION_RECORD_ID,
                &after,
            )?;
            self.state = candidate;
        }
        Ok(result)
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> core::fmt::Debug
    for DurablePublicCardAdmissionAggregate<A, B>
{
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DurablePublicCardAdmissionAggregate")
            .field("generation", &self.generation())
            .field("card_id", &self.card_id())
            .field("active_entries", &self.active_entry_count())
            .finish_non_exhaustive()
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> PublicCardLifecycleStore
    for DurablePublicCardAdmissionAggregate<A, B>
{
    fn reserve(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardReservation> {
        self.reserve_at(entry_id, self.state.created_slot)
    }

    fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        DurablePublicCardAdmissionAggregate::burn(self, entry_id, reason)
    }

    fn mark_accepted(&mut self, entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES]) -> SecureResult {
        let key_package_ref = match self.state.bindings.get(&entry_id) {
            Some(binding) => binding.key_package_ref,
            None => match self.state.lifecycle.status(entry_id) {
                Ok(status) if status.burned => {
                    return Err(SecureCommunicationError::AlreadyConsumed);
                }
                Ok(_) => return Err(SecureCommunicationError::StorageCorrupt),
                Err(error) => return Err(error),
            },
        };
        self.consume_reserved(entry_id, key_package_ref)
    }

    fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        self.status(entry_id)
    }

    fn active_entry_count(&self) -> usize {
        self.active_entry_count()
    }

    fn needs_rotation(&self, low_water_mark: usize) -> SecureResult<bool> {
        self.needs_rotation(low_water_mark)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::durable_record_store::RollbackAnchorStore;
    use super::super::record_store::RollbackAnchorV1;
    use super::*;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new() -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cvt-secure-comm-card-aggregate-{}-{}",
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

    fn entries() -> [PublicCardEntryBinding; 2] {
        [
            PublicCardEntryBinding::new([1; 16], [2; 32]).unwrap(),
            PublicCardEntryBinding::new([3; 16], [4; 32]).unwrap(),
        ]
    }

    fn open(
        directory: &Path,
        anchor: SharedAnchor,
        entries: &[PublicCardEntryBinding],
    ) -> SecureResult<DurablePublicCardAdmissionAggregate<SharedAnchor, TestDurability>> {
        DurablePublicCardAdmissionAggregate::open_or_create_with_barrier(
            directory,
            StorageRootKey::from_bytes([0x61; 32]).unwrap(),
            anchor,
            [9; 16],
            [10; 32],
            1,
            100,
            entries,
            DurableStoreLimits::default(),
            TestDurability,
        )
    }

    #[test]
    fn reservation_and_keypackage_consumption_survive_reopen_as_one_record() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let binding = entries();
        let mut aggregate = open(&directory.0, anchor.clone(), &binding).unwrap();
        assert_eq!(
            aggregate.reserve_at([1; 16], 2).unwrap(),
            PublicCardReservation::Reserved
        );
        aggregate.consume_reserved([1; 16], [2; 32]).unwrap();
        assert!(aggregate.key_package_is_consumed([1; 16]).unwrap());
        assert_eq!(aggregate.active_entry_count(), 1);
        let trusted = aggregate.store.anchor();
        drop(aggregate);

        let reopened = open(
            &directory.0,
            SharedAnchor(Arc::new(Mutex::new(Some(trusted)))),
            &binding,
        )
        .unwrap();
        assert!(reopened.key_package_is_consumed([1; 16]).unwrap());
        assert_eq!(
            reopened.key_package_reference([1; 16]),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            reopened.status([1; 16]).unwrap().reason,
            Some(PublicCardBurnReason::Accepted)
        );
    }

    #[test]
    fn rejected_object_retires_the_keypackage_and_cannot_be_retried() {
        let directory = TempDirectory::new();
        let mut aggregate = open(&directory.0, SharedAnchor::default(), &entries()).unwrap();
        aggregate.reserve_at([3; 16], 2).unwrap();
        aggregate
            .burn([3; 16], PublicCardBurnReason::AuthenticationRejected)
            .unwrap();
        assert!(aggregate.key_package_is_consumed([3; 16]).unwrap());
        assert_eq!(
            aggregate.reserve_at([3; 16], 2).unwrap(),
            PublicCardReservation::AlreadyBurned
        );
        assert_eq!(
            aggregate.consume_reserved([3; 16], [4; 32]),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
    }

    #[test]
    fn rotation_retains_old_keypackage_replay_history() {
        let directory = TempDirectory::new();
        let mut aggregate = open(&directory.0, SharedAnchor::default(), &entries()).unwrap();
        let replacement = [
            PublicCardEntryBinding::new([5; 16], [6; 32]).unwrap(),
            PublicCardEntryBinding::new([7; 16], [8; 32]).unwrap(),
        ];
        aggregate
            .rotate([11; 16], [12; 32], 10, 200, &replacement)
            .unwrap();
        assert_eq!(aggregate.active_entry_count(), 2);
        assert_eq!(
            aggregate.reserve_at([1; 16], 11),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            aggregate.key_package_reference([1; 16]),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            aggregate.burn([1; 16], PublicCardBurnReason::ReadFailed),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            aggregate.consume_reserved([1; 16], [2; 32]),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            aggregate.rotate(
                [13; 16],
                [14; 32],
                20,
                300,
                &[PublicCardEntryBinding::new([9; 16], [2; 32]).unwrap(),]
            ),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn current_bindings_are_canonical_and_unknown_entry_does_not_leak_state() {
        let directory = TempDirectory::new();
        let mut aggregate = open(&directory.0, SharedAnchor::default(), &entries()).unwrap();
        assert_eq!(aggregate.current_bindings(), entries().to_vec());
        assert_eq!(
            aggregate.key_package_reference([0; 16]),
            Err(SecureCommunicationError::InvalidParameter)
        );
        assert_eq!(
            aggregate.key_package_reference([0xaa; 16]),
            Err(SecureCommunicationError::NotFound)
        );
        aggregate.reserve_at([3; 16], 2).unwrap();
        assert_eq!(aggregate.key_package_reference([3; 16]), Ok([4; 32]));
    }

    #[test]
    fn verified_read_access_rejects_an_anchor_changed_after_open() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let mut aggregate = open(&directory.0, anchor.clone(), &entries()).unwrap();
        assert_eq!(
            aggregate.key_package_reference_verified([1; 16]).unwrap(),
            [2; 32]
        );
        assert_eq!(
            aggregate.current_bindings_verified().unwrap(),
            entries().to_vec()
        );

        // Simulate another process publishing a newer protected generation.
        // The local state remains syntactically valid, but it must no longer
        // be usable as an admission index.
        let mut changed = aggregate.store.anchor();
        changed.generation = changed.generation.saturating_add(1);
        changed.state_hash[0] ^= 0x80;
        anchor.0.lock().unwrap().replace(changed);
        assert_eq!(
            aggregate.key_package_reference_verified([1; 16]),
            Err(SecureCommunicationError::RollbackDetected)
        );
        assert_eq!(
            aggregate.current_bindings_verified(),
            Err(SecureCommunicationError::RollbackDetected)
        );
    }

    #[test]
    fn an_anchored_generation_zero_without_record_never_mints_a_card() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let empty = DurableEncryptedRecordStore::open_with_barrier(
            &directory.0,
            StorageRootKey::from_bytes([0x61; 32]).unwrap(),
            anchor.clone(),
            DurableStoreLimits::default(),
            TestDurability,
        )
        .unwrap();
        let trusted = empty.anchor();
        drop(empty);
        let anchored = SharedAnchor(Arc::new(Mutex::new(Some(trusted))));
        assert_eq!(
            open(&directory.0, anchored, &entries()).unwrap_err(),
            SecureCommunicationError::StorageCorrupt
        );
    }

    #[test]
    fn mismatched_card_context_and_missing_record_fail_closed() {
        let directory = TempDirectory::new();
        let anchor = SharedAnchor::default();
        let binding = entries();
        let aggregate = open(&directory.0, anchor.clone(), &binding).unwrap();
        let trusted = aggregate.store.anchor();
        drop(aggregate);
        assert_eq!(
            DurablePublicCardAdmissionAggregate::open_or_create_with_barrier(
                &directory.0,
                StorageRootKey::from_bytes([0x61; 32]).unwrap(),
                SharedAnchor(Arc::new(Mutex::new(Some(trusted)))),
                [9; 16],
                [99; 32],
                1,
                100,
                &binding,
                DurableStoreLimits::default(),
                TestDurability,
            )
            .unwrap_err()
            .to_string(),
            "state conflict"
        );
    }
}
