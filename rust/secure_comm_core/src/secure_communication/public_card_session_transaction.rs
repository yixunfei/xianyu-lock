//! Atomic public-card/session admission candidate.
//!
//! A public contact card is an untrusted ingress surface. Reserving a route is
//! therefore a durable first transition that must finish before provider I/O.
//! A later authenticated transition atomically consumes the exact KeyPackage,
//! updates MLS metadata, and queues the resulting capsule. This module supplies
//! a bounded in-memory oracle for that ordering. A production implementation
//! must persist the same candidates with an approved crash-safe provider before
//! exposing a capability.

use std::collections::{BTreeMap, BTreeSet};

use super::capsule::DeliveryCapsule;
use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{constant_time_equal, sha256};
use super::durable_public_card_aggregate::PublicCardEntryBinding;
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{KEY_PACKAGE_REF_BYTES, WIRE_FORMAT_VERSION_U16};
use super::public_card_lifecycle::{
    PUBLIC_CARD_ENTRY_ID_BYTES, PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES,
    PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES, PublicCardBurnReason, PublicCardEntryStatus,
    PublicCardLifecycleStore, PublicCardReservation, PublicContactCardLifecycleV1,
};
use super::record_store::MemoryEncryptedRecordStore;
use super::record_store::StorageRootKey;
use super::session_state::{MlsSessionSnapshot, MlsSessionState};
use super::session_transition::validate_session_transition;
use super::store::{MemoryDeliveryStore, OutboxReceipt};

#[path = "public_card_candidates.rs"]
mod candidates;

const STATE_VERSION: u16 = WIRE_FORMAT_VERSION_U16 + 1;
const STATE_LIMIT: usize = 12 * 1024;
const ANCHOR_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const ANCHOR_LIMIT: usize = 256;
const RECEIPT_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const RECEIPT_LIMIT: usize = 256;
const ANCHOR_DOMAIN: &[u8] = b"cvt.secure-comm/public-card-session-anchor/v1";

/// Maximum encoded card/session metadata accepted by this candidate.
pub const PUBLIC_CARD_SESSION_MAX_BYTES: usize = STATE_LIMIT;

/// The exact card-entry/key-package relationship authenticated at card
/// registration time.  The provider is never allowed to replace the
/// reference after a route has been reserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BindingState {
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    disposition: KeyPackageDisposition,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyPackageDisposition {
    Available = 1,
    Retired = 2,
    Consumed = 3,
}

impl TryFrom<u8> for KeyPackageDisposition {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Available),
            2 => Ok(Self::Retired),
            3 => Ok(Self::Consumed),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

/// Canonical, bounded public-card admission state used by the aggregate.
/// It contains only card metadata and KeyPackage references; no route secret,
/// provider state, object bytes, or plaintext is retained here.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicCardSessionCardState {
    card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    card_digest: [u8; 32],
    created_slot: u64,
    expires_slot: u64,
    retired_through_slot: u64,
    lifecycle: PublicContactCardLifecycleV1,
    bindings: BTreeMap<[u8; PUBLIC_CARD_ENTRY_ID_BYTES], BindingState>,
    retired_key_packages: BTreeSet<[u8; KEY_PACKAGE_REF_BYTES]>,
}

impl core::fmt::Debug for PublicCardSessionCardState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicCardSessionCardState")
            .field("card_id", &"<redacted>")
            .field("created_slot", &self.created_slot)
            .field("expires_slot", &self.expires_slot)
            .field("entry_count", &self.bindings.len())
            .field(
                "retired_key_package_count",
                &self.retired_key_packages.len(),
            )
            .finish()
    }
}

impl PublicCardSessionCardState {
    /// Creates a card state from a locally authenticated card and its exact
    /// KeyPackage bindings. Duplicate ids or references are rejected before
    /// any aggregate is constructed.
    pub fn new(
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
        let mut references = BTreeSet::new();
        for entry in entries {
            nonzero_id(&entry.key_package_ref)?;
            if !references.insert(entry.key_package_ref)
                || bindings
                    .insert(
                        entry.entry_id,
                        BindingState {
                            key_package_ref: entry.key_package_ref,
                            disposition: KeyPackageDisposition::Available,
                        },
                    )
                    .is_some()
            {
                return Err(SecureCommunicationError::Conflict);
            }
        }
        let state = Self {
            card_id,
            card_digest,
            created_slot,
            expires_slot,
            retired_through_slot: 0,
            lifecycle,
            bindings,
            retired_key_packages: BTreeSet::new(),
        };
        state.validate_shape()?;
        Ok(state)
    }

    pub fn card_id(&self) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        self.card_id
    }

    pub fn card_digest(&self) -> [u8; 32] {
        self.card_digest
    }

    pub fn created_slot(&self) -> u64 {
        self.created_slot
    }

    pub fn expires_slot(&self) -> u64 {
        self.expires_slot
    }

    pub fn card_generation(&self) -> u64 {
        self.lifecycle.generation()
    }

    pub fn active_entry_count(&self) -> usize {
        self.lifecycle.active_entry_count()
    }

    pub fn current_bindings(&self) -> Vec<PublicCardEntryBinding> {
        self.bindings
            .iter()
            .map(|(entry_id, binding)| PublicCardEntryBinding {
                entry_id: *entry_id,
                key_package_ref: binding.key_package_ref,
            })
            .collect()
    }

    /// Verifies one monotonic lifecycle transition without trusting the
    /// caller's encoded shape. A durable adapter should call this before
    /// replacing an existing public-card ledger.
    pub fn validate_successor(&self, candidate: &Self) -> SecureResult {
        candidate.validate_transition_from(self)
    }

    pub fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        self.lifecycle.status(entry_id)
    }

    /// Returns the exact reference only while its route is still available.
    /// Retired routes intentionally collapse to `AlreadyConsumed`.
    pub fn key_package_reference(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<[u8; KEY_PACKAGE_REF_BYTES]> {
        nonzero_id(&entry_id)?;
        let binding = self
            .bindings
            .get(&entry_id)
            .ok_or(SecureCommunicationError::AlreadyConsumed)?;
        if binding.disposition != KeyPackageDisposition::Available {
            return Err(SecureCommunicationError::AlreadyConsumed);
        }
        Ok(binding.key_package_ref)
    }

    fn key_package_reference_any(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<[u8; KEY_PACKAGE_REF_BYTES]> {
        nonzero_id(&entry_id)?;
        self.bindings
            .get(&entry_id)
            .map(|binding| binding.key_package_ref)
            .ok_or(SecureCommunicationError::NotFound)
    }

    /// Reserves the route before any asynchronous object-provider read. An
    /// expired route is terminally retired in the same candidate mutation.
    fn reserve_at(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        current_slot: u64,
    ) -> SecureResult<PublicCardReservation> {
        nonzero_id(&entry_id)?;
        if current_slot == u64::MAX {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let binding = self
            .bindings
            .get(&entry_id)
            .copied()
            .ok_or(SecureCommunicationError::NotFound)?;
        if binding.disposition != KeyPackageDisposition::Available {
            return Ok(PublicCardReservation::AlreadyBurned);
        }
        let reservation = self.lifecycle.reserve(entry_id)?;
        if reservation != PublicCardReservation::Reserved {
            return Ok(reservation);
        }
        if current_slot < self.created_slot || current_slot >= self.expires_slot {
            self.lifecycle
                .burn(entry_id, PublicCardBurnReason::Expired)?;
            self.bindings
                .get_mut(&entry_id)
                .ok_or(SecureCommunicationError::StorageCorrupt)?
                .disposition = KeyPackageDisposition::Retired;
            return Ok(PublicCardReservation::AlreadyBurned);
        }
        Ok(PublicCardReservation::Reserved)
    }

    /// Refines a reservation to one terminal outcome.  A terminal route can
    /// never be reopened or assigned a different outcome.
    fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        let binding = self
            .bindings
            .get(&entry_id)
            .copied()
            .ok_or(SecureCommunicationError::NotFound)?;
        self.lifecycle.burn(entry_id, reason)?;
        if reason != PublicCardBurnReason::Reserved {
            let disposition = if reason == PublicCardBurnReason::Accepted {
                KeyPackageDisposition::Consumed
            } else {
                KeyPackageDisposition::Retired
            };
            self.bindings
                .get_mut(&entry_id)
                .ok_or(SecureCommunicationError::StorageCorrupt)?
                .disposition = disposition;
        } else if binding.disposition != KeyPackageDisposition::Available {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    /// Consumes a reserved route only when the exact locally authenticated
    /// KeyPackage reference is presented.
    fn consume_reserved(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult {
        nonzero_id(&key_package_ref)?;
        let binding = self
            .bindings
            .get(&entry_id)
            .copied()
            .ok_or(SecureCommunicationError::NotFound)?;
        if binding.key_package_ref != key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        if binding.disposition != KeyPackageDisposition::Available
            || self.lifecycle.status(entry_id)?.reason != Some(PublicCardBurnReason::Reserved)
        {
            return Err(SecureCommunicationError::AlreadyConsumed);
        }
        self.lifecycle.mark_accepted(entry_id)?;
        self.bindings
            .get_mut(&entry_id)
            .ok_or(SecureCommunicationError::StorageCorrupt)?
            .disposition = KeyPackageDisposition::Consumed;
        Ok(())
    }

    fn rotate(
        &mut self,
        new_card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        new_card_digest: [u8; 32],
        new_created_slot: u64,
        new_expires_slot: u64,
        new_entries: &[PublicCardEntryBinding],
    ) -> SecureResult {
        if new_created_slot < self.created_slot {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        let replacement = Self::new(
            new_card_id,
            new_card_digest,
            new_created_slot,
            new_expires_slot,
            new_entries,
        )?;
        let replacement_refs = replacement
            .bindings
            .values()
            .map(|binding| binding.key_package_ref)
            .collect::<BTreeSet<_>>();
        let reclaim = new_created_slot >= self.retired_through_slot;
        let mut retired = if reclaim {
            BTreeSet::new()
        } else {
            self.retired_key_packages.clone()
        };
        retired.extend(
            self.bindings
                .values()
                .map(|binding| binding.key_package_ref),
        );
        if retired.len() > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
            || replacement_refs
                .iter()
                .any(|reference| retired.contains(reference))
        {
            return Err(
                if replacement_refs
                    .iter()
                    .any(|reference| retired.contains(reference))
                {
                    SecureCommunicationError::Conflict
                } else {
                    SecureCommunicationError::CapacityExceeded
                },
            );
        }
        let ids = replacement.bindings.keys().copied().collect::<Vec<_>>();
        let mut lifecycle = self.lifecycle.clone();
        if reclaim {
            lifecycle.prune_expired_history()?;
        }
        lifecycle.rotate(new_card_id, &ids)?;
        self.retired_through_slot = if reclaim {
            self.expires_slot
        } else {
            self.retired_through_slot.max(self.expires_slot)
        };
        self.lifecycle = lifecycle;
        self.card_id = replacement.card_id;
        self.card_digest = replacement.card_digest;
        self.created_slot = replacement.created_slot;
        self.expires_slot = replacement.expires_slot;
        self.bindings = replacement.bindings;
        self.retired_key_packages = retired;
        self.validate_shape()
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let lifecycle = self.lifecycle.encode()?;
        let mut writer = Writer::new(STATE_LIMIT);
        writer.put_u16(STATE_VERSION)?;
        writer.put_fixed(&self.card_id)?;
        writer.put_fixed(&self.card_digest)?;
        writer.put_u64(self.created_slot)?;
        writer.put_u64(self.expires_slot)?;
        writer.put_u64(self.retired_through_slot)?;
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
        for reference in &self.retired_key_packages {
            writer.put_fixed(reference)?;
        }
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > STATE_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != STATE_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let card_id = reader.fixed()?;
        let card_digest = reader.fixed()?;
        let created_slot = reader.u64()?;
        let expires_slot = reader.u64()?;
        let retired_through_slot = reader.u64()?;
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
                    BindingState {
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
        let mut previous_reference = None;
        for _ in 0..retired_count {
            let reference = reader.fixed()?;
            if previous_reference.is_some_and(|previous| previous >= reference)
                || !retired_key_packages.insert(reference)
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous_reference = Some(reference);
        }
        reader.finish()?;
        let state = Self {
            card_id,
            card_digest,
            created_slot,
            expires_slot,
            retired_through_slot,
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
            || (self.lifecycle.retired_card_count() == 0) != (self.retired_through_slot == 0)
            || self.bindings.is_empty()
            || self.bindings.len() > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES
            || self.retired_key_packages.len() > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let mut current_refs = BTreeSet::new();
        for (entry_id, binding) in &self.bindings {
            nonzero_id(entry_id)?;
            nonzero_id(&binding.key_package_ref)?;
            if !current_refs.insert(binding.key_package_ref)
                || self.retired_key_packages.contains(&binding.key_package_ref)
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
            let status = self.lifecycle.status(*entry_id)?;
            match (status.reason, binding.disposition) {
                (None | Some(PublicCardBurnReason::Reserved), KeyPackageDisposition::Available) => {
                }
                (Some(PublicCardBurnReason::Accepted), KeyPackageDisposition::Consumed) => {}
                (Some(PublicCardBurnReason::Accepted), _) => {
                    return Err(SecureCommunicationError::Conflict);
                }
                (Some(_), KeyPackageDisposition::Retired | KeyPackageDisposition::Consumed) => {}
                _ => return Err(SecureCommunicationError::Conflict),
            }
        }
        if self.lifecycle.entry_count() != self.bindings.len()
            || self
                .lifecycle
                .current_entry_ids()
                .into_iter()
                .any(|entry_id| !self.bindings.contains_key(&entry_id))
        {
            return Err(SecureCommunicationError::Conflict);
        }
        for reference in &self.retired_key_packages {
            nonzero_id(reference)?;
        }
        Ok(())
    }

    fn validate_transition_from(&self, current: &Self) -> SecureResult {
        let current_generation = current.card_generation();
        let candidate_generation = self.card_generation();
        if candidate_generation < current_generation {
            return Err(SecureCommunicationError::RollbackDetected);
        }

        let mut expected = current.clone();
        if candidate_generation == current_generation {
            if self.card_id != current.card_id {
                return Err(SecureCommunicationError::Conflict);
            }
            for entry_id in current.lifecycle.current_entry_ids() {
                let before = current.status(entry_id)?.reason;
                let after = self
                    .status(entry_id)
                    .map_err(|_| SecureCommunicationError::Conflict)?
                    .reason;
                match (before, after) {
                    (left, right) if left == right => {}
                    (None, Some(PublicCardBurnReason::Reserved)) => {
                        expected.reserve_at(entry_id, expected.created_slot)?;
                    }
                    (None, Some(PublicCardBurnReason::Expired)) => {
                        expected.reserve_at(entry_id, expected.expires_slot)?;
                    }
                    (Some(PublicCardBurnReason::Reserved), Some(reason)) => {
                        expected.burn(entry_id, reason)?;
                    }
                    _ => return Err(SecureCommunicationError::Conflict),
                }
            }
        } else if current_generation.checked_add(1) == Some(candidate_generation) {
            expected.rotate(
                self.card_id,
                self.card_digest,
                self.created_slot,
                self.expires_slot,
                &self.current_bindings(),
            )?;
        } else {
            return Err(SecureCommunicationError::Conflict);
        }

        if expected.encode()? != self.encode()? {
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

/// Authenticated metadata for the complete candidate aggregate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicCardSessionAnchorV1 {
    generation: u64,
    records_digest: [u8; 32],
    delivery_digest: [u8; 32],
    session_digest: [u8; 32],
    card_digest: [u8; 32],
    authenticator: [u8; 32],
}

impl PublicCardSessionAnchorV1 {
    fn validate_shape(&self) -> SecureResult {
        if self.records_digest.iter().all(|byte| *byte == 0)
            || self.delivery_digest.iter().all(|byte| *byte == 0)
            || self.session_digest.iter().all(|byte| *byte == 0)
            || self.card_digest.iter().all(|byte| *byte == 0)
            || self.authenticator.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(ANCHOR_LIMIT);
        writer.put_u16(ANCHOR_VERSION)?;
        writer.put_u64(self.generation)?;
        writer.put_fixed(&self.records_digest)?;
        writer.put_fixed(&self.delivery_digest)?;
        writer.put_fixed(&self.session_digest)?;
        writer.put_fixed(&self.card_digest)?;
        writer.put_fixed(&self.authenticator)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > ANCHOR_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != ANCHOR_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let anchor = Self {
            generation: reader.u64()?,
            records_digest: reader.fixed()?,
            delivery_digest: reader.fixed()?,
            session_digest: reader.fixed()?,
            card_digest: reader.fixed()?,
            authenticator: reader.fixed()?,
        };
        reader.finish()?;
        anchor.validate_shape()?;
        Ok(anchor)
    }

    pub fn digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn records_digest(&self) -> [u8; 32] {
        self.records_digest
    }

    pub fn delivery_digest(&self) -> [u8; 32] {
        self.delivery_digest
    }

    pub fn session_digest(&self) -> [u8; 32] {
        self.session_digest
    }

    pub fn card_state_digest(&self) -> [u8; 32] {
        self.card_digest
    }

    pub fn authenticator(&self) -> [u8; 32] {
        self.authenticator
    }
}

/// Exact receipt for one aggregate commit. It includes the card entry and
/// outbox receipt when the commit admitted an object, so acknowledgement code
/// cannot silently refer to another route or ciphertext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicCardSessionCommitReceipt {
    generation: u64,
    anchor_digest: [u8; 32],
    admission_entry_id: Option<[u8; PUBLIC_CARD_ENTRY_ID_BYTES]>,
    admission_key_package_ref: Option<[u8; KEY_PACKAGE_REF_BYTES]>,
    outbox_receipt: Option<OutboxReceipt>,
}

impl PublicCardSessionCommitReceipt {
    fn from_parts(
        anchor: PublicCardSessionAnchorV1,
        admission: Option<(
            [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
            [u8; KEY_PACKAGE_REF_BYTES],
        )>,
        outbox_receipt: Option<OutboxReceipt>,
    ) -> SecureResult<Self> {
        anchor.validate_shape()?;
        let (admission_entry_id, admission_key_package_ref) = match admission {
            Some((entry_id, key_package_ref)) => {
                nonzero_id(&entry_id)?;
                nonzero_id(&key_package_ref)?;
                (Some(entry_id), Some(key_package_ref))
            }
            None => (None, None),
        };
        let receipt = Self {
            generation: anchor.generation,
            anchor_digest: anchor.digest()?,
            admission_entry_id,
            admission_key_package_ref,
            outbox_receipt,
        };
        receipt.validate_shape()?;
        Ok(receipt)
    }

    fn validate_shape(&self) -> SecureResult {
        if self.anchor_digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self.admission_entry_id.is_some() != self.admission_key_package_ref.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        if self.admission_entry_id.is_some() && self.outbox_receipt.is_none() {
            return Err(SecureCommunicationError::Conflict);
        }
        if let Some(entry_id) = self.admission_entry_id {
            nonzero_id(&entry_id)?;
        }
        if let Some(key_package_ref) = self.admission_key_package_ref {
            nonzero_id(&key_package_ref)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(RECEIPT_LIMIT);
        writer.put_u16(RECEIPT_VERSION)?;
        writer.put_u64(self.generation)?;
        writer.put_fixed(&self.anchor_digest)?;
        match (self.admission_entry_id, self.admission_key_package_ref) {
            (Some(entry_id), Some(key_package_ref)) => {
                writer.put_u8(1)?;
                writer.put_fixed(&entry_id)?;
                writer.put_fixed(&key_package_ref)?;
            }
            (None, None) => writer.put_u8(0)?,
            _ => return Err(SecureCommunicationError::Conflict),
        }
        if let Some(receipt) = self.outbox_receipt {
            writer.put_u8(1)?;
            writer.put_fixed(&receipt.object_id())?;
            writer.put_fixed(&receipt.capsule_digest())?;
        } else {
            writer.put_u8(0)?;
        }
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > RECEIPT_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != RECEIPT_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let generation = reader.u64()?;
        let anchor_digest = reader.fixed()?;
        let admission = match reader.u8()? {
            0 => None,
            1 => Some((reader.fixed()?, reader.fixed()?)),
            _ => return Err(SecureCommunicationError::NonCanonical),
        };
        let outbox_receipt = match reader.u8()? {
            0 => None,
            1 => Some(OutboxReceipt::new(reader.fixed()?, reader.fixed()?)?),
            _ => return Err(SecureCommunicationError::NonCanonical),
        };
        reader.finish()?;
        let (admission_entry_id, admission_key_package_ref) = match admission {
            Some((entry_id, key_package_ref)) => (Some(entry_id), Some(key_package_ref)),
            None => (None, None),
        };
        let receipt = Self {
            generation,
            anchor_digest,
            admission_entry_id,
            admission_key_package_ref,
            outbox_receipt,
        };
        receipt.validate_shape()?;
        Ok(receipt)
    }

    pub fn digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn anchor_digest(&self) -> [u8; 32] {
        self.anchor_digest
    }

    pub fn admission_entry_id(&self) -> Option<[u8; PUBLIC_CARD_ENTRY_ID_BYTES]> {
        self.admission_entry_id
    }

    pub fn admission_key_package_ref(&self) -> Option<[u8; KEY_PACKAGE_REF_BYTES]> {
        self.admission_key_package_ref
    }

    pub fn outbox_receipt(&self) -> Option<OutboxReceipt> {
        self.outbox_receipt
    }

    /// Verifies that this exact receipt belongs to `anchor`.  The receipt is
    /// intentionally metadata-only; callers must obtain it from an
    /// independently trusted durable checkpoint rather than from the same
    /// untrusted bytes being restored.
    pub fn verify_against(&self, anchor: PublicCardSessionAnchorV1) -> SecureResult {
        self.validate_shape()?;
        if self.generation != anchor.generation
            || !constant_time_equal(&self.anchor_digest, &anchor.digest()?)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }
}

/// Opaque metadata returned by an authenticated card admission before the
/// aggregate commit. It is safe to retain for transport acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicCardSessionAdmissionTicket {
    entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    outbox_receipt: OutboxReceipt,
}

impl PublicCardSessionAdmissionTicket {
    pub fn entry_id(&self) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        self.entry_id
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub fn outbox_receipt(&self) -> OutboxReceipt {
        self.outbox_receipt
    }
}

/// Memory-only aggregate used to prove the ordering contract. The durable
/// store and provider candidates must reproduce this exact logical behavior;
/// this type never advertises a production capability.
pub struct PublicCardSessionAggregate {
    records: MemoryEncryptedRecordStore,
    delivery: MemoryDeliveryStore,
    session: MlsSessionState,
    card: PublicCardSessionCardState,
    generation: u64,
    anchor: PublicCardSessionAnchorV1,
    receipt: PublicCardSessionCommitReceipt,
    rollback_floor: u64,
    frozen: bool,
}

impl core::fmt::Debug for PublicCardSessionAggregate {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicCardSessionAggregate")
            .field("generation", &self.generation)
            .field("frozen", &self.frozen)
            .field("active_card_entries", &self.card.active_entry_count())
            .field("outbox_len", &self.delivery.outbox_len())
            .field("session_phase", &self.session.phase())
            .finish_non_exhaustive()
    }
}

impl PublicCardSessionAggregate {
    pub fn new(
        root_key: StorageRootKey,
        session: MlsSessionState,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        card_digest: [u8; 32],
        created_slot: u64,
        expires_slot: u64,
        entries: &[PublicCardEntryBinding],
    ) -> SecureResult<Self> {
        let card = PublicCardSessionCardState::new(
            card_id,
            card_digest,
            created_slot,
            expires_slot,
            entries,
        )?;
        let mut delivery = MemoryDeliveryStore::with_default_limits();
        for entry in entries {
            delivery.register_key_package(entry.key_package_ref)?;
        }
        let records = MemoryEncryptedRecordStore::new(root_key)?;
        validate_session(&session)?;
        let anchor = make_anchor(&records, &delivery, &session, &card, 0)?;
        let receipt = PublicCardSessionCommitReceipt::from_parts(anchor, None, None)?;
        Ok(Self {
            records,
            delivery,
            session,
            card,
            generation: 0,
            anchor,
            receipt,
            rollback_floor: 0,
            frozen: false,
        })
    }

    /// Restores a candidate only when all component digests and the exact
    /// trusted receipt match. This is a memory contract, not a crash-durable
    /// implementation; callers must still bind the components to a platform
    /// checkpoint before using the result in a product.
    pub fn restore(
        records: MemoryEncryptedRecordStore,
        delivery: MemoryDeliveryStore,
        session: MlsSessionState,
        card: PublicCardSessionCardState,
        anchor: PublicCardSessionAnchorV1,
        trusted_receipt: PublicCardSessionCommitReceipt,
        minimum_generation: u64,
    ) -> SecureResult<Self> {
        if anchor.generation < minimum_generation {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        trusted_receipt
            .verify_against(anchor)
            .map_err(|_| SecureCommunicationError::RollbackDetected)?;
        records.verify_anchor()?;
        delivery.validate_integrity()?;
        validate_session(&session)?;
        card.validate_shape()?;
        let expected = make_anchor(&records, &delivery, &session, &card, anchor.generation)?;
        if !anchors_equal(expected, anchor) {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        validate_receipt_linkage(&delivery, &card, trusted_receipt)
            .map_err(|_| SecureCommunicationError::RollbackDetected)?;
        Ok(Self {
            records,
            delivery,
            session,
            card,
            generation: anchor.generation,
            anchor,
            receipt: trusted_receipt,
            rollback_floor: minimum_generation.max(anchor.generation),
            frozen: false,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn rollback_floor(&self) -> u64 {
        self.rollback_floor
    }

    pub fn anchor(&self) -> PublicCardSessionAnchorV1 {
        self.anchor
    }

    pub fn records(&self) -> &MemoryEncryptedRecordStore {
        &self.records
    }

    pub fn delivery(&self) -> &MemoryDeliveryStore {
        &self.delivery
    }

    pub fn session(&self) -> &MlsSessionState {
        &self.session
    }

    pub fn card(&self) -> &PublicCardSessionCardState {
        &self.card
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub fn freeze_after_indeterminate(&mut self) {
        self.frozen = true;
    }

    pub fn verify_anchor(&self) -> SecureResult {
        if self.frozen {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.verify_anchor_unfrozen()
    }

    pub fn current_receipt(&self) -> SecureResult<PublicCardSessionCommitReceipt> {
        self.verify_anchor()?;
        Ok(self.receipt)
    }

    pub fn begin_transaction(&mut self) -> SecureResult<PublicCardSessionTransaction<'_>> {
        if self.frozen {
            return Err(SecureCommunicationError::InvalidState);
        }
        if let Err(error) = self.verify_anchor_unfrozen() {
            self.frozen = true;
            return Err(error);
        }
        let records = self.records.transaction_copy();
        let delivery = self.delivery.transaction_copy();
        let session = MlsSessionState::from_snapshot(self.session.snapshot())?;
        let card = self.card.clone();
        let base_generation = self.generation;
        Ok(PublicCardSessionTransaction {
            owner: self,
            records,
            delivery,
            session,
            card,
            base_generation,
            admission: None,
            outbox_receipt: None,
        })
    }

    pub fn transact<F>(&mut self, operation: F) -> SecureResult<PublicCardSessionCommitReceipt>
    where
        F: FnOnce(&mut PublicCardSessionTransaction<'_>) -> SecureResult,
    {
        let mut transaction = self.begin_transaction()?;
        operation(&mut transaction)?;
        transaction.commit()
    }

    pub fn transact_with_result<T, F>(
        &mut self,
        operation: F,
    ) -> SecureResult<(T, PublicCardSessionCommitReceipt)>
    where
        F: FnOnce(&mut PublicCardSessionTransaction<'_>) -> SecureResult<T>,
    {
        let mut transaction = self.begin_transaction()?;
        let value = operation(&mut transaction)?;
        let receipt = transaction.commit()?;
        Ok((value, receipt))
    }

    /// Burns a reserved route after a deterministic provider/read failure.
    pub fn reject_reserved(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult<PublicCardSessionCommitReceipt> {
        let mut transaction = self.begin_transaction()?;
        transaction.burn_entry(entry_id, reason)?;
        transaction.commit()
    }

    fn verify_anchor_unfrozen(&self) -> SecureResult {
        self.records.verify_anchor()?;
        self.delivery.validate_integrity()?;
        validate_session(&self.session)?;
        self.card.validate_shape()?;
        let expected = make_anchor(
            &self.records,
            &self.delivery,
            &self.session,
            &self.card,
            self.generation,
        )?;
        if !anchors_equal(expected, self.anchor) || self.generation < self.rollback_floor {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        self.receipt
            .verify_against(self.anchor)
            .map_err(|_| SecureCommunicationError::RollbackDetected)?;
        validate_receipt_linkage(&self.delivery, &self.card, self.receipt)
            .map_err(|_| SecureCommunicationError::RollbackDetected)?;
        Ok(())
    }
}

/// Short-lived aggregate candidate. Dropping it publishes nothing.
pub struct PublicCardSessionTransaction<'a> {
    owner: &'a mut PublicCardSessionAggregate,
    records: MemoryEncryptedRecordStore,
    delivery: MemoryDeliveryStore,
    session: MlsSessionState,
    card: PublicCardSessionCardState,
    base_generation: u64,
    admission: Option<(
        [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        [u8; KEY_PACKAGE_REF_BYTES],
    )>,
    outbox_receipt: Option<OutboxReceipt>,
}

impl core::fmt::Debug for PublicCardSessionTransaction<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicCardSessionTransaction")
            .field("base_generation", &self.base_generation)
            .field("has_admission", &self.admission.is_some())
            .field("has_outbox_receipt", &self.outbox_receipt.is_some())
            .finish_non_exhaustive()
    }
}

impl PublicCardSessionTransaction<'_> {
    pub fn base_generation(&self) -> u64 {
        self.base_generation
    }

    pub fn records(&self) -> &MemoryEncryptedRecordStore {
        &self.records
    }

    pub fn records_mut(&mut self) -> &mut MemoryEncryptedRecordStore {
        &mut self.records
    }

    pub fn delivery(&self) -> &MemoryDeliveryStore {
        &self.delivery
    }

    pub fn delivery_mut(&mut self) -> &mut MemoryDeliveryStore {
        &mut self.delivery
    }

    pub fn session(&self) -> &MlsSessionState {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut MlsSessionState {
        &mut self.session
    }

    pub fn card(&self) -> &PublicCardSessionCardState {
        &self.card
    }

    pub fn reserve_entry_at(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        current_slot: u64,
    ) -> SecureResult<PublicCardReservation> {
        // Reservation and the corresponding KeyPackage retirement are one
        // logical candidate mutation.  Do not publish the card clone before
        // the delivery clone has been updated: callers are allowed to inspect
        // a transaction after a fallible operation and must never be able to
        // commit a half-applied expiry transition.
        let mut card = self.card.clone();
        let mut delivery = self.delivery.clone();
        let reservation = card.reserve_at(entry_id, current_slot)?;
        if reservation == PublicCardReservation::AlreadyBurned
            && card.status(entry_id).ok().and_then(|status| status.reason)
                == Some(PublicCardBurnReason::Expired)
        {
            let key_package_ref = card.key_package_reference_any(entry_id)?;
            consume_key_package_if_available(&mut delivery, key_package_ref)?;
        }
        self.card = card;
        self.delivery = delivery;
        Ok(reservation)
    }

    pub fn burn_entry(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        let key_package_ref = self.card.key_package_reference_any(entry_id)?;
        let mut card = self.card.clone();
        card.burn(entry_id, reason)?;
        let mut delivery = self.delivery.clone();
        if reason != PublicCardBurnReason::Reserved {
            consume_key_package_if_available(&mut delivery, key_package_ref)?;
        }
        self.card = card;
        self.delivery = delivery;
        Ok(())
    }

    pub fn rotate_card(
        &mut self,
        new_card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        new_card_digest: [u8; 32],
        new_created_slot: u64,
        new_expires_slot: u64,
        new_entries: &[PublicCardEntryBinding],
    ) -> SecureResult {
        let old_refs = self
            .card
            .bindings
            .values()
            .map(|binding| binding.key_package_ref)
            .collect::<Vec<_>>();
        let mut card = self.card.clone();
        card.rotate(
            new_card_id,
            new_card_digest,
            new_created_slot,
            new_expires_slot,
            new_entries,
        )?;
        let mut delivery = self.delivery.clone();
        for reference in old_refs {
            consume_key_package_if_available(&mut delivery, reference)?;
        }
        for entry in new_entries {
            delivery.register_key_package(entry.key_package_ref)?;
        }
        self.card = card;
        self.delivery = delivery;
        Ok(())
    }

    /// Stages the exact provider/session metadata, consumes the exact route
    /// binding, and queues one exact capsule on the same candidate.
    pub fn admit_authenticated(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
        capsule: &DeliveryCapsule,
        session_snapshot: MlsSessionSnapshot,
    ) -> SecureResult<PublicCardSessionAdmissionTicket> {
        if self.admission.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        let mut card = self.card.clone();
        card.consume_reserved(entry_id, key_package_ref)?;
        let mut delivery = self.delivery.clone();
        delivery.consume_key_package(key_package_ref)?;
        let receipt = OutboxReceipt::from_capsule(capsule)?;
        delivery.enqueue_exact(receipt.object_id(), capsule)?;
        let session = MlsSessionState::from_snapshot(session_snapshot)?;
        self.card = card;
        self.delivery = delivery;
        self.session = session;
        self.admission = Some((entry_id, key_package_ref));
        self.outbox_receipt = Some(receipt);
        Ok(PublicCardSessionAdmissionTicket {
            entry_id,
            key_package_ref,
            outbox_receipt: receipt,
        })
    }

    pub fn stage_session_snapshot(&mut self, snapshot: MlsSessionSnapshot) -> SecureResult {
        self.session = MlsSessionState::from_snapshot(snapshot)?;
        Ok(())
    }

    pub fn enqueue_outbox_exact(
        &mut self,
        capsule: &DeliveryCapsule,
    ) -> SecureResult<OutboxReceipt> {
        let receipt = OutboxReceipt::from_capsule(capsule)?;
        if let Some(existing) = self.outbox_receipt
            && existing != receipt
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.delivery.enqueue_exact(receipt.object_id(), capsule)?;
        self.outbox_receipt = Some(receipt);
        Ok(receipt)
    }

    pub fn mark_transport_accepted(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.delivery.mark_transport_accepted(receipt)
    }

    pub fn acknowledge(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.delivery.acknowledge(receipt)
    }

    pub fn abort(self) {}

    pub fn commit(self) -> SecureResult<PublicCardSessionCommitReceipt> {
        let Self {
            owner,
            records,
            delivery,
            session,
            card,
            base_generation,
            admission,
            outbox_receipt,
        } = self;
        let result = commit_candidate(
            owner,
            records,
            delivery,
            session,
            card,
            base_generation,
            admission,
            outbox_receipt,
        );
        if result.is_err() {
            owner.frozen = true;
        }
        result
    }
}

fn consume_key_package_if_available(
    delivery: &mut MemoryDeliveryStore,
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
) -> SecureResult {
    match delivery.key_package_is_consumed(&key_package_ref) {
        Ok(true) => Ok(()),
        Ok(false) => delivery.consume_key_package(key_package_ref),
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_candidate(
    owner: &mut PublicCardSessionAggregate,
    records: MemoryEncryptedRecordStore,
    delivery: MemoryDeliveryStore,
    session: MlsSessionState,
    card: PublicCardSessionCardState,
    base_generation: u64,
    admission: Option<(
        [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        [u8; KEY_PACKAGE_REF_BYTES],
    )>,
    outbox_receipt: Option<OutboxReceipt>,
) -> SecureResult<PublicCardSessionCommitReceipt> {
    if owner.frozen {
        return Err(SecureCommunicationError::InvalidState);
    }
    if owner.generation != base_generation {
        return Err(SecureCommunicationError::Conflict);
    }
    owner.verify_anchor_unfrozen()?;
    records.verify_anchor()?;
    delivery.validate_integrity()?;
    validate_session_transition(&owner.session, &session)?;
    card.validate_transition_from(&owner.card)?;
    validate_admission_link(&delivery, &card, admission, outbox_receipt)?;
    let next_generation = base_generation
        .checked_add(1)
        .filter(|generation| *generation >= owner.rollback_floor)
        .ok_or(SecureCommunicationError::InvalidState)?;
    let anchor = make_anchor(&records, &delivery, &session, &card, next_generation)?;
    let receipt = PublicCardSessionCommitReceipt::from_parts(anchor, admission, outbox_receipt)?;
    *owner = PublicCardSessionAggregate {
        records,
        delivery,
        session,
        card,
        generation: next_generation,
        anchor,
        receipt,
        rollback_floor: next_generation,
        frozen: false,
    };
    Ok(receipt)
}

fn validate_admission_link(
    delivery: &MemoryDeliveryStore,
    card: &PublicCardSessionCardState,
    admission: Option<(
        [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        [u8; KEY_PACKAGE_REF_BYTES],
    )>,
    outbox_receipt: Option<OutboxReceipt>,
) -> SecureResult {
    // An ordinary MLS send may stage an outbox item without consuming a
    // public-card entry.  Admission metadata is optional, but whenever a
    // receipt is present it must still be tied to the exact queued bytes.
    if let Some(receipt) = outbox_receipt {
        validate_exact_delivery_receipt(delivery, receipt)?;
    }
    let Some((entry_id, key_package_ref)) = admission else {
        return Ok(());
    };
    let receipt = outbox_receipt.ok_or(SecureCommunicationError::Conflict)?;
    if card.status(entry_id)?.reason != Some(PublicCardBurnReason::Accepted)
        || card
            .bindings
            .get(&entry_id)
            .is_none_or(|binding| binding.key_package_ref != key_package_ref)
        || !delivery.key_package_is_consumed(&key_package_ref)?
    {
        return Err(SecureCommunicationError::Conflict);
    }
    // Keep the explicit lookup here even though the generic receipt check
    // above already authenticated the digest.  It documents the linkage
    // invariant and makes future receipt variants unable to bypass it.
    validate_exact_delivery_receipt(delivery, receipt)?;
    Ok(())
}

fn validate_receipt_linkage(
    delivery: &MemoryDeliveryStore,
    card: &PublicCardSessionCardState,
    receipt: PublicCardSessionCommitReceipt,
) -> SecureResult {
    let admission = match (
        receipt.admission_entry_id(),
        receipt.admission_key_package_ref(),
    ) {
        (Some(entry_id), Some(key_package_ref)) => Some((entry_id, key_package_ref)),
        (None, None) => None,
        _ => return Err(SecureCommunicationError::Conflict),
    };
    validate_admission_link(delivery, card, admission, receipt.outbox_receipt())
}

fn validate_exact_delivery_receipt(
    delivery: &MemoryDeliveryStore,
    receipt: OutboxReceipt,
) -> SecureResult {
    match delivery.outbox_bytes(&receipt.object_id()) {
        Ok(bytes) if constant_time_equal(&sha256(&bytes), &receipt.capsule_digest()) => Ok(()),
        Ok(_) => Err(SecureCommunicationError::Conflict),
        Err(SecureCommunicationError::NotFound) => match delivery.is_acknowledged(receipt)? {
            true => Ok(()),
            false => Err(SecureCommunicationError::Conflict),
        },
        Err(error) => Err(error),
    }
}

fn validate_session(session: &MlsSessionState) -> SecureResult {
    MlsSessionState::from_snapshot(session.snapshot()).map(|_| ())
}

fn make_anchor(
    records: &MemoryEncryptedRecordStore,
    delivery: &MemoryDeliveryStore,
    session: &MlsSessionState,
    card: &PublicCardSessionCardState,
    generation: u64,
) -> SecureResult<PublicCardSessionAnchorV1> {
    let records_digest = records.transaction_state_digest()?;
    let delivery_digest = delivery.transaction_state_digest()?;
    let session_digest = sha256(&session.snapshot().encode()?);
    let card_digest = sha256(&card.encode()?);
    let mut input = Vec::with_capacity(ANCHOR_DOMAIN.len() + 8 + 32 * 4 + 2);
    input.extend_from_slice(ANCHOR_DOMAIN);
    input.extend_from_slice(&ANCHOR_VERSION.to_be_bytes());
    input.extend_from_slice(&generation.to_be_bytes());
    input.extend_from_slice(&records_digest);
    input.extend_from_slice(&delivery_digest);
    input.extend_from_slice(&session_digest);
    input.extend_from_slice(&card_digest);
    let authenticator = records.transaction_authenticate(&input)?;
    if authenticator.iter().all(|byte| *byte == 0) {
        return Err(SecureCommunicationError::CryptoFailure);
    }
    Ok(PublicCardSessionAnchorV1 {
        generation,
        records_digest,
        delivery_digest,
        session_digest,
        card_digest,
        authenticator,
    })
}

fn anchors_equal(left: PublicCardSessionAnchorV1, right: PublicCardSessionAnchorV1) -> bool {
    left.generation == right.generation
        && constant_time_equal(&left.records_digest, &right.records_digest)
        && constant_time_equal(&left.delivery_digest, &right.delivery_digest)
        && constant_time_equal(&left.session_digest, &right.session_digest)
        && constant_time_equal(&left.card_digest, &right.card_digest)
        && constant_time_equal(&left.authenticator, &right.authenticator)
}

#[cfg(test)]
#[path = "public_card_session_transaction_tests.rs"]
mod tests;
