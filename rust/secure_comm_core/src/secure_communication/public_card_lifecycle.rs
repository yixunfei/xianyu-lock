//! One-time public contact-card ingress lifecycle.
//!
//! A public card exposes bootstrap routes to an untrusted audience.  A route
//! therefore has to be retired before any asynchronous provider read or
//! authentication starts.  This module is the bounded, canonical state
//! machine for that decision.  It deliberately does not perform I/O: a
//! production implementation must persist the state transition in the same
//! crash-safe transaction as the KeyPackage/session transition.

use std::collections::{BTreeMap, BTreeSet};

use super::codec::{Reader, Writer, nonzero_id};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::WIRE_FORMAT_VERSION_U16;

pub const PUBLIC_CARD_ENTRY_ID_BYTES: usize = 16;
pub const PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES: usize = 8;
pub const PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES: usize = 64;
pub const PUBLIC_CARD_LIFECYCLE_MAX_BYTES: usize = 4096;

const LIFECYCLE_VERSION: u16 = WIRE_FORMAT_VERSION_U16 + 1;

/// The result of the synchronous admission step.  `Reserved` is the only
/// result that permits a caller to start an object read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicCardReservation {
    Reserved,
    AlreadyBurned,
    CapacityExhausted,
}

/// Why a public-card route was retired.  `Reserved` is also used when a card
/// is rotated before an otherwise unused route is consumed.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PublicCardBurnReason {
    Reserved = 1,
    Accepted = 2,
    NotFound = 3,
    Expired = 4,
    Malformed = 5,
    AuthenticationRejected = 6,
    ConsumptionRejected = 7,
    ReadFailed = 8,
}

impl TryFrom<u8> for PublicCardBurnReason {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Reserved),
            2 => Ok(Self::Accepted),
            3 => Ok(Self::NotFound),
            4 => Ok(Self::Expired),
            5 => Ok(Self::Malformed),
            6 => Ok(Self::AuthenticationRejected),
            7 => Ok(Self::ConsumptionRejected),
            8 => Ok(Self::ReadFailed),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

/// A read-only observation of one route.  The absence of a reason means the
/// route is still available.  Observations never authorize an ingress; use
/// [`PublicCardLifecycleStore::reserve`] for that decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicCardEntryStatus {
    pub burned: bool,
    pub reason: Option<PublicCardBurnReason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EntryState {
    reason: Option<PublicCardBurnReason>,
}

/// Storage-facing contract for the one-time ingress decision.
///
/// A durable adapter must make `reserve` the linearization point and commit
/// it before returning `Reserved`.  The in-memory state machine below is a
/// reference implementation and must be wrapped by an encrypted durable
/// record/aggregate transaction in a product build.
pub trait PublicCardLifecycleStore {
    fn reserve(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardReservation>;

    fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult;

    fn mark_accepted(&mut self, entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES]) -> SecureResult;

    fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus>;

    fn active_entry_count(&self) -> usize;

    fn needs_rotation(&self, low_water_mark: usize) -> SecureResult<bool>;
}

/// Bounded lifecycle ledger for one currently published public card.
///
/// Rotation retains every old entry until the enclosing authenticated card
/// state proves that the complete retained expiry window has elapsed. The
/// standalone ledger has no clock authority and never discards history itself.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicContactCardLifecycleV1 {
    card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    generation: u64,
    pruned_generations: u64,
    entries: BTreeMap<[u8; PUBLIC_CARD_ENTRY_ID_BYTES], EntryState>,
    retired_entries: BTreeMap<[u8; PUBLIC_CARD_ENTRY_ID_BYTES], PublicCardBurnReason>,
    retired_cards: BTreeSet<[u8; PUBLIC_CARD_ENTRY_ID_BYTES]>,
}

impl core::fmt::Debug for PublicContactCardLifecycleV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicContactCardLifecycleV1")
            .field("generation", &self.generation)
            .field("entry_count", &self.entries.len())
            .field("active_entry_count", &self.active_entry_count())
            .field("retired_entry_count", &self.retired_entries.len())
            .field("retired_card_count", &self.retired_cards.len())
            .finish_non_exhaustive()
    }
}

impl PublicContactCardLifecycleV1 {
    /// Creates a fresh ledger for a published card.  Entry ids must be
    /// non-zero and unique; callers should derive them from the card's
    /// independently authenticated route material.
    pub fn new(
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        entry_ids: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
    ) -> SecureResult<Self> {
        nonzero_id(&card_id)?;
        if entry_ids.is_empty() || entry_ids.len() > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut entries = BTreeMap::new();
        for entry_id in entry_ids {
            nonzero_id(entry_id)?;
            if entries
                .insert(*entry_id, EntryState { reason: None })
                .is_some()
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
        }
        Ok(Self {
            card_id,
            generation: 1,
            pruned_generations: 0,
            entries,
            retired_entries: BTreeMap::new(),
            retired_cards: BTreeSet::new(),
        })
    }

    pub fn card_id(&self) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        self.card_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the currently published entry ids in canonical byte order.
    /// Retired ids are intentionally omitted so a caller rebuilding an
    /// ingress index cannot accidentally resurrect an old route.
    pub fn current_entry_ids(&self) -> Vec<[u8; PUBLIC_CARD_ENTRY_ID_BYTES]> {
        self.entries.keys().copied().collect()
    }

    /// Reports whether an id belongs to the current card generation. This is
    /// an observation only; callers must still use [`Self::reserve`] for the
    /// admission linearization point.
    pub fn is_current_entry(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<bool> {
        nonzero_id(&entry_id)?;
        Ok(self.entries.contains_key(&entry_id))
    }

    pub fn retired_entry_count(&self) -> usize {
        self.retired_entries.len()
    }

    pub fn retired_card_count(&self) -> usize {
        self.retired_cards.len()
    }

    pub fn active_entry_count(&self) -> usize {
        self.entries
            .values()
            .filter(|state| state.reason.is_none())
            .count()
    }

    /// Returns a bounded structural snapshot.  The caller must encrypt and
    /// authenticate these bytes before writing them to durable storage.
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(PUBLIC_CARD_LIFECYCLE_MAX_BYTES);
        writer.put_u16(LIFECYCLE_VERSION)?;
        writer.put_fixed(&self.card_id)?;
        writer.put_u64(self.generation)?;
        writer.put_u64(self.pruned_generations)?;
        writer.put_u8(self.entries.len() as u8)?;
        for (entry_id, state) in &self.entries {
            writer.put_fixed(entry_id)?;
            writer.put_u8(state.reason.map_or(0, |reason| reason as u8))?;
        }
        writer.put_u8(self.retired_entries.len() as u8)?;
        for (entry_id, reason) in &self.retired_entries {
            writer.put_fixed(entry_id)?;
            writer.put_u8(*reason as u8)?;
        }
        writer.put_u8(self.retired_cards.len() as u8)?;
        for card_id in &self.retired_cards {
            writer.put_fixed(card_id)?;
        }
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > PUBLIC_CARD_LIFECYCLE_MAX_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != LIFECYCLE_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let card_id = reader.fixed()?;
        let generation = reader.u64()?;
        let pruned_generations = reader.u64()?;
        let entry_count = reader.u8()? as usize;
        if entry_count == 0 || entry_count > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut entries = BTreeMap::new();
        let mut previous_entry = None;
        for _ in 0..entry_count {
            let entry_id = reader.fixed()?;
            let reason = decode_reason(reader.u8()?)?;
            require_strictly_increasing(previous_entry, entry_id)?;
            if entries.insert(entry_id, EntryState { reason }).is_some() {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous_entry = Some(entry_id);
        }
        let retired_count = reader.u8()? as usize;
        if retired_count > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        let mut retired_entries = BTreeMap::new();
        let mut previous_retired_entry = None;
        for _ in 0..retired_count {
            let entry_id = reader.fixed()?;
            let reason = PublicCardBurnReason::try_from(reader.u8()?)?;
            require_strictly_increasing(previous_retired_entry, entry_id)?;
            if retired_entries.insert(entry_id, reason).is_some() {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous_retired_entry = Some(entry_id);
        }
        let retired_card_count = reader.u8()? as usize;
        if retired_card_count > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        let mut retired_cards = BTreeSet::new();
        let mut previous_retired_card = None;
        for _ in 0..retired_card_count {
            let retired_card = reader.fixed()?;
            require_strictly_increasing(previous_retired_card, retired_card)?;
            if !retired_cards.insert(retired_card) {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous_retired_card = Some(retired_card);
        }
        reader.finish()?;
        let value = Self {
            card_id,
            generation,
            pruned_generations,
            entries,
            retired_entries,
            retired_cards,
        };
        value.validate_shape()?;
        Ok(value)
    }

    /// Retires the current card and publishes a fresh bounded entry set.
    /// Every old route remains rejected through the append-only history.
    pub fn rotate(
        &mut self,
        new_card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        new_entry_ids: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
    ) -> SecureResult {
        nonzero_id(&new_card_id)?;
        if new_entry_ids.is_empty() || new_entry_ids.len() > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        if self
            .retired_entries
            .len()
            .saturating_add(self.entries.len())
            > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
            || self.retired_cards.len() >= PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
        {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        if new_card_id == self.card_id || self.retired_cards.contains(&new_card_id) {
            return Err(SecureCommunicationError::Conflict);
        }
        let mut next_entries = BTreeMap::new();
        for entry_id in new_entry_ids {
            nonzero_id(entry_id)?;
            if self.entries.contains_key(entry_id)
                || self.retired_entries.contains_key(entry_id)
                || next_entries
                    .insert(*entry_id, EntryState { reason: None })
                    .is_some()
            {
                return Err(SecureCommunicationError::Conflict);
            }
        }
        let old_entries = core::mem::replace(&mut self.entries, next_entries);
        for (entry_id, state) in old_entries {
            let reason = state.reason.unwrap_or(PublicCardBurnReason::Reserved);
            self.retired_entries.insert(entry_id, reason);
        }
        self.retired_cards.insert(self.card_id);
        self.card_id = new_card_id;
        self.generation = next_generation;
        Ok(())
    }

    /// Only the enclosing card state may establish expiry. Keep the removed
    /// generation count so decoding still detects incomplete history, and the
    /// durable successor check can reject rollback after reclamation.
    pub(super) fn prune_expired_history(&mut self) -> SecureResult {
        self.pruned_generations = self
            .pruned_generations
            .checked_add(self.retired_cards.len() as u64)
            .ok_or(SecureCommunicationError::InvalidState)?;
        self.retired_entries.clear();
        self.retired_cards.clear();
        Ok(())
    }

    fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.card_id)?;
        let expected_generation = u64::try_from(self.retired_cards.len())
            .map_err(|_| SecureCommunicationError::InvalidLength)?
            .checked_add(self.pruned_generations)
            .ok_or(SecureCommunicationError::InvalidState)?
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        let retired_card_count = self.retired_cards.len();
        let maximum_retired_entries = retired_card_count
            .checked_mul(PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES)
            .ok_or(SecureCommunicationError::InvalidState)?;
        if self.generation == 0
            || self.generation != expected_generation
            || self.entries.is_empty()
            || self.entries.len() > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES
            || self.retired_entries.len() > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
            || self.retired_cards.len() > PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES
            || self.retired_cards.contains(&self.card_id)
            || self.retired_entries.len() < retired_card_count
            || self.retired_entries.len() > maximum_retired_entries
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        for entry_id in self.entries.keys() {
            nonzero_id(entry_id)?;
            if self.retired_entries.contains_key(entry_id) {
                return Err(SecureCommunicationError::NonCanonical);
            }
        }
        for entry_id in self.retired_entries.keys() {
            nonzero_id(entry_id)?;
        }
        for card_id in &self.retired_cards {
            nonzero_id(card_id)?;
        }
        Ok(())
    }

    fn status_inner(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        nonzero_id(&entry_id)?;
        if let Some(state) = self.entries.get(&entry_id) {
            return Ok(PublicCardEntryStatus {
                burned: state.reason.is_some(),
                reason: state.reason,
            });
        }
        if let Some(reason) = self.retired_entries.get(&entry_id) {
            return Ok(PublicCardEntryStatus {
                burned: true,
                reason: Some(*reason),
            });
        }
        Err(SecureCommunicationError::NotFound)
    }
}

impl PublicCardLifecycleStore for PublicContactCardLifecycleV1 {
    fn reserve(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardReservation> {
        nonzero_id(&entry_id)?;
        if !self.entries.contains_key(&entry_id) {
            return if self.retired_entries.contains_key(&entry_id) {
                Err(SecureCommunicationError::AlreadyConsumed)
            } else {
                Err(SecureCommunicationError::NotFound)
            };
        }
        if self
            .entries
            .get(&entry_id)
            .and_then(|state| state.reason)
            .is_some()
        {
            return Ok(PublicCardReservation::AlreadyBurned);
        }
        if self.active_entry_count() == 0 {
            return Ok(PublicCardReservation::CapacityExhausted);
        }
        self.entries
            .get_mut(&entry_id)
            .ok_or(SecureCommunicationError::StorageCorrupt)?
            .reason = Some(PublicCardBurnReason::Reserved);
        Ok(PublicCardReservation::Reserved)
    }

    fn burn(
        &mut self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult {
        nonzero_id(&entry_id)?;
        if let Some(state) = self.entries.get_mut(&entry_id) {
            return set_reason(&mut state.reason, reason);
        }
        if let Some(existing) = self.retired_entries.get(&entry_id) {
            return if *existing == reason {
                Ok(())
            } else {
                Err(SecureCommunicationError::Conflict)
            };
        }
        Err(SecureCommunicationError::NotFound)
    }

    fn mark_accepted(&mut self, entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES]) -> SecureResult {
        self.burn(entry_id, PublicCardBurnReason::Accepted)
    }

    fn status(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
    ) -> SecureResult<PublicCardEntryStatus> {
        self.status_inner(entry_id)
    }

    fn active_entry_count(&self) -> usize {
        self.active_entry_count()
    }

    fn needs_rotation(&self, low_water_mark: usize) -> SecureResult<bool> {
        if low_water_mark > PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(self.active_entry_count() <= low_water_mark)
    }
}

fn set_reason(
    current: &mut Option<PublicCardBurnReason>,
    replacement: PublicCardBurnReason,
) -> SecureResult {
    match *current {
        // A terminal outcome is only meaningful after `reserve` has become
        // the durable linearization point.  Allowing an unreserved entry to
        // jump directly to `Accepted` (or another terminal reason) would let
        // a provider callback bypass admission and create a state that could
        // not be reproduced by a fresh reader.
        None => Err(SecureCommunicationError::InvalidState),
        Some(existing) if existing == replacement => Ok(()),
        // Reservation is the durable linearization marker.  It may be
        // refined exactly once to the outcome observed after the provider
        // read/authentication step, but no terminal outcome may fork later.
        Some(PublicCardBurnReason::Reserved) => {
            *current = Some(replacement);
            Ok(())
        }
        Some(_) => Err(SecureCommunicationError::Conflict),
    }
}

fn decode_reason(value: u8) -> SecureResult<Option<PublicCardBurnReason>> {
    if value == 0 {
        Ok(None)
    } else {
        Ok(Some(PublicCardBurnReason::try_from(value)?))
    }
}

fn require_strictly_increasing(
    previous: Option<[u8; PUBLIC_CARD_ENTRY_ID_BYTES]>,
    current: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
) -> SecureResult {
    if previous.is_some_and(|value| current <= value) {
        return Err(SecureCommunicationError::NonCanonical);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u8) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
        [value; PUBLIC_CARD_ENTRY_ID_BYTES]
    }

    fn encoded_lifecycle(
        generation: u64,
        entries: &[([u8; PUBLIC_CARD_ENTRY_ID_BYTES], u8)],
        retired_entries: &[([u8; PUBLIC_CARD_ENTRY_ID_BYTES], u8)],
        retired_cards: &[[u8; PUBLIC_CARD_ENTRY_ID_BYTES]],
    ) -> Vec<u8> {
        let mut writer = Writer::new(PUBLIC_CARD_LIFECYCLE_MAX_BYTES);
        writer.put_u16(LIFECYCLE_VERSION).unwrap();
        writer.put_fixed(&id(1)).unwrap();
        writer.put_u64(generation).unwrap();
        writer.put_u64(0).unwrap();
        writer.put_u8(entries.len() as u8).unwrap();
        for (entry_id, reason) in entries {
            writer.put_fixed(entry_id).unwrap();
            writer.put_u8(*reason).unwrap();
        }
        writer.put_u8(retired_entries.len() as u8).unwrap();
        for (entry_id, reason) in retired_entries {
            writer.put_fixed(entry_id).unwrap();
            writer.put_u8(*reason).unwrap();
        }
        writer.put_u8(retired_cards.len() as u8).unwrap();
        for card_id in retired_cards {
            writer.put_fixed(card_id).unwrap();
        }
        writer.finish()
    }

    #[test]
    fn reservation_is_one_time_and_capacity_is_explicit() {
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(2), id(3)]).unwrap();
        assert_eq!(ledger.active_entry_count(), 2);
        assert_eq!(
            ledger.reserve(id(2)).unwrap(),
            PublicCardReservation::Reserved
        );
        assert_eq!(
            ledger.reserve(id(2)).unwrap(),
            PublicCardReservation::AlreadyBurned
        );
        ledger
            .burn(id(2), PublicCardBurnReason::ReadFailed)
            .unwrap();
        assert_eq!(
            ledger.burn(id(2), PublicCardBurnReason::Reserved),
            Err(SecureCommunicationError::Conflict)
        );
        ledger.reserve(id(3)).unwrap();
        assert_eq!(ledger.active_entry_count(), 0);
        assert!(matches!(
            ledger.reserve(id(3)),
            Ok(PublicCardReservation::AlreadyBurned)
        ));
        assert_eq!(
            ledger.status(id(2)).unwrap().reason,
            Some(PublicCardBurnReason::ReadFailed)
        );
    }

    #[test]
    fn unknown_and_zero_entries_fail_closed() {
        assert_eq!(
            PublicContactCardLifecycleV1::new([0; 16], &[id(1)]),
            Err(SecureCommunicationError::InvalidParameter)
        );
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(2)]).unwrap();
        assert_eq!(
            ledger.reserve(id(9)),
            Err(SecureCommunicationError::NotFound)
        );
        assert_eq!(
            ledger.reserve([0; 16]),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn terminal_reason_is_idempotent_but_cannot_fork() {
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(2)]).unwrap();
        assert_eq!(
            ledger.mark_accepted(id(2)),
            Err(SecureCommunicationError::InvalidState)
        );
        assert_eq!(
            ledger.burn(id(2), PublicCardBurnReason::AuthenticationRejected),
            Err(SecureCommunicationError::InvalidState)
        );
        ledger.reserve(id(2)).unwrap();
        ledger
            .burn(id(2), PublicCardBurnReason::AuthenticationRejected)
            .unwrap();
        ledger
            .burn(id(2), PublicCardBurnReason::AuthenticationRejected)
            .unwrap();
        assert_eq!(
            ledger.mark_accepted(id(2)),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn rotation_retires_old_routes_and_rejects_reuse() {
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(2), id(3)]).unwrap();
        ledger.reserve(id(2)).unwrap();
        ledger.burn(id(2), PublicCardBurnReason::Accepted).unwrap();
        assert!(ledger.needs_rotation(1).unwrap());
        ledger.rotate(id(4), &[id(5), id(6)]).unwrap();
        assert_eq!(ledger.generation(), 2);
        assert_eq!(ledger.retired_entry_count(), 2);
        assert_eq!(ledger.retired_card_count(), 1);
        assert_eq!(
            ledger.reserve(id(2)),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            ledger.rotate(id(7), &[id(3)]),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(
            ledger.reserve(id(5)).unwrap(),
            PublicCardReservation::Reserved
        );
    }

    #[test]
    fn rotation_failure_does_not_partially_publish() {
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(2)]).unwrap();
        let before = ledger.encode().unwrap();
        assert_eq!(
            ledger.rotate(id(3), &[id(2)]),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(ledger.encode().unwrap(), before);
    }

    #[test]
    fn encoding_is_canonical_and_round_trips() {
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(3), id(2)]).unwrap();
        ledger.reserve(id(2)).unwrap();
        ledger.burn(id(2), PublicCardBurnReason::Expired).unwrap();
        ledger.rotate(id(4), &[id(5)]).unwrap();
        let encoded = ledger.encode().unwrap();
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&encoded).unwrap(),
            ledger
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&trailing),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn decoder_rejects_noncanonical_collection_order() {
        let unsorted_entries = encoded_lifecycle(1, &[(id(3), 0), (id(2), 0)], &[], &[]);
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&unsorted_entries),
            Err(SecureCommunicationError::NonCanonical)
        );

        let unsorted_retired = encoded_lifecycle(
            2,
            &[(id(8), 0)],
            &[
                (id(4), PublicCardBurnReason::Expired as u8),
                (id(3), PublicCardBurnReason::Reserved as u8),
            ],
            &[id(2)],
        );
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&unsorted_retired),
            Err(SecureCommunicationError::NonCanonical)
        );

        let unsorted_cards = encoded_lifecycle(
            3,
            &[(id(8), 0)],
            &[
                (id(4), PublicCardBurnReason::Expired as u8),
                (id(5), PublicCardBurnReason::Reserved as u8),
            ],
            &[id(3), id(2)],
        );
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&unsorted_cards),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn decoder_binds_generation_to_complete_retirement_history() {
        let missing_history = encoded_lifecycle(2, &[(id(2), 0)], &[], &[]);
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&missing_history),
            Err(SecureCommunicationError::InvalidParameter)
        );

        let overlapping_entry = encoded_lifecycle(
            2,
            &[(id(2), 0)],
            &[(id(2), PublicCardBurnReason::Reserved as u8)],
            &[id(3)],
        );
        assert_eq!(
            PublicContactCardLifecycleV1::decode(&overlapping_entry),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn rotation_history_has_a_hard_bound() {
        let mut ledger = PublicContactCardLifecycleV1::new(id(1), &[id(2)]).unwrap();
        for generation in 0..PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES {
            let card = (generation as u8).wrapping_add(3).max(1);
            let entry = (generation as u8).wrapping_add(20).max(1);
            ledger.rotate(id(card), &[id(entry)]).unwrap();
        }
        assert_eq!(
            ledger.rotate(id(250), &[id(251)]),
            Err(SecureCommunicationError::CapacityExceeded)
        );
    }
}
