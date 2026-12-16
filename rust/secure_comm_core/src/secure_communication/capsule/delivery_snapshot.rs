//! Bounded persistence format and two-phase send capability for one delivery ratchet.

use std::collections::{BTreeMap, HashSet};

use zeroize::Zeroizing;

use super::{
    CHAIN_BINDING_BYTES, DeliveryBinding, DeliveryCapsule, DeliveryChain, DeliveryDirection,
    IndexedStep, ObjectKind, ReceiveWindow, StagedDeliveryOpen, StepKeys, derive_step, route_tag,
};
use crate::secure_communication::codec::{Reader, nonzero_id};
use crate::secure_communication::crypto::constant_time_equal;
use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::limits::{
    CONVERSATION_GENERATION_BYTES, FORWARD_WINDOW, LATE_WINDOW, OBJECT_ID_BYTES, ROUTE_TAG_BYTES,
    SECRET_BYTES,
};
use crate::secure_communication::session_state::MlsSessionSnapshot;

const SNAPSHOT_MAGIC: [u8; 8] = *b"CVTDCS01";
const SNAPSHOT_VERSION: u16 = 1;
const SNAPSHOT_HEADER_BYTES: usize = 8 + 2 + 1 + 1 + 16 + 16 + 8 + 8 + 32 + 2;
const SNAPSHOT_LATE_ENTRY_BYTES: usize = 8 + ROUTE_TAG_BYTES + SECRET_BYTES;

pub const MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES: usize =
    SNAPSHOT_HEADER_BYTES + LATE_WINDOW as usize * SNAPSHOT_LATE_ENTRY_BYTES;

impl TryFrom<u8> for DeliveryDirection {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::LowerCertificateToHigher),
            1 => Ok(Self::HigherCertificateToLower),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryChainMode {
    Sending = 1,
    Receiving = 2,
}

impl TryFrom<u8> for DeliveryChainMode {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Sending),
            2 => Ok(Self::Receiving),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

impl DeliveryBinding {
    pub(crate) fn validate(&self) -> SecureResult {
        if self.chain_instance_id.iter().all(|byte| *byte == 0)
            || self.conversation_generation.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    pub(crate) fn conversation_generation(&self) -> [u8; CONVERSATION_GENERATION_BYTES] {
        self.conversation_generation
    }

    pub(crate) fn chain_instance_id(&self) -> [u8; CHAIN_BINDING_BYTES] {
        self.chain_instance_id
    }

    pub(crate) fn direction(&self) -> DeliveryDirection {
        self.direction
    }

    pub(crate) fn mode(&self) -> DeliveryChainMode {
        self.mode
    }
}

/// Opaque secret-bearing persistence record. Its allocation is wiped on drop.
pub struct DeliveryChainSnapshot {
    encoded: Zeroizing<Vec<u8>>,
    conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
    mode: DeliveryChainMode,
    direction: DeliveryDirection,
    counter: u64,
    revision: u64,
    late_count: usize,
}

impl DeliveryChainSnapshot {
    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        Self::decode_owned(Zeroizing::new(bytes.to_vec()))
    }

    pub fn decode_owned(encoded: Zeroizing<Vec<u8>>) -> SecureResult<Self> {
        let parsed = parse_snapshot(&encoded)?;
        Ok(Self {
            encoded,
            conversation_generation: parsed.conversation_generation,
            mode: parsed.mode,
            direction: parsed.direction,
            counter: parsed.counter,
            revision: parsed.revision,
            late_count: parsed.late.len(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.encoded
    }

    pub fn conversation_generation(&self) -> [u8; CONVERSATION_GENERATION_BYTES] {
        self.conversation_generation
    }

    pub fn mode(&self) -> DeliveryChainMode {
        self.mode
    }

    pub fn direction(&self) -> DeliveryDirection {
        self.direction
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_initial(&self) -> bool {
        self.counter == 0 && self.revision == 0 && self.late_count == 0
    }

    pub fn validate_session_binding(&self, session: &MlsSessionSnapshot) -> SecureResult {
        if self.conversation_generation != session.conversation_generation() {
            return Err(SecureCommunicationError::Conflict);
        }
        let direction = match self.mode {
            DeliveryChainMode::Sending => DeliveryDirection::for_sender(
                &session.local_certificate_hash(),
                &session.peer_certificate_hash(),
            )?,
            DeliveryChainMode::Receiving => DeliveryDirection::for_sender(
                &session.peer_certificate_hash(),
                &session.local_certificate_hash(),
            )?,
        };
        if direction != self.direction {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    /// Accepts an exact retry or one ratchet mutation reachable from `self`.
    pub fn validate_successor(&self, candidate: &Self) -> SecureResult {
        if self.encoded.len() == candidate.encoded.len()
            && constant_time_equal(&self.encoded, &candidate.encoded)
        {
            return Ok(());
        }
        let current = parse_snapshot(&self.encoded)?;
        let candidate = parse_snapshot(&candidate.encoded)?;
        validate_successor_state(&current, &candidate)
    }
}

impl core::fmt::Debug for DeliveryChainSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeliveryChainSnapshot")
            .field("mode", &self.mode)
            .field("direction", &self.direction)
            .field("counter", &self.counter)
            .field("revision", &self.revision)
            .field("late_count", &self.late_count)
            .finish_non_exhaustive()
    }
}

/// A sender mutation held privately until the exact capsule is durably queued.
pub struct StagedDeliverySeal {
    binding: DeliveryBinding,
    base_revision: u64,
    next_chain: DeliveryChain,
    capsule: DeliveryCapsule,
}

impl StagedDeliverySeal {
    pub fn capsule(&self) -> &DeliveryCapsule {
        &self.capsule
    }

    pub fn sequence(&self) -> u64 {
        self.capsule.counter
    }

    pub fn snapshot(&self) -> SecureResult<DeliveryChainSnapshot> {
        self.next_chain.snapshot()
    }
}

impl core::fmt::Debug for StagedDeliverySeal {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StagedDeliverySeal")
            .field("base_revision", &self.base_revision)
            .field("capsule", &self.capsule)
            .finish_non_exhaustive()
    }
}

impl StagedDeliveryOpen {
    pub fn snapshot(&self) -> SecureResult<DeliveryChainSnapshot> {
        self.next_chain.snapshot()
    }

    pub fn sequence(&self) -> u64 {
        self.receipt.opened().counter
    }
}

impl DeliveryChain {
    pub fn mode(&self) -> DeliveryChainMode {
        self.mode
    }

    pub fn snapshot(&self) -> SecureResult<DeliveryChainSnapshot> {
        let parsed = snapshot_state(self);
        DeliveryChainSnapshot::decode_owned(encode_snapshot(&parsed)?)
    }

    pub fn from_snapshot(snapshot: DeliveryChainSnapshot) -> SecureResult<Self> {
        restore_chain(parse_snapshot(snapshot.as_bytes())?)
    }

    pub fn stage_seal(
        &self,
        object_kind: ObjectKind,
        object_id: [u8; OBJECT_ID_BYTES],
        created_slot: u64,
        expires_slot: u64,
        payload: &[u8],
    ) -> SecureResult<StagedDeliverySeal> {
        let mut next_chain = self.transaction_copy();
        let capsule =
            next_chain.seal(object_kind, object_id, created_slot, expires_slot, payload)?;
        Ok(StagedDeliverySeal {
            binding: self.binding(),
            base_revision: self.revision,
            next_chain,
            capsule,
        })
    }

    pub fn commit_seal(&mut self, staged: StagedDeliverySeal) -> SecureResult<DeliveryCapsule> {
        if staged.base_revision != self.revision
            || staged.binding != self.binding()
            || staged.next_chain.binding() != self.binding()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let StagedDeliverySeal {
            next_chain,
            capsule,
            ..
        } = staged;
        *self = next_chain;
        Ok(capsule)
    }
}

#[derive(Clone)]
struct LateSnapshotEntry {
    counter: u64,
    route_tag: [u8; ROUTE_TAG_BYTES],
    capsule_material: Zeroizing<[u8; SECRET_BYTES]>,
}

struct ParsedSnapshot {
    mode: DeliveryChainMode,
    direction: DeliveryDirection,
    conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
    chain_instance_id: [u8; CHAIN_BINDING_BYTES],
    counter: u64,
    revision: u64,
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    late: Vec<LateSnapshotEntry>,
}

fn snapshot_state(chain: &DeliveryChain) -> ParsedSnapshot {
    let late = chain
        .receive_window
        .as_ref()
        .map(|window| {
            window
                .by_counter
                .range(..chain.counter)
                .map(|(counter, step)| LateSnapshotEntry {
                    counter: *counter,
                    route_tag: step.route_tag,
                    capsule_material: step.capsule_material.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    ParsedSnapshot {
        mode: chain.mode,
        direction: chain.direction,
        conversation_generation: chain.conversation_generation,
        chain_instance_id: chain.chain_instance_id,
        counter: chain.counter,
        revision: chain.revision,
        secret: chain.secret.clone(),
        late,
    }
}

fn encode_snapshot(snapshot: &ParsedSnapshot) -> SecureResult<Zeroizing<Vec<u8>>> {
    validate_snapshot_shape(snapshot)?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        SNAPSHOT_HEADER_BYTES + snapshot.late.len() * SNAPSHOT_LATE_ENTRY_BYTES,
    ));
    encoded.extend_from_slice(&SNAPSHOT_MAGIC);
    encoded.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    encoded.push(snapshot.mode as u8);
    encoded.push(snapshot.direction as u8);
    encoded.extend_from_slice(&snapshot.conversation_generation);
    encoded.extend_from_slice(&snapshot.chain_instance_id);
    encoded.extend_from_slice(&snapshot.counter.to_be_bytes());
    encoded.extend_from_slice(&snapshot.revision.to_be_bytes());
    encoded.extend_from_slice(snapshot.secret.as_ref());
    encoded.extend_from_slice(&(snapshot.late.len() as u16).to_be_bytes());
    for entry in &snapshot.late {
        encoded.extend_from_slice(&entry.counter.to_be_bytes());
        encoded.extend_from_slice(&entry.route_tag);
        encoded.extend_from_slice(entry.capsule_material.as_ref());
    }
    Ok(encoded)
}

fn parse_snapshot(bytes: &[u8]) -> SecureResult<ParsedSnapshot> {
    if bytes.len() < SNAPSHOT_HEADER_BYTES || bytes.len() > MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut reader = Reader::new(bytes);
    if reader.fixed::<8>()? != SNAPSHOT_MAGIC {
        return Err(SecureCommunicationError::NonCanonical);
    }
    if reader.u16()? != SNAPSHOT_VERSION {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    let mode = DeliveryChainMode::try_from(reader.u8()?)?;
    let direction = DeliveryDirection::try_from(reader.u8()?)?;
    let conversation_generation = reader.fixed()?;
    let chain_instance_id = reader.fixed()?;
    let counter = reader.u64()?;
    let revision = reader.u64()?;
    let secret = reader.secret_fixed()?;
    let late_count = reader.u16()? as usize;
    if late_count > LATE_WINDOW as usize {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut late = Vec::with_capacity(late_count);
    for _ in 0..late_count {
        late.push(LateSnapshotEntry {
            counter: reader.u64()?,
            route_tag: reader.fixed()?,
            capsule_material: reader.secret_fixed()?,
        });
    }
    reader.finish()?;
    let snapshot = ParsedSnapshot {
        mode,
        direction,
        conversation_generation,
        chain_instance_id,
        counter,
        revision,
        secret,
        late,
    };
    validate_snapshot_shape(&snapshot)?;
    Ok(snapshot)
}

fn validate_snapshot_shape(snapshot: &ParsedSnapshot) -> SecureResult {
    nonzero_id(&snapshot.conversation_generation)?;
    nonzero_id(&snapshot.chain_instance_id)?;
    require_nonzero(snapshot.secret.as_ref())?;
    match snapshot.mode {
        DeliveryChainMode::Sending
            if snapshot.counter != snapshot.revision || !snapshot.late.is_empty() =>
        {
            return Err(SecureCommunicationError::Conflict);
        }
        DeliveryChainMode::Receiving if snapshot.revision > snapshot.counter => {
            return Err(SecureCommunicationError::Conflict);
        }
        _ => {}
    }
    let floor = snapshot.counter.saturating_sub(LATE_WINDOW);
    let mut previous = None;
    let mut routes = HashSet::with_capacity(snapshot.late.len());
    for entry in &snapshot.late {
        if entry.counter < floor
            || entry.counter >= snapshot.counter
            || previous.is_some_and(|value| value >= entry.counter)
            || !routes.insert(entry.route_tag)
        {
            return Err(SecureCommunicationError::NonCanonical);
        }
        require_nonzero(&entry.route_tag)?;
        require_nonzero(entry.capsule_material.as_ref())?;
        previous = Some(entry.counter);
    }
    Ok(())
}

fn restore_chain(snapshot: ParsedSnapshot) -> SecureResult<DeliveryChain> {
    let receive_window =
        if snapshot.mode == DeliveryChainMode::Receiving && !snapshot.late.is_empty() {
            let mut window = ReceiveWindow::build_forward(
                &snapshot.secret,
                &snapshot.conversation_generation,
                snapshot.direction,
                snapshot.counter,
            )?;
            for entry in snapshot.late {
                window.insert(
                    entry.counter,
                    IndexedStep {
                        route_tag: entry.route_tag,
                        capsule_material: entry.capsule_material,
                        next_secret: None,
                    },
                )?;
            }
            Some(window)
        } else {
            None
        };
    Ok(DeliveryChain {
        secret: snapshot.secret,
        conversation_generation: snapshot.conversation_generation,
        direction: snapshot.direction,
        mode: snapshot.mode,
        chain_instance_id: snapshot.chain_instance_id,
        counter: snapshot.counter,
        receive_window,
        revision: snapshot.revision,
    })
}

fn validate_successor_state(current: &ParsedSnapshot, candidate: &ParsedSnapshot) -> SecureResult {
    if current.mode != candidate.mode
        || current.direction != candidate.direction
        || current.conversation_generation != candidate.conversation_generation
        || current.chain_instance_id != candidate.chain_instance_id
    {
        return Err(SecureCommunicationError::Conflict);
    }
    if candidate.counter < current.counter || candidate.revision < current.revision {
        return Err(SecureCommunicationError::RollbackDetected);
    }
    if current.revision.checked_add(1) != Some(candidate.revision) {
        return Err(SecureCommunicationError::Conflict);
    }
    match current.mode {
        DeliveryChainMode::Sending => validate_sending_successor(current, candidate),
        DeliveryChainMode::Receiving => validate_receiving_successor(current, candidate),
    }
}

fn validate_sending_successor(
    current: &ParsedSnapshot,
    candidate: &ParsedSnapshot,
) -> SecureResult {
    if current.counter.checked_add(1) != Some(candidate.counter) {
        return Err(SecureCommunicationError::Conflict);
    }
    let step = derive_step(
        &current.secret,
        &current.conversation_generation,
        current.direction,
        current.counter,
    )?;
    require_equal(step.next_secret.as_ref(), candidate.secret.as_ref())
}

fn validate_receiving_successor(
    current: &ParsedSnapshot,
    candidate: &ParsedSnapshot,
) -> SecureResult {
    if candidate.counter == current.counter {
        require_equal(current.secret.as_ref(), candidate.secret.as_ref())?;
        return validate_one_late_removal(&current.late, &candidate.late);
    }
    let advance = candidate
        .counter
        .checked_sub(current.counter)
        .ok_or(SecureCommunicationError::RollbackDetected)?;
    if advance > FORWARD_WINDOW + 1 {
        return Err(SecureCommunicationError::OutOfWindow);
    }
    let (expected_secret, expected_late) = expected_forward_receive(current, candidate.counter)?;
    require_equal(expected_secret.as_ref(), candidate.secret.as_ref())?;
    require_late_equal(&expected_late, &candidate.late)
}

fn expected_forward_receive(
    current: &ParsedSnapshot,
    next_counter: u64,
) -> SecureResult<(Zeroizing<[u8; SECRET_BYTES]>, Vec<LateSnapshotEntry>)> {
    let consumed = next_counter
        .checked_sub(1)
        .ok_or(SecureCommunicationError::RollbackDetected)?;
    let floor = next_counter.saturating_sub(LATE_WINDOW);
    let mut late = BTreeMap::new();
    for entry in current.late.iter().filter(|entry| entry.counter >= floor) {
        late.insert(entry.counter, entry.clone());
    }
    let mut secret = current.secret.clone();
    for counter in current.counter..=consumed {
        let step = derive_step(
            &secret,
            &current.conversation_generation,
            current.direction,
            counter,
        )?;
        if counter != consumed && counter >= floor {
            late.insert(counter, late_from_step(counter, &step));
        }
        secret = step.next_secret;
    }
    Ok((secret, late.into_values().collect()))
}

fn late_from_step(counter: u64, step: &StepKeys) -> LateSnapshotEntry {
    LateSnapshotEntry {
        counter,
        route_tag: route_tag(&step.tag_key),
        capsule_material: step.capsule_material.clone(),
    }
}

fn validate_one_late_removal(
    current: &[LateSnapshotEntry],
    candidate: &[LateSnapshotEntry],
) -> SecureResult {
    if current.len() != candidate.len() + 1 {
        return Err(SecureCommunicationError::Conflict);
    }
    let mut skipped = false;
    let mut candidate_index = 0;
    for entry in current {
        if candidate_index < candidate.len() && late_entry_equal(entry, &candidate[candidate_index])
        {
            candidate_index += 1;
        } else if skipped {
            return Err(SecureCommunicationError::Conflict);
        } else {
            skipped = true;
        }
    }
    if skipped && candidate_index == candidate.len() {
        Ok(())
    } else {
        Err(SecureCommunicationError::Conflict)
    }
}

fn require_late_equal(
    expected: &[LateSnapshotEntry],
    actual: &[LateSnapshotEntry],
) -> SecureResult {
    if expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual)
            .all(|(left, right)| late_entry_equal(left, right))
    {
        Ok(())
    } else {
        Err(SecureCommunicationError::Conflict)
    }
}

fn late_entry_equal(left: &LateSnapshotEntry, right: &LateSnapshotEntry) -> bool {
    left.counter == right.counter
        && constant_time_equal(&left.route_tag, &right.route_tag)
        && constant_time_equal(
            left.capsule_material.as_ref(),
            right.capsule_material.as_ref(),
        )
}

fn require_equal(left: &[u8], right: &[u8]) -> SecureResult {
    if constant_time_equal(left, right) {
        Ok(())
    } else {
        Err(SecureCommunicationError::Conflict)
    }
}

fn require_nonzero(value: &[u8]) -> SecureResult {
    if value.iter().all(|byte| *byte == 0) {
        Err(SecureCommunicationError::InvalidParameter)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn initial_snapshot_encoding_is_stable_and_secret_bearing_bytes_are_bounded() {
        let chain = DeliveryChain {
            secret: Zeroizing::new([0x11; SECRET_BYTES]),
            conversation_generation: [0x22; CONVERSATION_GENERATION_BYTES],
            direction: DeliveryDirection::HigherCertificateToLower,
            mode: DeliveryChainMode::Sending,
            chain_instance_id: [0x33; CHAIN_BINDING_BYTES],
            counter: 7,
            receive_window: None,
            revision: 7,
        };
        let snapshot = chain.snapshot().unwrap();
        assert_eq!(
            snapshot.as_bytes(),
            &hex!(
                "4356544443533031 0001 01 01
                 22222222222222222222222222222222
                 33333333333333333333333333333333
                 0000000000000007 0000000000000007
                 1111111111111111111111111111111111111111111111111111111111111111
                 0000"
            )
        );
        assert!(snapshot.as_bytes().len() <= MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES);
    }

    #[test]
    fn staged_send_is_published_once_and_rejects_secret_substitution() {
        let mut chain = DeliveryChain::for_sending([1; 32], [2; 16], [3; 32], [4; 32]).unwrap();
        let initial = chain.snapshot().unwrap();
        let staged = chain
            .stage_seal(ObjectKind::MlsMessage, [5; 16], 1, 10, b"private")
            .unwrap();
        let candidate = staged.snapshot().unwrap();
        initial.validate_successor(&candidate).unwrap();
        assert_eq!(chain.counter(), 0);

        let mut substituted = candidate.as_bytes().to_vec();
        substituted[60] ^= 1;
        let substituted = DeliveryChainSnapshot::decode(&substituted).unwrap();
        assert_eq!(
            initial.validate_successor(&substituted),
            Err(SecureCommunicationError::Conflict)
        );

        let capsule = chain.commit_seal(staged).unwrap();
        assert_eq!(chain.counter(), 1);
        assert!(!capsule.bytes().is_empty());
    }

    #[test]
    fn receive_snapshot_preserves_only_unconsumed_late_keys() {
        let secret = [11; 32];
        let generation = [12; 16];
        let mut sender =
            DeliveryChain::for_sending(secret, generation, [13; 32], [14; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving(secret, generation, [14; 32], [13; 32]).unwrap();
        let first = sender
            .seal(ObjectKind::Ack, [21; 16], 1, 10, b"first")
            .unwrap();
        let second = sender
            .seal(ObjectKind::Ack, [22; 16], 1, 10, b"second")
            .unwrap();
        let third = sender
            .seal(ObjectKind::Ack, [23; 16], 1, 10, b"third")
            .unwrap();

        let initial = receiver.snapshot().unwrap();
        let staged = receiver
            .stage_open(&DeliveryCapsule::parse(third.bytes()).unwrap())
            .unwrap();
        let advanced = staged.snapshot().unwrap();
        initial.validate_successor(&advanced).unwrap();
        receiver.commit_open(staged).unwrap();
        receiver
            .open(&DeliveryCapsule::parse(first.bytes()).unwrap())
            .unwrap();

        let snapshot = receiver.snapshot().unwrap();
        let mut restored = DeliveryChain::from_snapshot(snapshot).unwrap();
        assert_eq!(restored.counter(), 3);
        assert_eq!(
            restored.open(&DeliveryCapsule::parse(first.bytes()).unwrap()),
            Err(SecureCommunicationError::OutOfWindow)
        );
        assert_eq!(
            restored
                .open(&DeliveryCapsule::parse(second.bytes()).unwrap())
                .unwrap()
                .payload
                .as_slice(),
            b"second"
        );
    }

    #[test]
    fn sending_and_receiving_capabilities_cannot_be_cross_used() {
        let mut sender =
            DeliveryChain::for_sending([31; 32], [32; 16], [33; 32], [34; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([31; 32], [32; 16], [34; 32], [33; 32]).unwrap();
        let capsule = sender
            .seal(ObjectKind::Ack, [35; 16], 1, 10, b"directional")
            .unwrap();
        assert!(matches!(
            sender.stage_open(&DeliveryCapsule::parse(capsule.bytes()).unwrap()),
            Err(SecureCommunicationError::InvalidState)
        ));
        assert_eq!(
            receiver.seal(ObjectKind::Ack, [36; 16], 1, 10, b"forbidden"),
            Err(SecureCommunicationError::InvalidState)
        );
    }
}
