use std::collections::{BTreeMap, HashSet};

#[cfg(test)]
use super::capsule::OpenedCapsule;
use super::capsule::{
    AuthenticatedCapsuleReceipt, BootstrapMaterial, DeliveryBinding, DeliveryCapsule, ObjectKind,
};
use super::codec::nonzero_id;
use super::crypto::{constant_time_equal, sha256};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{KEY_PACKAGE_REF_BYTES, MAX_CAPSULE_BYTES, OBJECT_ID_BYTES};

mod transaction_support;

const MAX_DEFAULT_OUTBOX: usize = 256;
const MAX_OUTBOX_BYTES: usize = 64 * 1024 * 1024;
const MAX_ACKNOWLEDGED_OUTBOX: usize = 2048;
const MAX_RECEIVED_DEDUP: usize = 2048;
const MAX_CONSUMED_INVITATIONS: usize = 4096;
const MAX_CONSUMED_KEY_PACKAGES: usize = 4096;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxStatus {
    Queued = 1,
    TransportAccepted = 2,
}

/// Exact binding for an outbox lifecycle transition. A bare object id is not
/// sufficient: callers must prove they are referring to the bytes that were
/// actually admitted to this outbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboxReceipt {
    object_id: [u8; OBJECT_ID_BYTES],
    capsule_digest: [u8; 32],
}

impl OutboxReceipt {
    pub fn new(object_id: [u8; OBJECT_ID_BYTES], capsule_digest: [u8; 32]) -> SecureResult<Self> {
        let receipt = Self {
            object_id,
            capsule_digest,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    pub fn object_id(&self) -> [u8; OBJECT_ID_BYTES] {
        self.object_id
    }

    pub fn capsule_digest(&self) -> [u8; 32] {
        self.capsule_digest
    }

    fn validate(&self) -> SecureResult {
        nonzero_id(&self.object_id)?;
        if self.capsule_digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn from_capsule(capsule: &DeliveryCapsule) -> SecureResult<Self> {
        let object_id = capsule
            .object_id_hint()
            .ok_or(SecureCommunicationError::AuthenticationFailed)?;
        Self::new(object_id, sha256(capsule.bytes()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveDisposition {
    Accepted,
    Duplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayScope {
    pub conversation_generation: [u8; 16],
    pub epoch: u64,
    binding: Option<DeliveryBinding>,
}

impl ReplayScope {
    pub fn new(conversation_generation: [u8; 16], epoch: u64) -> SecureResult<Self> {
        let scope = Self {
            conversation_generation,
            epoch,
            binding: None,
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Validates the invariant that identifies one replay namespace.  The
    /// fields remain public for the experimental API, so every store entry
    /// point must repeat this check instead of trusting construction history.
    pub fn validate(&self) -> SecureResult {
        nonzero_id(&self.conversation_generation)?;
        if let Some(binding) = self.binding {
            binding.validate()?;
            if binding.conversation_generation() != self.conversation_generation {
                return Err(SecureCommunicationError::Conflict);
            }
        }
        Ok(())
    }

    pub(crate) fn for_binding(binding: DeliveryBinding, epoch: u64) -> SecureResult<Self> {
        binding.validate()?;
        if binding.mode() != super::capsule::DeliveryChainMode::Receiving {
            return Err(SecureCommunicationError::InvalidState);
        }
        Self {
            conversation_generation: binding.conversation_generation(),
            epoch,
            binding: Some(binding),
        }
        .validate()
        .map(|()| Self {
            conversation_generation: binding.conversation_generation(),
            epoch,
            binding: Some(binding),
        })
    }

    pub(crate) fn binding(&self) -> SecureResult<DeliveryBinding> {
        self.validate()?;
        self.binding
            .ok_or(SecureCommunicationError::InvalidParameter)
    }
}

#[derive(Clone)]
struct ReplayWindow {
    binding: DeliveryBinding,
    conversation_generation: [u8; 16],
    current_epoch: u64,
    received_by_epoch: BTreeMap<u64, BTreeMap<[u8; OBJECT_ID_BYTES], [u8; 32]>>,
}

#[derive(Clone)]
struct StoreState {
    outbox: BTreeMap<[u8; OBJECT_ID_BYTES], OutboxRecordSnapshot>,
    outbox_bytes: usize,
    acknowledged_outbox: BTreeMap<[u8; OBJECT_ID_BYTES], [u8; 32]>,
    replay_window: Option<ReplayWindow>,
    consumed_invitations: HashSet<[u8; 16]>,
    key_packages: BTreeMap<[u8; KEY_PACKAGE_REF_BYTES], KeyPackageStatus>,
    generation: u64,
}

#[derive(Clone, Copy)]
enum KeyPackageStatus {
    Available,
    Consumed,
}

#[derive(Clone)]
struct OutboxRecordSnapshot {
    capsule: Vec<u8>,
    status: OutboxStatus,
}

/// A memory-only transactional oracle for Phase 1. It intentionally stores
/// opaque capsule bytes and replay hashes, never decrypted application text.
#[derive(Clone)]
pub struct MemoryDeliveryStore {
    state: StoreState,
    max_outbox: usize,
}

impl MemoryDeliveryStore {
    pub fn new(max_outbox: usize) -> SecureResult<Self> {
        if max_outbox == 0 || max_outbox > 256 {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self {
            state: StoreState {
                outbox: BTreeMap::new(),
                outbox_bytes: 0,
                acknowledged_outbox: BTreeMap::new(),
                replay_window: None,
                consumed_invitations: HashSet::new(),
                key_packages: BTreeMap::new(),
                generation: 0,
            },
            max_outbox,
        })
    }

    pub fn with_default_limits() -> Self {
        Self::new(MAX_DEFAULT_OUTBOX).expect("static store limit is valid")
    }

    pub fn generation(&self) -> u64 {
        self.state.generation
    }

    pub fn outbox_len(&self) -> usize {
        self.state.outbox.len()
    }

    pub fn enqueue_exact(
        &mut self,
        object_id: [u8; OBJECT_ID_BYTES],
        capsule: &DeliveryCapsule,
    ) -> SecureResult {
        nonzero_id(&object_id)?;
        if capsule.object_id_hint() != Some(object_id) {
            return Err(SecureCommunicationError::Conflict);
        }
        let bytes = capsule.bytes();
        if bytes.len() > MAX_CAPSULE_BYTES || bytes.is_empty() {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let max_outbox = self.max_outbox;
        self.run_atomic(|state| enqueue_exact_in_state(state, max_outbox, object_id, bytes))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_pairing_and_enqueue_bootstrap(
        &mut self,
        material: BootstrapMaterial,
        invitation_id: [u8; 16],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
        object_kind: ObjectKind,
        object_id: [u8; OBJECT_ID_BYTES],
        created_slot: u64,
        expires_slot: u64,
        payload: &[u8],
    ) -> SecureResult<DeliveryCapsule> {
        nonzero_id(&invitation_id)?;
        nonzero_id(&key_package_ref)?;
        nonzero_id(&object_id)?;
        material.ensure_binding(&invitation_id, &key_package_ref)?;
        let mut candidate = self.state.clone();
        consume_invitation_in_state(&mut candidate, invitation_id)?;
        consume_key_package_in_state(&mut candidate, key_package_ref)?;
        let capsule = material.seal(object_kind, object_id, created_slot, expires_slot, payload)?;
        enqueue_exact_in_state(&mut candidate, self.max_outbox, object_id, capsule.bytes())?;
        self.state = candidate;
        Ok(capsule)
    }

    pub fn outbox_bytes(&self, object_id: &[u8; OBJECT_ID_BYTES]) -> SecureResult<Vec<u8>> {
        nonzero_id(object_id)?;
        self.state
            .outbox
            .get(object_id)
            .map(|record| record.capsule.clone())
            .ok_or(SecureCommunicationError::NotFound)
    }

    pub fn mark_transport_accepted(&mut self, receipt: OutboxReceipt) -> SecureResult {
        receipt.validate()?;
        let object_id = receipt.object_id();
        let capsule_digest = receipt.capsule_digest();
        self.run_atomic(|state| {
            let record = state
                .outbox
                .get_mut(&object_id)
                .ok_or(SecureCommunicationError::NotFound)?;
            if !constant_time_equal(&sha256(&record.capsule), &capsule_digest) {
                return Err(SecureCommunicationError::Conflict);
            }
            if record.status == OutboxStatus::TransportAccepted {
                return Ok(());
            }
            record.status = OutboxStatus::TransportAccepted;
            bump_generation(state)?;
            Ok(())
        })
    }

    pub fn outbox_status(&self, object_id: &[u8; OBJECT_ID_BYTES]) -> SecureResult<OutboxStatus> {
        nonzero_id(object_id)?;
        self.state
            .outbox
            .get(object_id)
            .map(|record| record.status)
            .ok_or(SecureCommunicationError::NotFound)
    }

    pub fn acknowledge(&mut self, receipt: OutboxReceipt) -> SecureResult {
        receipt.validate()?;
        let object_id = receipt.object_id();
        let capsule_digest = receipt.capsule_digest();
        self.run_atomic(|state| {
            let record_digest = {
                let record = state
                    .outbox
                    .get(&object_id)
                    .ok_or(SecureCommunicationError::NotFound)?;
                if record.status != OutboxStatus::TransportAccepted {
                    return Err(SecureCommunicationError::Conflict);
                }
                let record_digest = sha256(&record.capsule);
                if !constant_time_equal(&record_digest, &capsule_digest) {
                    return Err(SecureCommunicationError::Conflict);
                }
                record_digest
            };
            let record = state
                .outbox
                .remove(&object_id)
                .ok_or(SecureCommunicationError::NotFound)?;
            state.outbox_bytes = state
                .outbox_bytes
                .checked_sub(record.capsule.len())
                .ok_or(SecureCommunicationError::StorageCorrupt)?;
            remember_acknowledged_outbox(state, object_id, record_digest)?;
            bump_generation(state)?;
            Ok(())
        })
    }

    /// Aborts a prepared outbox entry before transport admission. A receipt
    /// that has already been accepted by a transport is never silently
    /// discarded; callers must complete its acknowledgement lifecycle.
    pub fn discard_queued(&mut self, object_id: &[u8; OBJECT_ID_BYTES]) -> SecureResult {
        nonzero_id(object_id)?;
        self.run_atomic(|state| {
            let status = state
                .outbox
                .get(object_id)
                .map(|record| record.status)
                .ok_or(SecureCommunicationError::NotFound)?;
            if status != OutboxStatus::Queued {
                return Err(SecureCommunicationError::Conflict);
            }
            let record = state
                .outbox
                .remove(object_id)
                .ok_or(SecureCommunicationError::StorageCorrupt)?;
            state.outbox_bytes = state
                .outbox_bytes
                .checked_sub(record.capsule.len())
                .ok_or(SecureCommunicationError::StorageCorrupt)?;
            bump_generation(state)
        })
    }

    /// Aborts a queued outbox entry only when the caller presents the exact
    /// object-id/digest pair that was admitted.  This is the operation used by
    /// higher-level transactions; the object-id-only method above is retained
    /// for the older memory oracle API and must not be used for a retriable
    /// protocol transaction.
    pub fn discard_queued_exact(&mut self, receipt: OutboxReceipt) -> SecureResult {
        receipt.validate()?;
        let object_id = receipt.object_id();
        let expected_digest = receipt.capsule_digest();
        self.run_atomic(|state| {
            {
                let record = state
                    .outbox
                    .get(&object_id)
                    .ok_or(SecureCommunicationError::NotFound)?;
                if record.status != OutboxStatus::Queued
                    || !constant_time_equal(&sha256(&record.capsule), &expected_digest)
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            let record = state
                .outbox
                .remove(&object_id)
                .ok_or(SecureCommunicationError::StorageCorrupt)?;
            state.outbox_bytes = state
                .outbox_bytes
                .checked_sub(record.capsule.len())
                .ok_or(SecureCommunicationError::StorageCorrupt)?;
            bump_generation(state)
        })
    }

    /// Authenticated duplicate acknowledgements are harmless after the exact
    /// outbox record has already been retired. Unknown or mismatched receipts
    /// never become silent successes.
    pub fn acknowledge_idempotent(&mut self, receipt: OutboxReceipt) -> SecureResult {
        receipt.validate()?;
        let object_id = receipt.object_id();
        if self.state.outbox.contains_key(&object_id) {
            return self.acknowledge(receipt);
        }
        match self.state.acknowledged_outbox.get(&object_id) {
            Some(expected_digest)
                if constant_time_equal(expected_digest, &receipt.capsule_digest()) =>
            {
                Ok(())
            }
            Some(_) => Err(SecureCommunicationError::Conflict),
            None => Err(SecureCommunicationError::NotFound),
        }
    }

    /// Reports whether an exact receipt has already been retired. A mismatched
    /// digest is a conflict rather than an ordinary miss, so callers cannot
    /// use this as an oracle for another object's bytes.
    pub fn is_acknowledged(&self, receipt: OutboxReceipt) -> SecureResult<bool> {
        receipt.validate()?;
        match self.state.acknowledged_outbox.get(&receipt.object_id()) {
            Some(expected_digest)
                if constant_time_equal(expected_digest, &receipt.capsule_digest()) =>
            {
                Ok(true)
            }
            Some(_) => Err(SecureCommunicationError::Conflict),
            None => Ok(false),
        }
    }

    pub fn receive_authenticated(
        &mut self,
        scope: ReplayScope,
        receipt: AuthenticatedCapsuleReceipt,
    ) -> SecureResult<ReceiveDisposition> {
        self.receive_authenticated_ref(scope, &receipt)
    }

    /// Checks that a replay namespace is currently admitted without mutating
    /// the store. Higher-level receive transactions use this before consulting
    /// metadata-only duplicate caches so an inactive scope cannot turn a
    /// previously accepted digest into an observable success.
    pub(crate) fn ensure_replay_scope_active(&self, scope: ReplayScope) -> SecureResult {
        scope.validate()?;
        let scope_binding = scope.binding()?;
        let window = self
            .state
            .replay_window
            .as_ref()
            .ok_or(SecureCommunicationError::InvalidState)?;
        if window.binding != scope_binding
            || window.conversation_generation != scope.conversation_generation
        {
            return Err(SecureCommunicationError::Conflict);
        }
        if scope.epoch > window.current_epoch
            || scope.epoch.saturating_add(1) < window.current_epoch
        {
            return Err(SecureCommunicationError::OutOfWindow);
        }
        if !window.received_by_epoch.contains_key(&scope.epoch) {
            return Err(SecureCommunicationError::OutOfWindow);
        }
        Ok(())
    }

    /// Performs the same admission as [`Self::receive_authenticated`] while
    /// borrowing the receipt. This lets a higher-level endpoint stage both
    /// the ratchet and store mutation on one candidate before publishing it.
    pub(crate) fn receive_authenticated_ref(
        &mut self,
        scope: ReplayScope,
        receipt: &AuthenticatedCapsuleReceipt,
    ) -> SecureResult<ReceiveDisposition> {
        scope.validate()?;
        let scope_binding = scope.binding()?;
        let receipt_binding = receipt
            .delivery_binding()
            .ok_or(SecureCommunicationError::AuthenticationFailed)?;
        if receipt_binding != scope_binding {
            return Err(SecureCommunicationError::Conflict);
        }
        let opened = receipt.opened();
        let authenticated_ciphertext_hash = receipt.ciphertext_hash();
        nonzero_id(&opened.object_id)?;
        if authenticated_ciphertext_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        self.run_atomic(|state| {
            let window = state
                .replay_window
                .as_mut()
                .ok_or(SecureCommunicationError::InvalidState)?;
            if window.binding != scope_binding {
                return Err(SecureCommunicationError::Conflict);
            }
            if scope.conversation_generation != window.conversation_generation
                || scope.epoch > window.current_epoch
                || scope.epoch.saturating_add(1) < window.current_epoch
            {
                return Err(SecureCommunicationError::OutOfWindow);
            }
            let received = window
                .received_by_epoch
                .get_mut(&scope.epoch)
                .ok_or(SecureCommunicationError::OutOfWindow)?;
            if let Some(previous_hash) = received.get(&opened.object_id) {
                if previous_hash == &authenticated_ciphertext_hash {
                    return Ok(ReceiveDisposition::Duplicate);
                }
                // Reusing an object id for different authenticated bytes is
                // an integrity conflict, not a fresh message.
                return Err(SecureCommunicationError::Conflict);
            }
            if received.len() >= MAX_RECEIVED_DEDUP {
                return Err(SecureCommunicationError::CapacityExceeded);
            }
            received.insert(opened.object_id, authenticated_ciphertext_hash);
            bump_generation(state)?;
            Ok(ReceiveDisposition::Accepted)
        })
    }

    pub fn activate_replay_scope(&mut self, scope: ReplayScope) -> SecureResult {
        scope.validate()?;
        let scope_binding = scope.binding()?;
        self.run_atomic(|state| {
            if let Some(window) = &state.replay_window {
                if window.binding == scope_binding
                    && window.conversation_generation == scope.conversation_generation
                    && window.current_epoch == scope.epoch
                {
                    return Ok(());
                }
                return Err(SecureCommunicationError::Conflict);
            }
            let mut received_by_epoch = BTreeMap::new();
            received_by_epoch.insert(scope.epoch, BTreeMap::new());
            state.replay_window = Some(ReplayWindow {
                binding: scope_binding,
                conversation_generation: scope.conversation_generation,
                current_epoch: scope.epoch,
                received_by_epoch,
            });
            bump_generation(state)
        })
    }

    /// Retires replay entries only after the caller has authenticated and
    /// durably confirmed the next MLS epoch.
    pub fn confirm_replay_epoch_advance(
        &mut self,
        current: ReplayScope,
        next_epoch: u64,
    ) -> SecureResult {
        current.validate()?;
        let current_binding = current.binding()?;
        let expected_next = current
            .epoch
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        if next_epoch != expected_next {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        self.run_atomic(|state| {
            let window = state
                .replay_window
                .as_mut()
                .ok_or(SecureCommunicationError::InvalidState)?;
            if window.conversation_generation != current.conversation_generation
                || window.binding != current_binding
                || window.current_epoch != current.epoch
            {
                return Err(SecureCommunicationError::Conflict);
            }
            window.current_epoch = next_epoch;
            window
                .received_by_epoch
                .retain(|epoch, _| epoch.saturating_add(1) >= next_epoch);
            window
                .received_by_epoch
                .entry(next_epoch)
                .or_insert_with(BTreeMap::new);
            bump_generation(state)
        })
    }

    pub fn consume_invitation(&mut self, invitation_id: [u8; 16]) -> SecureResult {
        nonzero_id(&invitation_id)?;
        self.run_atomic(|state| {
            consume_invitation_in_state(state, invitation_id)?;
            bump_generation(state)?;
            Ok(())
        })
    }

    /// Atomically consumes a private invitation and a previously registered
    /// one-time KeyPackage entry.
    pub fn consume_invitation_and_key_package(
        &mut self,
        invitation_id: [u8; 16],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult {
        nonzero_id(&invitation_id)?;
        nonzero_id(&key_package_ref)?;
        self.run_atomic(|state| {
            consume_invitation_in_state(state, invitation_id)?;
            consume_key_package_in_state(state, key_package_ref)?;
            bump_generation(state)?;
            Ok(())
        })
    }

    /// Registers an immutable one-time KeyPackage reference. Re-registering
    /// never resets a consumed package.
    pub fn register_key_package(
        &mut self,
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult {
        nonzero_id(&key_package_ref)?;
        self.run_atomic(|state| {
            if state.key_packages.contains_key(&key_package_ref) {
                return Ok(false);
            }
            if state.key_packages.len() >= MAX_CONSUMED_KEY_PACKAGES {
                return Err(SecureCommunicationError::CapacityExceeded);
            }
            state
                .key_packages
                .insert(key_package_ref, KeyPackageStatus::Available);
            bump_generation(state)?;
            Ok(true)
        })
        .map(|_| ())
    }

    /// Records the sole successful use of a registered KeyPackage entry.
    pub fn consume_key_package(
        &mut self,
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult {
        nonzero_id(&key_package_ref)?;
        self.run_atomic(|state| {
            consume_key_package_in_state(state, key_package_ref)?;
            bump_generation(state)?;
            Ok(())
        })
    }

    pub fn key_package_is_consumed(
        &self,
        key_package_ref: &[u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<bool> {
        nonzero_id(key_package_ref)?;
        match self.state.key_packages.get(key_package_ref) {
            Some(KeyPackageStatus::Available) => Ok(false),
            Some(KeyPackageStatus::Consumed) => Ok(true),
            None => Err(SecureCommunicationError::NotFound),
        }
    }

    /// Executes a closure against a cloned state and publishes it only when
    /// the closure succeeds. This models a single durable transaction without
    /// pretending that an in-memory oracle provides crash durability.
    fn run_atomic<T>(
        &mut self,
        operation: impl FnOnce(&mut StoreState) -> SecureResult<T>,
    ) -> SecureResult<T> {
        let mut candidate = self.state.clone();
        let result = operation(&mut candidate)?;
        self.state = candidate;
        Ok(result)
    }
}

fn enqueue_exact_in_state(
    state: &mut StoreState,
    max_outbox: usize,
    object_id: [u8; OBJECT_ID_BYTES],
    bytes: &[u8],
) -> SecureResult {
    if state.outbox.contains_key(&object_id) || state.acknowledged_outbox.contains_key(&object_id) {
        return Err(SecureCommunicationError::Conflict);
    }
    if state.outbox.len() >= max_outbox {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let new_outbox_bytes = state
        .outbox_bytes
        .checked_add(bytes.len())
        .ok_or(SecureCommunicationError::CapacityExceeded)?;
    if new_outbox_bytes > MAX_OUTBOX_BYTES {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    state.outbox.insert(
        object_id,
        OutboxRecordSnapshot {
            capsule: bytes.to_vec(),
            status: OutboxStatus::Queued,
        },
    );
    state.outbox_bytes = new_outbox_bytes;
    bump_generation(state)
}

fn remember_acknowledged_outbox(
    state: &mut StoreState,
    object_id: [u8; OBJECT_ID_BYTES],
    capsule_digest: [u8; 32],
) -> SecureResult {
    if state.acknowledged_outbox.len() >= MAX_ACKNOWLEDGED_OUTBOX
        && !state.acknowledged_outbox.contains_key(&object_id)
    {
        let eviction_key = state
            .acknowledged_outbox
            .first_key_value()
            .map(|(key, _)| *key)
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        state.acknowledged_outbox.remove(&eviction_key);
    }
    state.acknowledged_outbox.insert(object_id, capsule_digest);
    Ok(())
}

fn consume_invitation_in_state(state: &mut StoreState, invitation_id: [u8; 16]) -> SecureResult {
    if state.consumed_invitations.len() >= MAX_CONSUMED_INVITATIONS
        && !state.consumed_invitations.contains(&invitation_id)
    {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    if !state.consumed_invitations.insert(invitation_id) {
        return Err(SecureCommunicationError::AlreadyConsumed);
    }
    Ok(())
}

fn bump_generation(state: &mut StoreState) -> SecureResult {
    state.generation = state
        .generation
        .checked_add(1)
        .ok_or(SecureCommunicationError::InvalidState)?;
    Ok(())
}

fn consume_key_package_in_state(
    state: &mut StoreState,
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
) -> SecureResult {
    match state.key_packages.get_mut(&key_package_ref) {
        Some(status @ KeyPackageStatus::Available) => {
            *status = KeyPackageStatus::Consumed;
            Ok(())
        }
        Some(KeyPackageStatus::Consumed) => Err(SecureCommunicationError::AlreadyConsumed),
        None => Err(SecureCommunicationError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::capsule::{BootstrapMaterial, DeliveryChain, ObjectKind};

    fn delivery_chains(secret: [u8; 32], generation: [u8; 16]) -> (DeliveryChain, DeliveryChain) {
        let sender = DeliveryChain::for_sending(secret, generation, [1; 32], [2; 32]).unwrap();
        let receiver = DeliveryChain::for_receiving(secret, generation, [2; 32], [1; 32]).unwrap();
        (sender, receiver)
    }

    #[test]
    fn outbox_retries_exact_bytes_and_commits_ack_atomically() {
        let (mut sender, _) = delivery_chains([1; 32], [2; 16]);
        let capsule = sender
            .seal(ObjectKind::MlsMessage, [3; 16], 1, 2, b"ciphertext")
            .unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();
        store.enqueue_exact([3; 16], &capsule).unwrap();
        let receipt = OutboxReceipt::from_capsule(&capsule).unwrap();
        let first = store.outbox_bytes(&[3; 16]).unwrap();
        store.mark_transport_accepted(receipt).unwrap();
        assert_eq!(
            store.outbox_status(&[3; 16]).unwrap(),
            OutboxStatus::TransportAccepted
        );
        assert_eq!(store.outbox_bytes(&[3; 16]).unwrap(), first);
        store.acknowledge(receipt).unwrap();
        assert_eq!(store.outbox_len(), 0);
    }

    #[test]
    fn idempotent_acknowledgement_requires_the_exact_retired_receipt() {
        let (mut sender, _) = delivery_chains([51; 32], [52; 16]);
        let object_id = [53; 16];
        let capsule = sender
            .seal(ObjectKind::MlsMessage, object_id, 1, 2, b"retired")
            .unwrap();
        let receipt = OutboxReceipt::from_capsule(&capsule).unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();
        store.enqueue_exact(object_id, &capsule).unwrap();
        store.mark_transport_accepted(receipt).unwrap();
        store.acknowledge(receipt).unwrap();

        assert_eq!(store.acknowledge_idempotent(receipt), Ok(()));
        let wrong_digest = OutboxReceipt::new(object_id, [54; 32]).unwrap();
        assert_eq!(
            store.acknowledge_idempotent(wrong_digest),
            Err(SecureCommunicationError::Conflict)
        );
        let unknown = OutboxReceipt::new([55; 16], [56; 32]).unwrap();
        assert_eq!(
            store.acknowledge_idempotent(unknown),
            Err(SecureCommunicationError::NotFound)
        );
        assert_eq!(
            store.enqueue_exact(object_id, &capsule),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn queued_outbox_can_be_discarded_but_transport_accepted_cannot() {
        let (mut sender, _) = delivery_chains([61; 32], [62; 16]);
        let queued = sender
            .seal(ObjectKind::MlsMessage, [63; 16], 1, 2, b"queued")
            .unwrap();
        let accepted = sender
            .seal(ObjectKind::MlsMessage, [64; 16], 1, 2, b"accepted")
            .unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();

        store.enqueue_exact([63; 16], &queued).unwrap();
        let queued_generation = store.generation();
        assert_eq!(store.outbox_len(), 1);
        store.discard_queued(&[63; 16]).unwrap();
        assert_eq!(store.generation(), queued_generation + 1);
        assert_eq!(store.outbox_len(), 0);
        assert_eq!(
            store.outbox_bytes(&[63; 16]),
            Err(SecureCommunicationError::NotFound)
        );

        store.enqueue_exact([64; 16], &accepted).unwrap();
        let accepted_receipt = OutboxReceipt::from_capsule(&accepted).unwrap();
        store.mark_transport_accepted(accepted_receipt).unwrap();
        let accepted_generation = store.generation();
        let accepted_bytes = store.outbox_bytes(&[64; 16]).unwrap();
        assert_eq!(
            store.discard_queued(&[64; 16]),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(store.generation(), accepted_generation);
        assert_eq!(store.outbox_len(), 1);
        assert_eq!(
            store.outbox_status(&[64; 16]).unwrap(),
            OutboxStatus::TransportAccepted
        );
        assert_eq!(store.outbox_bytes(&[64; 16]).unwrap(), accepted_bytes);
    }

    #[test]
    fn exact_discard_rejects_a_reused_object_id_with_different_bytes() {
        let (mut sender, _) = delivery_chains([65; 32], [66; 16]);
        let first = sender
            .seal(ObjectKind::MlsMessage, [67; 16], 1, 2, b"first")
            .unwrap();
        let first_receipt = OutboxReceipt::from_capsule(&first).unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();
        store.enqueue_exact([67; 16], &first).unwrap();
        store.discard_queued(&[67; 16]).unwrap();

        let second = sender
            .seal(ObjectKind::MlsMessage, [67; 16], 2, 3, b"second")
            .unwrap();
        store.enqueue_exact([67; 16], &second).unwrap();
        assert_eq!(
            store.discard_queued_exact(first_receipt),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(store.outbox_bytes(&[67; 16]).unwrap(), second.bytes());
    }

    #[test]
    fn failed_atomic_operation_does_not_publish_partial_state() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let generation = store.generation();
        let result: SecureResult<()> = store.run_atomic(|state| {
            state.generation = 99;
            Err(SecureCommunicationError::Conflict)
        });
        assert_eq!(result, Err(SecureCommunicationError::Conflict));
        assert_eq!(store.generation(), generation);
    }

    #[test]
    fn replay_scope_invariant_is_checked_even_for_direct_struct_literals() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let (_, receiver) = delivery_chains([67; 32], [7; 16]);
        let valid = ReplayScope::for_binding(receiver.binding(), 0).unwrap();
        store.activate_replay_scope(valid).unwrap();
        let invalid = ReplayScope {
            conversation_generation: [0; 16],
            epoch: 0,
            binding: None,
        };
        assert_eq!(
            invalid.validate(),
            Err(SecureCommunicationError::InvalidParameter)
        );
        let generation = store.generation();
        assert_eq!(
            store.activate_replay_scope(invalid),
            Err(SecureCommunicationError::InvalidParameter)
        );
        assert_eq!(
            store.confirm_replay_epoch_advance(invalid, 1),
            Err(SecureCommunicationError::InvalidParameter)
        );
        let (mut sender, mut receiver) = delivery_chains([70; 32], [71; 16]);
        let capsule = sender
            .seal(ObjectKind::Ack, [72; 16], 1, 2, b"ack")
            .unwrap();
        let receipt = receiver
            .open_authenticated(&DeliveryCapsule::parse(capsule.bytes()).unwrap())
            .unwrap();
        assert_eq!(
            store.receive_authenticated(invalid, receipt),
            Err(SecureCommunicationError::InvalidParameter)
        );
        assert_eq!(store.generation(), generation);
    }

    #[test]
    fn duplicate_authenticated_receipts_are_idempotent() {
        let (mut sender, mut receiver) = delivery_chains([4; 32], [5; 16]);
        let capsule = sender.seal(ObjectKind::Ack, [6; 16], 1, 2, b"ack").unwrap();
        let opened = receiver
            .open_authenticated(&DeliveryCapsule::parse(capsule.bytes()).unwrap())
            .unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();
        let binding = receiver.binding();
        let scope = ReplayScope::for_binding(binding, 0).unwrap();
        store.activate_replay_scope(scope).unwrap();
        let duplicate = AuthenticatedCapsuleReceipt::from_verified_parts(
            opened.opened().clone(),
            opened.ciphertext_hash(),
            binding,
        )
        .unwrap();
        let conflicting = AuthenticatedCapsuleReceipt::from_verified_parts(
            opened.opened().clone(),
            [8; 32],
            binding,
        )
        .unwrap();
        assert_eq!(
            store.receive_authenticated(scope, opened).unwrap(),
            ReceiveDisposition::Accepted
        );
        assert_eq!(
            store.receive_authenticated(scope, duplicate).unwrap(),
            ReceiveDisposition::Duplicate
        );
        assert_eq!(
            store.receive_authenticated(scope, conflicting),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn authenticated_receipt_cannot_enter_another_chain_replay_scope() {
        let secret = [0x0a; 32];
        let generation = [0x0b; 16];
        let (mut sender, mut first_receiver) = delivery_chains(secret, generation);
        let (_, second_receiver) = delivery_chains(secret, generation);
        let capsule = sender
            .seal(ObjectKind::Ack, [0x0c; 16], 1, 2, b"bound receipt")
            .unwrap();
        let parsed = DeliveryCapsule::parse(capsule.bytes()).unwrap();
        let receipt = first_receiver.open_authenticated(&parsed).unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();
        let second_scope = ReplayScope::for_binding(second_receiver.binding(), 0).unwrap();
        store.activate_replay_scope(second_scope).unwrap();
        let generation_before = store.generation();

        assert_eq!(
            store.receive_authenticated(second_scope, receipt),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(store.generation(), generation_before);
    }

    #[test]
    fn one_time_invitation_consumption_is_atomic_and_replay_safe() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        store.consume_invitation([8; 16]).unwrap();
        assert_eq!(
            store.consume_invitation([8; 16]),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            store.consume_invitation([0; 16]),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn key_package_consumption_is_strictly_one_time_and_replay_safe() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let key_package_ref = [18; KEY_PACKAGE_REF_BYTES];
        store.register_key_package(key_package_ref).unwrap();
        assert_eq!(store.register_key_package(key_package_ref), Ok(()));
        store.consume_key_package(key_package_ref).unwrap();
        assert!(store.key_package_is_consumed(&key_package_ref).unwrap());
        assert_eq!(store.register_key_package(key_package_ref), Ok(()));
        assert!(store.key_package_is_consumed(&key_package_ref).unwrap());
        assert_eq!(
            store.consume_key_package(key_package_ref),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            store.consume_key_package([0; KEY_PACKAGE_REF_BYTES]),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn invitation_and_key_package_consumption_is_one_atomic_transition() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let invitation_id = [19; 16];
        let key_package_ref = [20; KEY_PACKAGE_REF_BYTES];
        store.register_key_package(key_package_ref).unwrap();
        store
            .consume_invitation_and_key_package(invitation_id, key_package_ref)
            .unwrap();
        assert!(store.key_package_is_consumed(&key_package_ref).unwrap());
        assert_eq!(
            store.consume_invitation_and_key_package([21; 16], key_package_ref),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            store.consume_invitation_and_key_package(invitation_id, [22; KEY_PACKAGE_REF_BYTES],),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(
            store.key_package_is_consumed(&[22; KEY_PACKAGE_REF_BYTES]),
            Err(SecureCommunicationError::NotFound)
        );
        assert_eq!(
            store.consume_invitation_and_key_package([23; 16], [24; KEY_PACKAGE_REF_BYTES],),
            Err(SecureCommunicationError::NotFound)
        );
        store.consume_invitation([23; 16]).unwrap();
    }

    #[test]
    fn bootstrap_seal_and_outbox_publication_are_one_time_and_atomic() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let invitation_id = [31; 16];
        let key_package_ref = [32; KEY_PACKAGE_REF_BYTES];
        let object_id = [33; 16];
        store.register_key_package(key_package_ref).unwrap();
        let sealer =
            BootstrapMaterial::derive(&[34; 32], &invitation_id, &key_package_ref).unwrap();
        let opener =
            BootstrapMaterial::derive(&[34; 32], &invitation_id, &key_package_ref).unwrap();
        let capsule = store
            .consume_pairing_and_enqueue_bootstrap(
                sealer,
                invitation_id,
                key_package_ref,
                ObjectKind::MlsMessage,
                object_id,
                1,
                10,
                b"welcome",
            )
            .unwrap();
        assert_eq!(store.outbox_bytes(&object_id).unwrap(), capsule.bytes());
        assert_eq!(
            opener.open(&capsule).unwrap().payload.as_slice(),
            b"welcome"
        );

        let retry_material =
            BootstrapMaterial::derive(&[34; 32], &invitation_id, &key_package_ref).unwrap();
        let generation = store.generation();
        assert_eq!(
            store.consume_pairing_and_enqueue_bootstrap(
                retry_material,
                invitation_id,
                key_package_ref,
                ObjectKind::MlsMessage,
                [35; 16],
                1,
                10,
                b"different bytes",
            ),
            Err(SecureCommunicationError::AlreadyConsumed)
        );
        assert_eq!(store.generation(), generation);
        assert_eq!(store.outbox_len(), 1);
    }

    #[test]
    fn bootstrap_material_identifier_mismatch_is_rejected_before_consumption() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let invitation_id = [36; 16];
        let key_package_ref = [37; KEY_PACKAGE_REF_BYTES];
        let wrong_invitation_id = [38; 16];
        let object_id = [39; 16];
        store.register_key_package(key_package_ref).unwrap();
        let material =
            BootstrapMaterial::derive(&[40; 32], &invitation_id, &key_package_ref).unwrap();
        let generation = store.generation();
        assert_eq!(
            store.consume_pairing_and_enqueue_bootstrap(
                material,
                wrong_invitation_id,
                key_package_ref,
                ObjectKind::MlsMessage,
                object_id,
                1,
                10,
                b"welcome",
            ),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
        assert_eq!(store.generation(), generation);
        assert_eq!(store.outbox_len(), 0);
        assert!(!store.key_package_is_consumed(&key_package_ref).unwrap());
        store.consume_invitation(wrong_invitation_id).unwrap();
    }

    #[test]
    fn replay_entries_retire_only_after_confirmed_epoch_advances() {
        let mut store = MemoryDeliveryStore::with_default_limits();
        let (_, receiver) = delivery_chains([40; 32], [41; 16]);
        let binding = receiver.binding();
        let epoch_zero = ReplayScope::for_binding(binding, 0).unwrap();
        store.activate_replay_scope(epoch_zero).unwrap();
        let mut opened = OpenedCapsule {
            counter: 0,
            object_kind: ObjectKind::MlsMessage,
            object_id: [1; 16],
            created_slot: 1,
            expires_slot: 0,
            payload: Vec::new().into(),
        };
        for value in 0..MAX_RECEIVED_DEDUP {
            opened.object_id = object_id_from_index(value);
            let receipt =
                AuthenticatedCapsuleReceipt::from_verified_parts(opened.clone(), [42; 32], binding)
                    .unwrap();
            store.receive_authenticated(epoch_zero, receipt).unwrap();
        }
        opened.object_id = object_id_from_index(MAX_RECEIVED_DEDUP);
        assert_eq!(
            store.receive_authenticated(
                epoch_zero,
                AuthenticatedCapsuleReceipt::from_verified_parts(opened.clone(), [42; 32], binding)
                    .unwrap(),
            ),
            Err(SecureCommunicationError::CapacityExceeded)
        );

        store.confirm_replay_epoch_advance(epoch_zero, 1).unwrap();
        let epoch_one = ReplayScope::for_binding(binding, 1).unwrap();
        store
            .receive_authenticated(
                epoch_one,
                AuthenticatedCapsuleReceipt::from_verified_parts(opened.clone(), [43; 32], binding)
                    .unwrap(),
            )
            .unwrap();
        store.confirm_replay_epoch_advance(epoch_one, 2).unwrap();
        assert_eq!(
            store.receive_authenticated(
                epoch_zero,
                AuthenticatedCapsuleReceipt::from_verified_parts(opened.clone(), [42; 32], binding)
                    .unwrap(),
            ),
            Err(SecureCommunicationError::OutOfWindow)
        );
    }

    fn object_id_from_index(index: usize) -> [u8; OBJECT_ID_BYTES] {
        let mut object_id = [0_u8; OBJECT_ID_BYTES];
        object_id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        object_id
    }

    #[test]
    fn store_object_ids_and_receipt_hashes_cannot_use_zero_sentinels() {
        let (mut sender, mut receiver) = delivery_chains([8; 32], [9; 16]);
        let capsule = sender
            .seal(ObjectKind::Ack, [10; 16], 1, 2, b"ack")
            .unwrap();
        let mut store = MemoryDeliveryStore::with_default_limits();
        assert_eq!(
            store.enqueue_exact([0; 16], &capsule),
            Err(SecureCommunicationError::InvalidParameter)
        );
        let opened = receiver
            .open_authenticated(&DeliveryCapsule::parse(capsule.bytes()).unwrap())
            .unwrap();
        let scope = ReplayScope::for_binding(receiver.binding(), 0).unwrap();
        store.activate_replay_scope(scope).unwrap();
        assert!(matches!(
            AuthenticatedCapsuleReceipt::from_verified_parts(
                opened.opened().clone(),
                [0; 32],
                receiver.binding(),
            ),
            Err(SecureCommunicationError::InvalidParameter)
        ));
    }
}
