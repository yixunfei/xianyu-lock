//! Phase 1 pure-Rust secure communication core.
//!
//! This module owns canonical, bounded protocol objects and a memory-only
//! transaction oracle. It intentionally has no Flutter, network, BLE, file
//! system, or platform-key dependencies. OpenMLS integration remains behind a
//! separately reviewed provider boundary even though the Rust 1.91 toolchain
//! gate has passed.

mod application;
mod attachment;
mod bootstrap_bundle;
mod capsule;
mod codec;
mod contact_card;
mod control;
mod crypto;
mod durable_identity;
mod durable_pairing;
mod durable_public_card;
mod durable_public_card_aggregate;
mod durable_record_store;
mod durable_workflow;
#[cfg(all(feature = "openmls-provider", feature = "native-adapter"))]
pub mod ephemeral;
mod error;
mod identity;
mod invitation;
pub mod limits;
mod mls_boundary;
#[cfg(feature = "native-adapter")]
mod native_adapter;
#[cfg(feature = "openmls-provider")]
pub mod online_contact_card;
#[cfg(feature = "openmls-provider")]
pub mod openmls_provider;
mod pairing_confirmation;
mod public_card_lifecycle;
mod public_card_session_transaction;
mod record_store;
mod session_state;
mod session_transition;
mod storage_transaction;
mod store;
mod time_slot;
#[cfg(test)]
mod tls_codec_evidence;
mod transport;

pub use application::{
    ApplicationBody, ApplicationExtension, ApplicationMessageV1, MessageKind, RetentionPolicy,
};
pub use attachment::{AttachmentManifestV1, AttachmentTransfer, AttachmentTransferStatus};
pub use bootstrap_bundle::BootstrapBundleV1;
pub use capsule::{
    AuthenticatedCapsuleReceipt, BootstrapMaterial, DeliveryCapsule, DeliveryChain,
    DeliveryChainMode, DeliveryChainSnapshot, DeliveryDirection, MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES,
    ObjectKind, OpenedCapsule, StagedDeliveryOpen, StagedDeliverySeal,
};
pub use contact_card::{PublicContactCardV1, PublicKeyPackageEntryV1};
pub use control::{
    BootstrapAckV1, CommitAckV1, ControlKind, ControlMessageV1, DeliveryAckV1,
    DeliveryChainRekeyV1, SessionCloseReason, SessionCloseV1, UpdateRequestReason, UpdateRequestV1,
};
pub use crypto::compute_key_package_ref;
pub use durable_identity::{
    DurableIdentityRegistry, IDENTITY_REGISTRY_RECORD_ID, PAIRING_SETUP_BYTES, PendingPairingSetup,
};
pub use durable_pairing::{
    DURABLE_PAIRING_REGISTRY_RECORD_ID, DurableInvitationDirection, DurableInvitationFacts,
    PairingTrustMethod, TrustedPeerBinding, TrustedPeerContext,
};
pub use durable_public_card::{DurablePublicContactCardLifecycle, PUBLIC_CARD_LIFECYCLE_RECORD_ID};
pub use durable_public_card_aggregate::{
    DurablePublicCardAdmissionAggregate, PUBLIC_CARD_ADMISSION_RECORD_ID, PublicCardEntryBinding,
};
pub use durable_record_store::{
    DurableEncryptedRecordStore, DurableStoreLimits, FileDurabilityBarrier,
    MemoryRollbackAnchorStore, RollbackAnchorStore, StdFileDurabilityBarrier,
};
pub use durable_workflow::{DurableWorkflowEntry, MAX_DURABLE_WORKFLOWS, MAX_WORKFLOW_PATH_BYTES};
pub use error::{SecureCommunicationError, SecureResult};
pub use identity::{
    DeviceCertificateV1, DeviceIdentity, IdentityKey, IdentityRecoveryBlobV1, IdentityRecoveryKey,
    IdentityVaultKey, RootIdentityVault, RootTrustAnchor, provision_first_device, safety_code,
};
pub use invitation::PairingInvitationV1;
pub use mls_boundary::{
    MlsBootstrapJoinOutput, MlsBootstrapOutput, MlsCommitOutput, MlsCredentialBinding,
    MlsHandshakeMessage, MlsProvider, MlsSessionProvider, MlsWireMessage,
};
#[cfg(feature = "native-adapter")]
pub use native_adapter::{
    NativeInvitationInspection, create_encoded_pairing_invitation,
    inspect_encoded_pairing_invitation, inspect_encoded_pairing_invitation_trusted,
};
pub use pairing_confirmation::PairingConfirmation;
pub use public_card_lifecycle::{
    PUBLIC_CARD_ENTRY_ID_BYTES, PUBLIC_CARD_LIFECYCLE_MAX_BYTES, PUBLIC_CARD_LIFECYCLE_MAX_ENTRIES,
    PUBLIC_CARD_LIFECYCLE_MAX_RETIRED_ENTRIES, PublicCardBurnReason, PublicCardEntryStatus,
    PublicCardLifecycleStore, PublicCardReservation, PublicContactCardLifecycleV1,
};
pub use public_card_session_transaction::{
    PUBLIC_CARD_SESSION_MAX_BYTES, PublicCardSessionAdmissionTicket, PublicCardSessionAggregate,
    PublicCardSessionAnchorV1, PublicCardSessionCardState, PublicCardSessionCommitReceipt,
    PublicCardSessionTransaction,
};
pub use record_store::{
    EncryptedRecordV1, MemoryEncryptedRecordStore, RecordDomain, RollbackAnchorV1, StorageRootKey,
};
pub use session_state::{
    BootstrapPhase, BootstrapTransaction, MlsBootstrapAckTicket, MlsCommitAckTicket,
    MlsCommitDisposition, MlsCommitTicket, MlsMemberRole, MlsSessionPhase, MlsSessionSnapshot,
    MlsSessionState, MlsTwoMemberOrchestrator, ValidatedInvitation,
};
pub use storage_transaction::{
    CommunicationStorageAnchorV1, CommunicationStorageTransaction, MemoryCommunicationStorage,
    StorageCommitReceipt,
};
pub use store::{
    MemoryDeliveryStore, OutboxReceipt, OutboxStatus, ReceiveDisposition, ReplayScope,
};
pub use time_slot::{
    TIME_SLOT_SECONDS, TIME_SLOT_UNIX_EPOCH_SECONDS, time_slot_from_unix_seconds,
    time_slot_start_unix_seconds,
};
pub use transport::{
    CapsuleFragmentV1, CapsuleReassembler, ExactCapsuleRetry, FRAME_HEADER_BYTES, FRAME_MAGIC,
    FRAME_TRAILER_BYTES, FRAME_VERSION, FragmentDisposition, MAX_ENDPOINT_BYTES,
    MAX_FRAGMENT_PAYLOAD, MAX_FRAGMENTS, MAX_OPERATION_ID_BYTES, TransportKind, TransportOfferV1,
    fragment_capsule,
};

const MAX_RECEIVED_CAPSULE_DIGESTS: usize = 2048;

/// Result of receiving one exact capsule. A duplicate is deliberately
/// metadata-only because the ratchet key for an already accepted capsule may
/// have been retired; callers must not treat it as a second plaintext.
pub struct ReceivedCapsule {
    pub disposition: ReceiveDisposition,
    pub opened: Option<OpenedCapsule>,
}

impl core::fmt::Debug for ReceivedCapsule {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReceivedCapsule")
            .field("disposition", &self.disposition)
            .field("has_opened_payload", &self.opened.is_some())
            .finish()
    }
}

/// A small composition object used by tests and future native adapters. It
/// stages protocol state on a clone and publishes it only after the exact
/// capsule has entered the outbox or an authenticated receive has passed
/// replay-store admission.
pub struct MemoryCommunicationSession {
    chain: DeliveryChain,
    store: MemoryDeliveryStore,
    received_digests: std::collections::BTreeMap<[u8; 32], ReplayScope>,
}

impl MemoryCommunicationSession {
    pub fn new(
        chain_secret: [u8; 32],
        conversation_generation: [u8; 16],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
    ) -> SecureResult<Self> {
        Ok(Self {
            chain: DeliveryChain::for_sending(
                chain_secret,
                conversation_generation,
                local_certificate_hash,
                peer_certificate_hash,
            )?,
            store: MemoryDeliveryStore::with_default_limits(),
            received_digests: std::collections::BTreeMap::new(),
        })
    }

    /// Creates the receive half for the same directional pair as [`Self::new`].
    /// The caller must activate its replay scope after the corresponding MLS
    /// epoch has been authenticated.
    pub fn new_receiver(
        chain_secret: [u8; 32],
        conversation_generation: [u8; 16],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
    ) -> SecureResult<Self> {
        Ok(Self {
            chain: DeliveryChain::for_receiving(
                chain_secret,
                conversation_generation,
                local_certificate_hash,
                peer_certificate_hash,
            )?,
            store: MemoryDeliveryStore::with_default_limits(),
            received_digests: std::collections::BTreeMap::new(),
        })
    }

    /// Creates a directional sender/receiver pair for memory-only tests and
    /// protocol adapters. The first endpoint sends from `left` to `right`;
    /// use another pair with the certificate hashes reversed for the opposite
    /// direction.
    pub fn new_pair(
        chain_secret: [u8; 32],
        conversation_generation: [u8; 16],
        left_certificate_hash: [u8; 32],
        right_certificate_hash: [u8; 32],
    ) -> SecureResult<(Self, Self)> {
        let sender = Self::new(
            chain_secret,
            conversation_generation,
            left_certificate_hash,
            right_certificate_hash,
        )?;
        let receiver = Self::new_receiver(
            chain_secret,
            conversation_generation,
            right_certificate_hash,
            left_certificate_hash,
        )?;
        Ok((sender, receiver))
    }

    pub fn prepare_send(
        &mut self,
        object_kind: ObjectKind,
        object_id: [u8; 16],
        created_slot: u64,
        expires_slot: u64,
        payload: &[u8],
    ) -> SecureResult<DeliveryCapsule> {
        let mut candidate_chain = self.chain.transaction_copy();
        let capsule =
            candidate_chain.seal(object_kind, object_id, created_slot, expires_slot, payload)?;
        self.store.enqueue_exact(object_id, &capsule)?;
        self.chain = candidate_chain;
        Ok(capsule)
    }

    pub fn retry_bytes(&self, object_id: &[u8; 16]) -> SecureResult<Vec<u8>> {
        self.store.outbox_bytes(object_id)
    }

    pub fn discard_prepared(&mut self, object_id: &[u8; 16]) -> SecureResult {
        self.store.discard_queued(object_id)
    }

    /// Discards a prepared send only when the exact capsule receipt matches
    /// the queued bytes. New transactional callers should prefer this method
    /// over the legacy object-id-only oracle above.
    pub fn discard_prepared_exact(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.store.discard_queued_exact(receipt)
    }

    pub fn mark_transport_accepted(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.store.mark_transport_accepted(receipt)
    }

    pub fn acknowledge(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.store.acknowledge(receipt)
    }

    pub fn activate_replay_scope(&mut self, scope: ReplayScope) -> SecureResult {
        if scope.binding()? != self.chain.binding() {
            return Err(SecureCommunicationError::Conflict);
        }
        self.store.activate_replay_scope(scope)
    }

    /// Creates a replay namespace bound to this exact receiver chain. The
    /// binding is opaque to callers and cannot be transferred to another
    /// session.
    pub fn replay_scope(&self, epoch: u64) -> SecureResult<ReplayScope> {
        ReplayScope::for_binding(self.chain.binding(), epoch)
    }

    /// Authenticates, deduplicates and commits one exact capsule as one
    /// candidate transaction. A duplicate is recognized from a bounded exact
    /// ciphertext-digest cache and never advances the live receive chain.
    pub fn receive_exact(
        &mut self,
        scope: ReplayScope,
        current_slot: u32,
        bytes: &[u8],
    ) -> SecureResult<ReceivedCapsule> {
        let capsule = DeliveryCapsule::parse(bytes)?;
        scope.validate()?;
        if scope.binding()? != self.chain.binding() {
            return Err(SecureCommunicationError::Conflict);
        }
        self.store.ensure_replay_scope_active(scope)?;
        let digest = capsule.digest();
        if let Some(previous_scope) = self.received_digests.get(&digest) {
            if previous_scope == &scope {
                return Ok(ReceivedCapsule {
                    disposition: ReceiveDisposition::Duplicate,
                    opened: None,
                });
            }
            return Err(SecureCommunicationError::Conflict);
        }
        let mut candidate = Self {
            chain: self.chain.transaction_copy(),
            store: self.store.clone(),
            received_digests: self.received_digests.clone(),
        };
        let staged = candidate.chain.stage_open_at(&capsule, current_slot)?;
        let disposition = candidate
            .store
            .receive_authenticated_ref(scope, staged.receipt())?;
        if disposition == ReceiveDisposition::Duplicate {
            return Ok(ReceivedCapsule {
                disposition,
                opened: None,
            });
        }
        let committed = candidate.chain.commit_open(staged)?;
        let opened = committed.opened().clone();
        if candidate.received_digests.len() >= MAX_RECEIVED_CAPSULE_DIGESTS {
            // BTreeMap gives a deterministic, bounded eviction rule without
            // retaining plaintext or a second insertion-order structure.
            let eviction_key = candidate
                .received_digests
                .first_key_value()
                .map(|(key, _)| *key)
                .ok_or(SecureCommunicationError::InvalidState)?;
            candidate.received_digests.remove(&eviction_key);
        }
        candidate.received_digests.insert(digest, scope);
        *self = candidate;
        Ok(ReceivedCapsule {
            disposition,
            opened: Some(opened),
        })
    }

    pub fn chain_counter(&self) -> u64 {
        self.chain.counter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_does_not_advance_chain_when_outbox_admission_fails() {
        let mut session =
            MemoryCommunicationSession::new([1; 32], [2; 16], [4; 32], [5; 32]).unwrap();
        // First send consumes the only object id. The second attempt must fail
        // before publishing a new chain state.
        session
            .prepare_send(ObjectKind::MlsMessage, [3; 16], 1, 2, b"one")
            .unwrap();
        assert_eq!(session.chain_counter(), 1);
        assert_eq!(
            session.prepare_send(ObjectKind::MlsMessage, [3; 16], 1, 2, b"two"),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(session.chain_counter(), 1);
    }

    #[test]
    fn directional_pair_round_trips_and_deduplicates_without_advancing_twice() {
        let (mut sender, mut receiver) =
            MemoryCommunicationSession::new_pair([1; 32], [2; 16], [3; 32], [4; 32]).unwrap();
        let scope = receiver.replay_scope(0).unwrap();
        receiver.activate_replay_scope(scope).unwrap();
        let capsule = sender
            .prepare_send(ObjectKind::MlsMessage, [5; 16], 1, 10, b"hello")
            .unwrap();

        let first = receiver.receive_exact(scope, 2, capsule.bytes()).unwrap();
        assert_eq!(first.disposition, ReceiveDisposition::Accepted);
        assert_eq!(first.opened.unwrap().payload.as_slice(), b"hello");
        assert_eq!(receiver.chain_counter(), 1);

        let duplicate = receiver.receive_exact(scope, 2, capsule.bytes()).unwrap();
        assert_eq!(duplicate.disposition, ReceiveDisposition::Duplicate);
        assert!(duplicate.opened.is_none());
        assert_eq!(receiver.chain_counter(), 1);
    }

    #[test]
    fn exact_digest_cannot_be_reinterpreted_in_another_replay_scope() {
        let (mut sender, mut receiver) =
            MemoryCommunicationSession::new_pair([6; 32], [7; 16], [8; 32], [9; 32]).unwrap();
        let scope_zero = receiver.replay_scope(0).unwrap();
        let scope_one = receiver.replay_scope(1).unwrap();
        receiver.activate_replay_scope(scope_zero).unwrap();
        let capsule = sender
            .prepare_send(ObjectKind::MlsMessage, [10; 16], 1, 10, b"scope-bound")
            .unwrap();

        receiver
            .receive_exact(scope_zero, 2, capsule.bytes())
            .unwrap();
        // The second namespace is not active yet, so the fail-closed ordering
        // may reject it as out-of-window before consulting the digest cache.
        // If a caller presents an active, different namespace, the same bytes
        // are rejected as a binding conflict; neither path is a duplicate.
        assert!(matches!(
            receiver.receive_exact(scope_one, 2, capsule.bytes()),
            Err(SecureCommunicationError::Conflict | SecureCommunicationError::OutOfWindow)
        ));
        assert_eq!(receiver.chain_counter(), 1);
    }

    #[test]
    fn receive_failure_keeps_live_chain_and_store_unchanged() {
        let (mut sender, mut receiver) =
            MemoryCommunicationSession::new_pair([11; 32], [12; 16], [13; 32], [14; 32]).unwrap();
        let capsule = sender
            .prepare_send(ObjectKind::MlsMessage, [15; 16], 4, 10, b"retry")
            .unwrap();
        let scope = receiver.replay_scope(0).unwrap();

        assert!(matches!(
            receiver.receive_exact(scope, 5, capsule.bytes()),
            Err(SecureCommunicationError::InvalidState)
        ));
        assert_eq!(receiver.chain_counter(), 0);

        receiver.activate_replay_scope(scope).unwrap();
        let received = receiver.receive_exact(scope, 5, capsule.bytes()).unwrap();
        assert_eq!(received.disposition, ReceiveDisposition::Accepted);
        assert_eq!(received.opened.unwrap().payload.as_slice(), b"retry");
        assert_eq!(receiver.chain_counter(), 1);
    }

    #[test]
    fn expired_receive_does_not_consume_the_ratchet_transition() {
        let (mut sender, mut receiver) =
            MemoryCommunicationSession::new_pair([21; 32], [22; 16], [23; 32], [24; 32]).unwrap();
        let scope = receiver.replay_scope(0).unwrap();
        receiver.activate_replay_scope(scope).unwrap();
        let capsule = sender
            .prepare_send(ObjectKind::MlsMessage, [25; 16], 10, 20, b"bounded")
            .unwrap();

        assert!(matches!(
            receiver.receive_exact(scope, 9, capsule.bytes()),
            Err(SecureCommunicationError::Expired)
        ));
        assert_eq!(receiver.chain_counter(), 0);
        assert_eq!(
            receiver
                .receive_exact(scope, 10, capsule.bytes())
                .unwrap()
                .disposition,
            ReceiveDisposition::Accepted
        );
        assert_eq!(receiver.chain_counter(), 1);
    }
}
