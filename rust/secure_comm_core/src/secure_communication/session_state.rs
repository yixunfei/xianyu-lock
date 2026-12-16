//! Provider-independent MLS transaction contracts.
//!
//! The product crate uses the Rust 1.91 baseline required by the isolated
//! OpenMLS candidate. This module owns only bounded, auditable state
//! transitions. An OpenMLS adapter may implement MlsSessionProvider, but no
//! home-grown encryption or group algorithm is provided here.

use super::application::{ApplicationMessageV1, MessageKind, RetentionPolicy};
use super::bootstrap_bundle::BootstrapBundleV1;
use super::capsule::{BootstrapMaterial, ObjectKind};
use super::codec::{Reader, Writer, nonzero_id};
use super::control::{BootstrapAckV1, CommitAckV1, ControlMessageV1};
use super::crypto::{constant_time_equal, sha256};
use super::error::{SecureCommunicationError, SecureResult};
use super::identity::{DeviceCertificateV1, RootTrustAnchor};
use super::invitation::PairingInvitationV1;
use super::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_APPLICATION_BYTES, MAX_EXPORT_CONTEXT_BYTES, MAX_EXPORT_LABEL_BYTES,
    MAX_EXPORT_SECRET_BYTES, MAX_MLS_WIRE_BYTES, MAX_SESSION_SNAPSHOT_BYTES, OBJECT_ID_BYTES,
};
use super::mls_boundary::{
    MlsCommitOutput, MlsCredentialBinding, MlsHandshakeMessage, MlsSessionProvider, MlsWireMessage,
};
use super::store::{MemoryDeliveryStore, OutboxReceipt};
mod update_policy;

// The snapshot gained the exact bootstrap-ack ciphertext digest in schema 3.
// This candidate is not a released persistence format, so old snapshots are
// rejected instead of being guessed into a different lifecycle state.
const SESSION_SCHEMA_VERSION: u16 = 1;
const SESSION_SNAPSHOT_LIMIT: usize = MAX_SESSION_SNAPSHOT_BYTES;
const TRANSCRIPT_HASH_BYTES: usize = 32;

/// The bootstrap transaction is deliberately more restrictive than a normal
/// outbox entry. Once transport accepted the exact capsule, it cannot be
/// discarded or regenerated.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapPhase {
    Prepared = 1,
    TransportAccepted = 2,
    PeerAccepted = 3,
    Committed = 4,
    Aborted = 5,
    Frozen = 6,
}

impl TryFrom<u8> for BootstrapPhase {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Prepared),
            2 => Ok(Self::TransportAccepted),
            3 => Ok(Self::PeerAccepted),
            4 => Ok(Self::Committed),
            5 => Ok(Self::Aborted),
            6 => Ok(Self::Frozen),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

/// Transaction metadata returned after an invitation and one-time
/// KeyPackage have been atomically consumed into the outbox.
pub struct BootstrapTransaction {
    object_id: [u8; OBJECT_ID_BYTES],
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    bundle_digest: [u8; 32],
    capsule_digest: [u8; 32],
    phase: BootstrapPhase,
}

/// A one-shot, trusted invitation capability. It contains only the bootstrap
/// derivation material and non-secret identifiers; the original invitation
/// object and its encoded secret-bearing fields never cross the transaction
/// boundary.
pub struct ValidatedInvitation {
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    certificate_hash: [u8; 32],
    material: BootstrapMaterial,
}

impl core::fmt::Debug for ValidatedInvitation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ValidatedInvitation")
            .field("invitation_id", &"<redacted>")
            .field("key_package_ref", &"<redacted>")
            .field("certificate_hash", &"<redacted>")
            .finish()
    }
}

impl ValidatedInvitation {
    /// Performs the complete trusted admission before deriving the one-time
    /// bootstrap capability. The returned value should be consumed exactly
    /// once by BootstrapTransaction::prepare.
    pub fn admit(
        invitation: &PairingInvitationV1,
        current_slot: u64,
        trusted_root: &RootTrustAnchor,
        predecessor: Option<&DeviceCertificateV1>,
    ) -> SecureResult<Self> {
        let certificate = invitation.verify_at_trusted(current_slot, trusted_root, predecessor)?;
        let certificate_hash = certificate.canonical_hash()?;
        let material = invitation.bootstrap_material()?;
        Ok(Self {
            invitation_id: invitation.invitation_id(),
            key_package_ref: invitation.key_package_ref(),
            certificate_hash,
            material,
        })
    }

    pub fn invitation_id(&self) -> [u8; 16] {
        self.invitation_id
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub fn certificate_hash(&self) -> [u8; 32] {
        self.certificate_hash
    }
}

impl core::fmt::Debug for BootstrapTransaction {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("BootstrapTransaction")
            .field("object_id", &"<redacted>")
            .field("phase", &self.phase)
            .field("bundle_digest", &"<redacted>")
            .field("capsule_digest", &"<redacted>")
            .finish()
    }
}

impl BootstrapTransaction {
    /// Consumes a trusted one-shot invitation capability in one atomic store
    /// operation together with its registered KeyPackage and exact bootstrap
    /// capsule.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        store: &mut MemoryDeliveryStore,
        admission: ValidatedInvitation,
        bundle: BootstrapBundleV1,
        object_id: [u8; OBJECT_ID_BYTES],
        created_slot: u64,
        expires_slot: u64,
    ) -> SecureResult<Self> {
        nonzero_id(&object_id)?;
        if bundle.invitation_id() != admission.invitation_id
            || bundle.key_package_ref() != admission.key_package_ref
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let bundle_digest = bundle.digest()?;
        let payload = bundle.encode()?;
        let invitation_id = admission.invitation_id;
        let key_package_ref = admission.key_package_ref;
        let material = admission.material;
        let capsule = store.consume_pairing_and_enqueue_bootstrap(
            material,
            invitation_id,
            key_package_ref,
            ObjectKind::Invitation,
            object_id,
            created_slot,
            expires_slot,
            &payload,
        )?;
        let capsule_digest = sha256(capsule.bytes());
        Self::from_admission(bundle, object_id, bundle_digest, capsule_digest)
    }

    fn from_admission(
        bundle: BootstrapBundleV1,
        object_id: [u8; OBJECT_ID_BYTES],
        bundle_digest: [u8; 32],
        capsule_digest: [u8; 32],
    ) -> SecureResult<Self> {
        bundle.validate_shape()?;
        nonzero_id(&object_id)?;
        if bundle_digest.iter().all(|byte| *byte == 0)
            || capsule_digest.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            object_id,
            invitation_id: bundle.invitation_id(),
            key_package_ref: bundle.key_package_ref(),
            bundle_digest,
            capsule_digest,
            phase: BootstrapPhase::Prepared,
        })
    }

    pub fn phase(&self) -> BootstrapPhase {
        self.phase
    }

    pub fn object_id(&self) -> [u8; OBJECT_ID_BYTES] {
        self.object_id
    }

    pub fn invitation_id(&self) -> [u8; 16] {
        self.invitation_id
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub fn bundle_digest(&self) -> [u8; 32] {
        self.bundle_digest
    }

    pub fn capsule_digest(&self) -> [u8; 32] {
        self.capsule_digest
    }

    /// Returns the exact receipt required by both the transport and store
    /// lifecycle. Callers should retain this value instead of reconstructing
    /// an object-id/digest pair from mutable transport state.
    pub fn receipt(&self) -> SecureResult<OutboxReceipt> {
        OutboxReceipt::new(self.object_id, self.capsule_digest)
    }

    pub fn mark_transport_accepted(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.ensure_receipt(receipt)?;
        match self.phase {
            BootstrapPhase::Prepared => {
                self.phase = BootstrapPhase::TransportAccepted;
                Ok(())
            }
            BootstrapPhase::TransportAccepted
            | BootstrapPhase::PeerAccepted
            | BootstrapPhase::Committed => Ok(()),
            BootstrapPhase::Aborted | BootstrapPhase::Frozen => {
                Err(SecureCommunicationError::Conflict)
            }
        }
    }

    /// Atomically advances the store's exact outbox record and this
    /// transaction's lifecycle. The store operation is performed only after
    /// the phase/receipt preflight; the remaining phase assignment is
    /// infallible, so the two in-memory views cannot diverge on success.
    pub fn accept_transport(
        &mut self,
        store: &mut MemoryDeliveryStore,
        receipt: OutboxReceipt,
    ) -> SecureResult {
        self.ensure_receipt(receipt)?;
        match self.phase {
            BootstrapPhase::Prepared => {
                match store.mark_transport_accepted(receipt) {
                    Ok(()) => {
                        self.phase = BootstrapPhase::TransportAccepted;
                        Ok(())
                    }
                    Err(SecureCommunicationError::NotFound)
                        if store.is_acknowledged(receipt)? =>
                    {
                        // The exact capsule was already retired, so this
                        // transaction can no longer claim the transport
                        // acceptance barrier from its Prepared state.
                        Err(SecureCommunicationError::Conflict)
                    }
                    Err(error) => Err(error),
                }
            }
            BootstrapPhase::TransportAccepted
            | BootstrapPhase::PeerAccepted
            | BootstrapPhase::Committed => match store.mark_transport_accepted(receipt) {
                Ok(()) => Ok(()),
                Err(SecureCommunicationError::NotFound) if store.is_acknowledged(receipt)? => {
                    Ok(())
                }
                Err(error) => Err(error),
            },
            BootstrapPhase::Aborted | BootstrapPhase::Frozen => {
                Err(SecureCommunicationError::Conflict)
            }
        }
    }

    pub fn mark_peer_accepted(&mut self, receipt: OutboxReceipt) -> SecureResult {
        self.ensure_receipt(receipt)?;
        match self.phase {
            BootstrapPhase::TransportAccepted => {
                self.phase = BootstrapPhase::PeerAccepted;
                Ok(())
            }
            BootstrapPhase::PeerAccepted | BootstrapPhase::Committed => Ok(()),
            BootstrapPhase::Prepared | BootstrapPhase::Aborted | BootstrapPhase::Frozen => {
                Err(SecureCommunicationError::Conflict)
            }
        }
    }

    /// Retires the exact outbox record and records the peer acknowledgement
    /// in one ordered operation. Duplicate acknowledgement receipts are
    /// accepted only when the store has already retired the same bytes.
    pub fn acknowledge_peer(
        &mut self,
        store: &mut MemoryDeliveryStore,
        receipt: OutboxReceipt,
    ) -> SecureResult {
        self.ensure_receipt(receipt)?;
        match self.phase {
            BootstrapPhase::TransportAccepted => {
                store.acknowledge_idempotent(receipt)?;
                self.phase = BootstrapPhase::PeerAccepted;
                Ok(())
            }
            BootstrapPhase::PeerAccepted | BootstrapPhase::Committed => {
                store.acknowledge_idempotent(receipt)
            }
            BootstrapPhase::Prepared | BootstrapPhase::Aborted | BootstrapPhase::Frozen => {
                Err(SecureCommunicationError::Conflict)
            }
        }
    }

    pub fn commit(&mut self) -> SecureResult {
        if self.phase != BootstrapPhase::PeerAccepted {
            return Err(SecureCommunicationError::Conflict);
        }
        self.phase = BootstrapPhase::Committed;
        Ok(())
    }

    /// Commits only after the exact outbox receipt has been durably retired
    /// by the store. This is the preferred production-facing transition; the
    /// store-free `commit` method remains useful for a pure state-machine
    /// oracle and cannot attest persistence on its own.
    pub fn commit_with_store(
        &mut self,
        store: &MemoryDeliveryStore,
        receipt: OutboxReceipt,
    ) -> SecureResult {
        self.ensure_receipt(receipt)?;
        if self.phase != BootstrapPhase::PeerAccepted || !store.is_acknowledged(receipt)? {
            return Err(SecureCommunicationError::Conflict);
        }
        self.phase = BootstrapPhase::Committed;
        Ok(())
    }

    /// Only a still-queued outbox entry may be aborted. A transport timeout
    /// leaves the exact bytes in the store for retry and cannot enter this
    /// path.
    pub fn abort_queued(&mut self, store: &mut MemoryDeliveryStore) -> SecureResult {
        if self.phase != BootstrapPhase::Prepared {
            return Err(SecureCommunicationError::Conflict);
        }
        store.discard_queued_exact(self.receipt()?)?;
        self.phase = BootstrapPhase::Aborted;
        Ok(())
    }

    pub fn freeze(&mut self) -> SecureResult {
        match self.phase {
            BootstrapPhase::Committed | BootstrapPhase::Aborted => {
                Err(SecureCommunicationError::Conflict)
            }
            BootstrapPhase::Frozen => Ok(()),
            _ => {
                self.phase = BootstrapPhase::Frozen;
                Ok(())
            }
        }
    }

    fn ensure_receipt(&self, receipt: OutboxReceipt) -> SecureResult {
        if receipt.object_id() != self.object_id
            || !constant_time_equal(&receipt.capsule_digest(), &self.capsule_digest)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }
}

/// Which member is allowed to originate the next self-update.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlsMemberRole {
    Local = 1,
    Peer = 2,
}

/// Durable session phases. A commit phase blocks new application messages
/// until the authenticated acknowledgement barrier has completed.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlsSessionPhase {
    PendingBootstrap = 1,
    BootstrapAwaitingAck = 2,
    Active = 3,
    CommitPending = 4,
    CommitAwaitingAck = 5,
    Frozen = 6,
}

impl TryFrom<u8> for MlsSessionPhase {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::PendingBootstrap),
            2 => Ok(Self::BootstrapAwaitingAck),
            3 => Ok(Self::Active),
            4 => Ok(Self::CommitPending),
            5 => Ok(Self::CommitAwaitingAck),
            6 => Ok(Self::Frozen),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingCommitOwner {
    Local,
    Peer,
}

impl PendingCommitOwner {
    fn as_u8(self) -> u8 {
        match self {
            Self::Local => 1,
            Self::Peer => 2,
        }
    }
}

impl TryFrom<u8> for PendingCommitOwner {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Local),
            2 => Ok(Self::Peer),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingCommit {
    owner: PendingCommitOwner,
    base_epoch: u64,
    digest: [u8; 32],
    ack_ciphertext_digest: Option<[u8; 32]>,
}

/// Metadata-only snapshot suitable for a future durable provider. It never
/// contains Welcome/Commit bytes, plaintext, keys, or provider internals.
#[derive(Clone, Eq, PartialEq)]
pub struct MlsSessionSnapshot {
    conversation_generation: [u8; 16],
    epoch: u64,
    local_certificate_hash: [u8; 32],
    peer_certificate_hash: [u8; 32],
    transcript_hash: [u8; TRANSCRIPT_HASH_BYTES],
    application_count: u32,
    last_update_slot: u64,
    phase: MlsSessionPhase,
    bootstrap_digest: Option<[u8; 32]>,
    /// Digest of the exact BootstrapAck ciphertext. While awaiting the
    /// enqueue barrier this is the pending ticket binding; after activation
    /// it is retained so an exact retry can be recognized without decrypting
    /// an already-consumed ratchet generation.
    bootstrap_ack_ciphertext_digest: Option<[u8; 32]>,
    pending_commit: Option<PendingCommit>,
    last_commit_digest: Option<[u8; 32]>,
}

impl core::fmt::Debug for MlsSessionSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsSessionSnapshot")
            .field("epoch", &self.epoch)
            .field("application_count", &self.application_count)
            .field("last_update_slot", &self.last_update_slot)
            .field("phase", &self.phase)
            .field("has_bootstrap", &self.bootstrap_digest.is_some())
            .field(
                "has_bootstrap_ack",
                &self.bootstrap_ack_ciphertext_digest.is_some(),
            )
            .field("has_pending_commit", &self.pending_commit.is_some())
            .finish()
    }
}

impl MlsSessionSnapshot {
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(SESSION_SNAPSHOT_LIMIT);
        writer.put_u16(SESSION_SCHEMA_VERSION)?;
        writer.put_fixed(&self.conversation_generation)?;
        writer.put_u64(self.epoch)?;
        writer.put_fixed(&self.local_certificate_hash)?;
        writer.put_fixed(&self.peer_certificate_hash)?;
        writer.put_fixed(&self.transcript_hash)?;
        writer.put_u32(self.application_count)?;
        writer.put_u64(self.last_update_slot)?;
        writer.put_u8(self.phase as u8)?;
        put_optional_digest(&mut writer, self.bootstrap_digest.as_ref())?;
        put_optional_digest(&mut writer, self.bootstrap_ack_ciphertext_digest.as_ref())?;
        match self.pending_commit {
            Some(pending) => {
                writer.put_u8(1)?;
                writer.put_u8(pending.owner.as_u8())?;
                writer.put_u64(pending.base_epoch)?;
                writer.put_fixed(&pending.digest)?;
                put_optional_digest(&mut writer, pending.ack_ciphertext_digest.as_ref())?;
            }
            None => writer.put_u8(0)?,
        }
        put_optional_digest(&mut writer, self.last_commit_digest.as_ref())?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > SESSION_SNAPSHOT_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != SESSION_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let snapshot = Self {
            conversation_generation: reader.fixed()?,
            epoch: reader.u64()?,
            local_certificate_hash: reader.fixed()?,
            peer_certificate_hash: reader.fixed()?,
            transcript_hash: reader.fixed()?,
            application_count: reader.u32()?,
            last_update_slot: reader.u64()?,
            phase: MlsSessionPhase::try_from(reader.u8()?)?,
            bootstrap_digest: read_optional_digest(&mut reader)?,
            bootstrap_ack_ciphertext_digest: read_optional_digest(&mut reader)?,
            pending_commit: read_pending_commit(&mut reader)?,
            last_commit_digest: read_optional_digest(&mut reader)?,
        };
        reader.finish()?;
        snapshot.validate_shape()?;
        Ok(snapshot)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn conversation_generation(&self) -> [u8; 16] {
        self.conversation_generation
    }

    pub fn local_certificate_hash(&self) -> [u8; 32] {
        self.local_certificate_hash
    }

    pub fn peer_certificate_hash(&self) -> [u8; 32] {
        self.peer_certificate_hash
    }

    pub fn phase(&self) -> MlsSessionPhase {
        self.phase
    }

    pub fn application_count(&self) -> u32 {
        self.application_count
    }

    pub fn last_update_slot(&self) -> u64 {
        self.last_update_slot
    }

    pub fn transcript_hash(&self) -> [u8; TRANSCRIPT_HASH_BYTES] {
        self.transcript_hash
    }

    pub fn pending_commit_digest(&self) -> Option<[u8; 32]> {
        self.pending_commit.map(|pending| pending.digest)
    }

    /// Returns the digest of a receiver-side CommitAck that has already been
    /// encrypted but is still waiting for the durable outbox barrier.  This
    /// is intentionally metadata-only; the exact ciphertext is retained by
    /// the orchestrator ticket and must be restored alongside it.
    pub fn pending_commit_ack_ciphertext_digest(&self) -> Option<[u8; 32]> {
        self.pending_commit
            .and_then(|pending| pending.ack_ciphertext_digest)
    }

    pub fn bootstrap_digest(&self) -> Option<[u8; 32]> {
        self.bootstrap_digest
    }

    pub fn bootstrap_ack_ciphertext_digest(&self) -> Option<[u8; 32]> {
        self.bootstrap_ack_ciphertext_digest
    }

    pub fn last_commit_digest(&self) -> Option<[u8; 32]> {
        self.last_commit_digest
    }

    fn validate_shape(&self) -> SecureResult {
        validate_session_identity(
            &self.conversation_generation,
            &self.local_certificate_hash,
            &self.peer_certificate_hash,
        )?;
        if let Some(digest) = self.bootstrap_digest
            && digest.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if let Some(digest) = self.bootstrap_ack_ciphertext_digest
            && digest.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self
            .pending_commit
            .is_some_and(|pending| pending.digest.iter().all(|byte| *byte == 0))
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self.pending_commit.is_some_and(|pending| {
            pending
                .ack_ciphertext_digest
                .is_some_and(|digest| digest.iter().all(|byte| *byte == 0))
                || (pending.owner == PendingCommitOwner::Local
                    && pending.ack_ciphertext_digest.is_some())
        }) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if let Some(digest) = self.last_commit_digest
            && digest.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if matches!(
            self.phase,
            MlsSessionPhase::Active
                | MlsSessionPhase::CommitPending
                | MlsSessionPhase::CommitAwaitingAck
        ) && self.transcript_hash.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.validate_phase_shape()
    }

    fn validate_phase_shape(&self) -> SecureResult {
        match self.phase {
            MlsSessionPhase::PendingBootstrap => {
                if self.bootstrap_digest.is_some()
                    || self.pending_commit.is_some()
                    || self.last_commit_digest.is_some()
                    || self.bootstrap_ack_ciphertext_digest.is_some()
                    || self.application_count != 0
                    || !self.transcript_hash.iter().all(|byte| *byte == 0)
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            MlsSessionPhase::BootstrapAwaitingAck => {
                if self.bootstrap_digest.is_none()
                    || self.pending_commit.is_some()
                    || self.last_commit_digest.is_some()
                    || self.application_count != 0
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            MlsSessionPhase::Active => {
                if self.bootstrap_digest.is_some() || self.pending_commit.is_some() {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            MlsSessionPhase::CommitPending => {
                if self.bootstrap_digest.is_some()
                    || !matches!(
                        self.pending_commit,
                        Some(PendingCommit {
                            owner: PendingCommitOwner::Local,
                            base_epoch,
                            ack_ciphertext_digest: None,
                            ..
                        }) if base_epoch == self.epoch
                    )
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            MlsSessionPhase::CommitAwaitingAck => {
                if self.bootstrap_digest.is_some()
                    || !matches!(
                        self.pending_commit,
                        Some(PendingCommit {
                            base_epoch,
                            ..
                        }) if base_epoch.checked_add(1) == Some(self.epoch)
                    )
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            MlsSessionPhase::Frozen => {}
        }
        Ok(())
    }
}

/// A single-use exact commit object. The state machine stores only its
/// digest; the orchestrator retains a clone until durable enqueue is
/// confirmed so a retry cannot ask the provider for a second ratchet step.
#[derive(Clone)]
pub struct MlsCommitTicket {
    epoch: u64,
    digest: [u8; 32],
    bytes: MlsHandshakeMessage,
}

/// Exact MLS ciphertext carrying the one BootstrapAck for a Welcome. The
/// receiver-side state is activated only after this exact wire is admitted to
/// the outbox; the initiator activates only after decrypting the matching ACK.
#[derive(Clone)]
pub struct MlsBootstrapAckTicket {
    ack: BootstrapAckV1,
    wire: MlsWireMessage,
    wire_digest: [u8; 32],
}

impl core::fmt::Debug for MlsBootstrapAckTicket {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsBootstrapAckTicket")
            .field("epoch", &self.ack.epoch)
            .field("wire_length", &self.wire.as_bytes().len())
            .finish()
    }
}

impl MlsBootstrapAckTicket {
    pub fn ack(&self) -> &BootstrapAckV1 {
        &self.ack
    }

    pub fn wire(&self) -> &MlsWireMessage {
        &self.wire
    }

    pub fn wire_digest(&self) -> [u8; 32] {
        self.wire_digest
    }

    pub fn into_wire(self) -> MlsWireMessage {
        self.wire
    }
}

/// Exact new-epoch MLS ciphertext that carries one `CommitAckV1`. The caller
/// must durably enqueue these bytes before confirming the receiver-side state
/// transition to `Active`.
#[derive(Clone)]
pub struct MlsCommitAckTicket {
    ack: CommitAckV1,
    wire: MlsWireMessage,
    wire_digest: [u8; 32],
}

/// Exact provider-generated control ciphertexts that must survive a process
/// interruption until their durable outbox barriers are known.  The bytes are
/// intentionally opaque to the generic state machine.
#[cfg(feature = "openmls-provider")]
#[derive(Clone, Default)]
pub(crate) struct MlsPendingWireSnapshot {
    pub(crate) bootstrap_ack: Option<Vec<u8>>,
    pub(crate) commit: Option<Vec<u8>>,
    pub(crate) commit_ack: Option<Vec<u8>>,
}

#[cfg(feature = "openmls-provider")]
impl core::fmt::Debug for MlsPendingWireSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsPendingWireSnapshot")
            .field(
                "bootstrap_ack_bytes",
                &self.bootstrap_ack.as_ref().map(Vec::len),
            )
            .field("commit_bytes", &self.commit.as_ref().map(Vec::len))
            .field("commit_ack_bytes", &self.commit_ack.as_ref().map(Vec::len))
            .finish()
    }
}

impl core::fmt::Debug for MlsCommitAckTicket {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsCommitAckTicket")
            .field("epoch", &self.ack.epoch)
            .field("wire_length", &self.wire.as_bytes().len())
            .finish()
    }
}

impl MlsCommitAckTicket {
    pub fn ack(&self) -> &CommitAckV1 {
        &self.ack
    }

    pub fn wire(&self) -> &MlsWireMessage {
        &self.wire
    }

    pub fn wire_digest(&self) -> [u8; 32] {
        self.wire_digest
    }

    pub fn into_wire(self) -> MlsWireMessage {
        self.wire
    }
}

impl core::fmt::Debug for MlsCommitTicket {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsCommitTicket")
            .field("epoch", &self.epoch)
            .field("length", &self.bytes.as_bytes().len())
            .finish()
    }
}

impl MlsCommitTicket {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn bytes(&self) -> &MlsHandshakeMessage {
        &self.bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlsCommitDisposition {
    Applied,
    Duplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemoteCommitPreflight {
    Process,
    Duplicate,
}

/// The provider-independent two-member session state machine.
pub struct MlsSessionState {
    snapshot: MlsSessionSnapshot,
}

impl core::fmt::Debug for MlsSessionState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.snapshot.fmt(formatter)
    }
}

impl MlsSessionState {
    pub fn new(
        conversation_generation: [u8; 16],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
        epoch: u64,
        last_update_slot: u64,
    ) -> SecureResult<Self> {
        let snapshot = MlsSessionSnapshot {
            conversation_generation,
            epoch,
            local_certificate_hash,
            peer_certificate_hash,
            transcript_hash: [0_u8; TRANSCRIPT_HASH_BYTES],
            application_count: 0,
            last_update_slot,
            phase: MlsSessionPhase::PendingBootstrap,
            bootstrap_digest: None,
            bootstrap_ack_ciphertext_digest: None,
            pending_commit: None,
            last_commit_digest: None,
        };
        snapshot.validate_shape()?;
        Ok(Self { snapshot })
    }

    pub fn from_snapshot(snapshot: MlsSessionSnapshot) -> SecureResult<Self> {
        snapshot.validate_shape()?;
        Ok(Self { snapshot })
    }

    pub fn snapshot(&self) -> MlsSessionSnapshot {
        self.snapshot.clone()
    }

    /// Reconstructs the semantic BootstrapAck fields for a provider snapshot
    /// restore. Unlike [`Self::pending_bootstrap_ack`], this helper permits a
    /// ciphertext digest that was already bound before a crash. The caller
    /// still has to authenticate and restore the exact ciphertext ticket.
    #[cfg(feature = "openmls-provider")]
    pub(crate) fn bootstrap_ack_for_restore(&self) -> SecureResult<BootstrapAckV1> {
        if self.snapshot.phase != MlsSessionPhase::BootstrapAwaitingAck {
            return Err(SecureCommunicationError::Conflict);
        }
        let bundle_digest = self
            .snapshot
            .bootstrap_digest
            .ok_or(SecureCommunicationError::InvalidState)?;
        if self.snapshot.transcript_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(BootstrapAckV1 {
            epoch: self.snapshot.epoch,
            bundle_digest,
            transcript_hash: self.snapshot.transcript_hash,
        })
    }

    /// Returns the exact metadata needed to rebuild a pending local Commit
    /// ticket without exposing the private provider state.
    #[cfg(feature = "openmls-provider")]
    pub(crate) fn local_commit_for_restore(&self) -> SecureResult<(u64, [u8; 32])> {
        let pending = self.require_prepared_local_commit()?;
        Ok((pending.base_epoch, pending.digest))
    }

    /// Reconstructs the semantic CommitAck fields for a receiver-side
    /// provider snapshot restore.
    #[cfg(feature = "openmls-provider")]
    pub(crate) fn commit_ack_for_restore(&self) -> SecureResult<CommitAckV1> {
        let pending = self.require_awaiting_commit(PendingCommitOwner::Peer)?;
        Ok(CommitAckV1 {
            epoch: self.snapshot.epoch,
            commit_digest: pending.digest,
            transcript_hash: self.snapshot.transcript_hash,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.snapshot.epoch
    }

    pub fn conversation_generation(&self) -> [u8; 16] {
        self.snapshot.conversation_generation
    }

    pub fn phase(&self) -> MlsSessionPhase {
        self.snapshot.phase
    }

    pub fn bootstrap_digest(&self) -> Option<[u8; 32]> {
        self.snapshot.bootstrap_digest
    }

    pub fn bootstrap_ack_ciphertext_digest(&self) -> Option<[u8; 32]> {
        self.snapshot.bootstrap_ack_ciphertext_digest
    }

    pub fn pending_commit_ack_ciphertext_digest(&self) -> Option<[u8; 32]> {
        self.snapshot
            .pending_commit
            .and_then(|pending| pending.ack_ciphertext_digest)
    }

    /// Returns whether the pending commit belongs to the local coordinator.
    ///
    /// The owner is deliberately exposed only as a boolean to the provider
    /// restore boundary; the wire object and the internal enum remain private.
    pub(crate) fn pending_commit_is_local(&self) -> Option<bool> {
        self.snapshot
            .pending_commit
            .map(|pending| pending.owner == PendingCommitOwner::Local)
    }

    #[cfg(feature = "openmls-provider")]
    fn pending_commit_base_coordinator_is_local(&self) -> SecureResult<Option<bool>> {
        self.snapshot
            .pending_commit
            .map(|pending| {
                Self::coordinator_for_epoch(
                    pending.base_epoch,
                    &self.snapshot.local_certificate_hash,
                    &self.snapshot.peer_certificate_hash,
                )
                .map(|role| role == MlsMemberRole::Local)
            })
            .transpose()
    }

    /// Returns the monotonic slot associated with the last accepted state
    /// transition. It is metadata only and does not expose provider keys.
    pub fn last_update_slot(&self) -> u64 {
        self.snapshot.last_update_slot
    }

    pub fn local_is_coordinator(&self) -> bool {
        matches!(
            Self::coordinator_for_epoch(
                self.snapshot.epoch,
                &self.snapshot.local_certificate_hash,
                &self.snapshot.peer_certificate_hash,
            ),
            Ok(MlsMemberRole::Local)
        )
    }

    pub fn coordinator_for_epoch(
        epoch: u64,
        local_certificate_hash: &[u8; 32],
        peer_certificate_hash: &[u8; 32],
    ) -> SecureResult<MlsMemberRole> {
        if local_certificate_hash.iter().all(|byte| *byte == 0)
            || peer_certificate_hash.iter().all(|byte| *byte == 0)
            || local_certificate_hash == peer_certificate_hash
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if epoch.is_multiple_of(2) {
            if local_certificate_hash < peer_certificate_hash {
                Ok(MlsMemberRole::Local)
            } else {
                Ok(MlsMemberRole::Peer)
            }
        } else if local_certificate_hash < peer_certificate_hash {
            Ok(MlsMemberRole::Peer)
        } else {
            Ok(MlsMemberRole::Local)
        }
    }

    /// Records the exact provider transcript produced for a bootstrap. The
    /// transcript is kept in the metadata snapshot while awaiting the peer
    /// acknowledgement, so an acknowledgement cannot substitute a different
    /// authenticated group view.
    pub fn mark_bootstrap_prepared_with_transcript(
        &mut self,
        bundle_digest: [u8; 32],
        transcript_hash: [u8; 32],
    ) -> SecureResult {
        self.mark_bootstrap_prepared_with_transcript_inner(bundle_digest, Some(transcript_hash))
    }

    fn mark_bootstrap_prepared_with_transcript_inner(
        &mut self,
        bundle_digest: [u8; 32],
        transcript_hash: Option<[u8; 32]>,
    ) -> SecureResult {
        if bundle_digest.iter().all(|byte| *byte == 0)
            || transcript_hash.is_some_and(|hash| hash.iter().all(|byte| *byte == 0))
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        match self.snapshot.phase {
            MlsSessionPhase::PendingBootstrap => {
                self.snapshot.bootstrap_digest = Some(bundle_digest);
                self.snapshot.bootstrap_ack_ciphertext_digest = None;
                if let Some(hash) = transcript_hash {
                    self.snapshot.transcript_hash = hash;
                }
                self.snapshot.phase = MlsSessionPhase::BootstrapAwaitingAck;
                Ok(())
            }
            MlsSessionPhase::BootstrapAwaitingAck
                if self.snapshot.bootstrap_digest == Some(bundle_digest) =>
            {
                match transcript_hash {
                    None => Ok(()),
                    Some(hash) if self.snapshot.transcript_hash == hash => Ok(()),
                    Some(hash) if self.snapshot.transcript_hash.iter().all(|byte| *byte == 0) => {
                        self.snapshot.transcript_hash = hash;
                        Ok(())
                    }
                    Some(_) => Err(SecureCommunicationError::Conflict),
                }
            }
            _ => Err(SecureCommunicationError::Conflict),
        }
    }

    pub fn acknowledge_bootstrap(
        &mut self,
        bundle_digest: [u8; 32],
        transcript_hash: [u8; 32],
    ) -> SecureResult {
        if bundle_digest.iter().all(|byte| *byte == 0)
            || transcript_hash.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self.snapshot.phase != MlsSessionPhase::BootstrapAwaitingAck
            || self.snapshot.bootstrap_digest != Some(bundle_digest)
            || (!self.snapshot.transcript_hash.iter().all(|byte| *byte == 0)
                && self.snapshot.transcript_hash != transcript_hash)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.snapshot.bootstrap_digest = None;
        self.snapshot.transcript_hash = transcript_hash;
        self.snapshot.phase = MlsSessionPhase::Active;
        Ok(())
    }

    /// Returns the authenticated control payload that the Welcome recipient
    /// must send exactly once. The ciphertext itself is intentionally left to
    /// the provider, but all semantic fields are fixed by the live snapshot.
    pub fn pending_bootstrap_ack(&self) -> SecureResult<BootstrapAckV1> {
        if self.snapshot.phase != MlsSessionPhase::BootstrapAwaitingAck {
            return Err(SecureCommunicationError::Conflict);
        }
        if self.snapshot.bootstrap_ack_ciphertext_digest.is_some() {
            // A provider already consumed the ratchet step for this ACK. The
            // caller must retry the retained exact outbox bytes rather than
            // encrypting a second control message.
            return Err(SecureCommunicationError::Conflict);
        }
        let bundle_digest = self
            .snapshot
            .bootstrap_digest
            .ok_or(SecureCommunicationError::InvalidState)?;
        let transcript_hash = self.snapshot.transcript_hash;
        if transcript_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(BootstrapAckV1 {
            epoch: self.snapshot.epoch,
            bundle_digest,
            transcript_hash,
        })
    }

    /// Binds the exact ciphertext digest to the pending bootstrap ACK before
    /// the transport is allowed to observe it. Repeating the same binding is
    /// idempotent; a different ciphertext is a protocol conflict.
    pub fn bind_bootstrap_ack_ciphertext(
        &mut self,
        ack: &BootstrapAckV1,
        ciphertext_digest: [u8; 32],
    ) -> SecureResult {
        self.validate_bootstrap_ack(ack)?;
        if ciphertext_digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        match self.snapshot.bootstrap_ack_ciphertext_digest {
            None => {
                self.snapshot.bootstrap_ack_ciphertext_digest = Some(ciphertext_digest);
                Ok(())
            }
            Some(existing) if existing == ciphertext_digest => Ok(()),
            Some(_) => Err(SecureCommunicationError::Conflict),
        }
    }

    /// Publishes the recipient's state transition only after the exact ACK
    /// ciphertext has entered a durable outbox transaction.
    pub fn confirm_bootstrap_ack_enqueued(
        &mut self,
        ack: &BootstrapAckV1,
        ciphertext_digest: [u8; 32],
        update_slot: u64,
    ) -> SecureResult {
        if update_slot < self.snapshot.last_update_slot {
            return Err(SecureCommunicationError::Conflict);
        }
        match self.snapshot.phase {
            MlsSessionPhase::BootstrapAwaitingAck => {
                self.validate_bootstrap_ack(ack)?;
                if self.snapshot.bootstrap_ack_ciphertext_digest != Some(ciphertext_digest) {
                    return Err(SecureCommunicationError::Conflict);
                }
                self.snapshot.bootstrap_digest = None;
                self.snapshot.last_update_slot = update_slot;
                self.snapshot.phase = MlsSessionPhase::Active;
                Ok(())
            }
            MlsSessionPhase::Active
                if self.snapshot.bootstrap_ack_ciphertext_digest == Some(ciphertext_digest) =>
            {
                Ok(())
            }
            _ => Err(SecureCommunicationError::Conflict),
        }
    }

    /// Accepts an authenticated BootstrapAck at the initiator. The digest is
    /// supplied by the orchestrator from the original MLS ciphertext so a
    /// duplicate can be recognized without attempting a second decryption.
    pub fn accept_bootstrap_ack(
        &mut self,
        ack: &BootstrapAckV1,
        ciphertext_digest: [u8; 32],
    ) -> SecureResult {
        if ciphertext_digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        match self.snapshot.phase {
            MlsSessionPhase::Active
                if self.snapshot.bootstrap_ack_ciphertext_digest == Some(ciphertext_digest) =>
            {
                return Ok(());
            }
            MlsSessionPhase::BootstrapAwaitingAck => {}
            _ => return Err(SecureCommunicationError::Conflict),
        }
        self.validate_bootstrap_ack(ack)?;
        // A previously bound digest denotes the recipient-side ACK. It must
        // never be accepted as an incoming ACK on the same state object.
        if self.snapshot.bootstrap_ack_ciphertext_digest.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        self.snapshot.bootstrap_ack_ciphertext_digest = Some(ciphertext_digest);
        self.snapshot.bootstrap_digest = None;
        self.snapshot.phase = MlsSessionPhase::Active;
        Ok(())
    }

    fn validate_bootstrap_ack(&self, ack: &BootstrapAckV1) -> SecureResult {
        if ack.epoch != self.snapshot.epoch
            || self.snapshot.bootstrap_digest != Some(ack.bundle_digest)
            || self.snapshot.transcript_hash != ack.transcript_hash
            || ack.bundle_digest.iter().all(|byte| *byte == 0)
            || ack.transcript_hash.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    pub fn bootstrap_transcript_hash(&self) -> Option<[u8; 32]> {
        if self.snapshot.phase == MlsSessionPhase::BootstrapAwaitingAck
            && !self.snapshot.transcript_hash.iter().all(|byte| *byte == 0)
        {
            Some(self.snapshot.transcript_hash)
        } else {
            None
        }
    }

    pub fn note_application_message(&mut self) -> SecureResult {
        if self.snapshot.phase != MlsSessionPhase::Active {
            return Err(SecureCommunicationError::Conflict);
        }
        self.snapshot.application_count = self
            .snapshot
            .application_count
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        Ok(())
    }

    pub fn update_due(&self, current_slot: u64) -> bool {
        self.snapshot.phase == MlsSessionPhase::Active
            && (current_slot < self.snapshot.last_update_slot
                || self.snapshot.application_count >= 100
                || current_slot.saturating_sub(self.snapshot.last_update_slot) >= 24 * 60)
    }

    pub fn prepare_local_commit(
        &mut self,
        commit: MlsHandshakeMessage,
    ) -> SecureResult<MlsCommitTicket> {
        if self.snapshot.phase != MlsSessionPhase::Active || !self.local_is_coordinator() {
            return Err(SecureCommunicationError::Conflict);
        }
        let digest = sha256(commit.as_bytes());
        if digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self.snapshot.last_commit_digest == Some(digest) {
            return Err(SecureCommunicationError::Conflict);
        }
        self.snapshot.pending_commit = Some(PendingCommit {
            owner: PendingCommitOwner::Local,
            base_epoch: self.snapshot.epoch,
            digest,
            ack_ciphertext_digest: None,
        });
        self.snapshot.phase = MlsSessionPhase::CommitPending;
        Ok(MlsCommitTicket {
            epoch: self.snapshot.epoch,
            digest,
            bytes: commit,
        })
    }

    /// Publishes the provider's local merge only after the exact Commit has
    /// entered a durable outbox transaction. The session advances to the new
    /// epoch but keeps ordinary application sends blocked until `CommitAckV1`
    /// is authenticated in that epoch.
    pub fn merge_local_commit_after_enqueue(
        &mut self,
        ticket: &MlsCommitTicket,
        output: MlsCommitOutput,
        update_slot: u64,
    ) -> SecureResult {
        let pending = self.validate_local_commit_ticket(ticket)?;
        let expected_epoch = pending
            .base_epoch
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        if ticket.epoch != pending.base_epoch
            || ticket.digest != pending.digest
            || output.next_epoch() != expected_epoch
            || update_slot < self.snapshot.last_update_slot
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.publish_local_commit_merge(output, pending, update_slot)
    }

    pub fn accept_remote_commit(
        &mut self,
        commit: &MlsHandshakeMessage,
        output: MlsCommitOutput,
    ) -> SecureResult<MlsCommitDisposition> {
        let digest = sha256(commit.as_bytes());
        if self.snapshot.phase == MlsSessionPhase::CommitAwaitingAck {
            if matches!(
                self.snapshot.pending_commit,
                Some(PendingCommit {
                    owner: PendingCommitOwner::Peer,
                    digest: pending_digest,
                    ..
                }) if pending_digest == digest
            ) {
                if output.next_epoch() != self.snapshot.epoch
                    || output.transcript_hash() != self.snapshot.transcript_hash
                {
                    self.snapshot.phase = MlsSessionPhase::Frozen;
                    return Err(SecureCommunicationError::Conflict);
                }
                return Ok(MlsCommitDisposition::Duplicate);
            }
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::Conflict);
        }
        if self.snapshot.phase == MlsSessionPhase::Active
            && self.snapshot.last_commit_digest == Some(digest)
        {
            if output.next_epoch() == self.snapshot.epoch
                && output.transcript_hash() == self.snapshot.transcript_hash
            {
                return Ok(MlsCommitDisposition::Duplicate);
            }
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::Conflict);
        }
        if self.snapshot.phase != MlsSessionPhase::Active || self.local_is_coordinator() {
            return Err(SecureCommunicationError::Conflict);
        }
        let next_epoch = self.snapshot.epoch.checked_add(1).ok_or_else(|| {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            SecureCommunicationError::InvalidState
        })?;
        if output.next_epoch() != next_epoch {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::Conflict);
        }
        if output.transcript_hash().iter().all(|byte| *byte == 0)
            || output.transcript_hash() == self.snapshot.transcript_hash
        {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::InvalidParameter);
        }
        self.snapshot.epoch = next_epoch;
        self.snapshot.transcript_hash = output.transcript_hash();
        self.snapshot.pending_commit = Some(PendingCommit {
            owner: PendingCommitOwner::Peer,
            base_epoch: next_epoch.saturating_sub(1),
            digest,
            ack_ciphertext_digest: None,
        });
        self.snapshot.phase = MlsSessionPhase::CommitAwaitingAck;
        Ok(MlsCommitDisposition::Applied)
    }

    pub fn pending_commit_ack(&self) -> SecureResult<CommitAckV1> {
        let pending = self.require_awaiting_commit(PendingCommitOwner::Peer)?;
        if pending.ack_ciphertext_digest.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(CommitAckV1 {
            epoch: self.snapshot.epoch,
            commit_digest: pending.digest,
            transcript_hash: self.snapshot.transcript_hash,
        })
    }

    /// Confirms that the receiver's exact encrypted CommitAck has been
    /// admitted to the durable outbox in the same transaction as this state.
    pub fn confirm_commit_ack_enqueued(
        &mut self,
        ack: &CommitAckV1,
        ack_ciphertext_digest: [u8; 32],
        update_slot: u64,
    ) -> SecureResult {
        let pending = self.validate_commit_ack(ack, PendingCommitOwner::Peer)?;
        if pending.ack_ciphertext_digest != Some(ack_ciphertext_digest)
            || update_slot < self.snapshot.last_update_slot
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.snapshot.pending_commit = None;
        self.snapshot.last_commit_digest = Some(pending.digest);
        self.snapshot.application_count = 0;
        self.snapshot.last_update_slot = update_slot;
        self.snapshot.phase = MlsSessionPhase::Active;
        Ok(())
    }

    /// Accepts the only application control allowed while the local member is
    /// waiting after merging its own Commit.
    pub fn accept_commit_ack(&mut self, ack: &CommitAckV1) -> SecureResult {
        let pending = self.validate_commit_ack(ack, PendingCommitOwner::Local)?;
        self.snapshot.pending_commit = None;
        self.snapshot.last_commit_digest = Some(pending.digest);
        self.snapshot.phase = MlsSessionPhase::Active;
        Ok(())
    }

    /// Reconciles a candidate loaded from durable storage. Any rollback,
    /// identity fork, or unexplained forward gap freezes the live session.
    pub fn reconcile_snapshot(&mut self, candidate: &MlsSessionSnapshot) -> SecureResult {
        if let Err(error) = candidate.validate_shape() {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(error);
        }
        if candidate.conversation_generation != self.snapshot.conversation_generation
            || candidate.local_certificate_hash != self.snapshot.local_certificate_hash
            || candidate.peer_certificate_hash != self.snapshot.peer_certificate_hash
        {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::Conflict);
        }
        if candidate.epoch < self.snapshot.epoch {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::RollbackDetected);
        }
        if candidate.epoch > self.snapshot.epoch {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::OutOfWindow);
        }
        if candidate.transcript_hash != self.snapshot.transcript_hash
            || candidate.phase != self.snapshot.phase
            || candidate.application_count != self.snapshot.application_count
            || candidate.last_update_slot != self.snapshot.last_update_slot
            || candidate.bootstrap_digest != self.snapshot.bootstrap_digest
            || candidate.bootstrap_ack_ciphertext_digest
                != self.snapshot.bootstrap_ack_ciphertext_digest
            || candidate.pending_commit != self.snapshot.pending_commit
            || candidate.last_commit_digest != self.snapshot.last_commit_digest
        {
            self.snapshot.phase = MlsSessionPhase::Frozen;
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    pub fn freeze(&mut self) {
        self.snapshot.phase = MlsSessionPhase::Frozen;
    }

    #[cfg(test)]
    pub(crate) fn tamper_snapshot_for_test(&mut self) {
        self.snapshot.transcript_hash = [0x5a; TRANSCRIPT_HASH_BYTES];
    }

    fn require_prepared_local_commit(&self) -> SecureResult<PendingCommit> {
        if self.snapshot.phase != MlsSessionPhase::CommitPending {
            return Err(SecureCommunicationError::Conflict);
        }
        let pending = self
            .snapshot
            .pending_commit
            .ok_or(SecureCommunicationError::InvalidState)?;
        if pending.owner != PendingCommitOwner::Local || pending.base_epoch != self.snapshot.epoch {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(pending)
    }

    fn require_awaiting_commit(&self, owner: PendingCommitOwner) -> SecureResult<PendingCommit> {
        if self.snapshot.phase != MlsSessionPhase::CommitAwaitingAck {
            return Err(SecureCommunicationError::Conflict);
        }
        let pending = self
            .snapshot
            .pending_commit
            .ok_or(SecureCommunicationError::InvalidState)?;
        if pending.owner != owner || pending.base_epoch.checked_add(1) != Some(self.snapshot.epoch)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(pending)
    }

    fn validate_local_commit_ticket(
        &self,
        ticket: &MlsCommitTicket,
    ) -> SecureResult<PendingCommit> {
        let pending = self.require_prepared_local_commit()?;
        if ticket.epoch != pending.base_epoch || ticket.digest != pending.digest {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(pending)
    }

    fn preflight_remote_commit(
        &self,
        commit: &MlsHandshakeMessage,
    ) -> SecureResult<RemoteCommitPreflight> {
        let digest = sha256(commit.as_bytes());
        if self.snapshot.phase == MlsSessionPhase::CommitAwaitingAck {
            return match self.snapshot.pending_commit {
                Some(PendingCommit {
                    owner: PendingCommitOwner::Peer,
                    digest: pending_digest,
                    ..
                }) if pending_digest == digest => Ok(RemoteCommitPreflight::Duplicate),
                _ => Err(SecureCommunicationError::Conflict),
            };
        }
        if self.snapshot.phase == MlsSessionPhase::Active
            && self.snapshot.last_commit_digest == Some(digest)
        {
            return Ok(RemoteCommitPreflight::Duplicate);
        }
        if self.snapshot.phase != MlsSessionPhase::Active || self.local_is_coordinator() {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(RemoteCommitPreflight::Process)
    }

    fn publish_local_commit_merge(
        &mut self,
        output: MlsCommitOutput,
        pending: PendingCommit,
        update_slot: u64,
    ) -> SecureResult {
        let expected_epoch = self
            .snapshot
            .epoch
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        if output.next_epoch() != expected_epoch
            || output.transcript_hash().iter().all(|byte| *byte == 0)
            || output.transcript_hash() == self.snapshot.transcript_hash
            || update_slot < self.snapshot.last_update_slot
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.snapshot.epoch = output.next_epoch();
        self.snapshot.transcript_hash = output.transcript_hash();
        self.snapshot.pending_commit = Some(pending);
        self.snapshot.application_count = 0;
        self.snapshot.last_update_slot = update_slot;
        self.snapshot.phase = MlsSessionPhase::CommitAwaitingAck;
        Ok(())
    }

    fn validate_commit_ack(
        &self,
        ack: &CommitAckV1,
        owner: PendingCommitOwner,
    ) -> SecureResult<PendingCommit> {
        let pending = self.require_awaiting_commit(owner)?;
        if ack.epoch != self.snapshot.epoch
            || ack.commit_digest != pending.digest
            || ack.transcript_hash != self.snapshot.transcript_hash
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(pending)
    }

    fn bind_commit_ack_ciphertext(
        &mut self,
        ack: &CommitAckV1,
        ciphertext_digest: [u8; 32],
    ) -> SecureResult {
        if ciphertext_digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        self.validate_commit_ack(ack, PendingCommitOwner::Peer)?;
        let pending = self
            .snapshot
            .pending_commit
            .as_mut()
            .ok_or(SecureCommunicationError::InvalidState)?;
        if pending.ack_ciphertext_digest.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        pending.ack_ciphertext_digest = Some(ciphertext_digest);
        Ok(())
    }
}

/// Orchestration facade that makes provider failures fail closed. It is
/// generic so the future OpenMLS adapter can be tested without changing the
/// transaction semantics.
pub struct MlsTwoMemberOrchestrator<P: MlsSessionProvider> {
    provider: P,
    state: MlsSessionState,
    /// Retains the exact ciphertext until the caller confirms durable enqueue.
    /// This permits an in-process retry without consuming a second ratchet
    /// generation; a process restart must recover the same bytes from the
    /// durable outbox before constructing a new provider session.
    bootstrap_ack_ticket: Option<MlsBootstrapAckTicket>,
    /// Retains the exact local Commit until durable enqueue is confirmed.
    commit_ticket: Option<MlsCommitTicket>,
    /// Retains the exact new-epoch CommitAck until durable enqueue is
    /// confirmed. This is required because encrypting a retry would consume
    /// another MLS sender generation.
    commit_ack_ticket: Option<MlsCommitAckTicket>,
}

impl<P: MlsSessionProvider> core::fmt::Debug for MlsTwoMemberOrchestrator<P> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsTwoMemberOrchestrator")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl<P: MlsSessionProvider> MlsTwoMemberOrchestrator<P> {
    pub fn new(provider: P, state: MlsSessionState) -> Self {
        Self {
            provider,
            state,
            bootstrap_ack_ticket: None,
            commit_ticket: None,
            commit_ack_ticket: None,
        }
    }

    pub fn state(&self) -> &MlsSessionState {
        &self.state
    }

    /// Freezes the state when an outer native boundary cannot safely publish
    /// the result of an operation that already advanced the provider.
    pub fn freeze_after_boundary_failure(&mut self) {
        self.state.freeze();
    }

    pub fn provider_mut(&mut self) -> &mut P {
        &mut self.provider
    }

    #[cfg(feature = "openmls-provider")]
    pub(crate) fn provider(&self) -> &P {
        &self.provider
    }

    /// Copies every exact control ticket that is still required for a retry.
    /// A missing ticket is meaningful and is preserved as `None`; callers must
    /// not synthesize a replacement ciphertext after restore.
    #[cfg(feature = "openmls-provider")]
    pub(crate) fn pending_wire_snapshot(&self) -> MlsPendingWireSnapshot {
        MlsPendingWireSnapshot {
            bootstrap_ack: self
                .bootstrap_ack_ticket
                .as_ref()
                .map(|ticket| ticket.wire.as_bytes().to_vec()),
            commit: self
                .commit_ticket
                .as_ref()
                .map(|ticket| ticket.bytes.as_bytes().to_vec()),
            commit_ack: self
                .commit_ack_ticket
                .as_ref()
                .map(|ticket| ticket.wire.as_bytes().to_vec()),
        }
    }

    /// Rebuilds provider-owned tickets from authenticated snapshot bytes.
    /// Every digest and phase relation is checked before a ticket becomes
    /// usable, preventing a restore from advancing a ratchet on a substituted
    /// or truncated wire object.
    #[cfg(feature = "openmls-provider")]
    pub(crate) fn restore_pending_wire_snapshot(
        &mut self,
        pending: MlsPendingWireSnapshot,
    ) -> SecureResult {
        if self.bootstrap_ack_ticket.is_some()
            || self.commit_ticket.is_some()
            || self.commit_ack_ticket.is_some()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        // Commit ownership is bound to the base epoch because coordination
        // rotates after a successful merge. Checking the advanced epoch would
        // reject a valid local Commit and admit a role-swapped snapshot.
        let pending_owner_is_local = self.state.pending_commit_is_local();
        let base_coordinator_is_local = self.state.pending_commit_base_coordinator_is_local()?;
        match self.state.phase() {
            MlsSessionPhase::CommitPending
                if pending_owner_is_local != Some(true)
                    || base_coordinator_is_local != Some(true) =>
            {
                return Err(SecureCommunicationError::Conflict);
            }
            MlsSessionPhase::CommitAwaitingAck => {
                let Some(owner_is_local) = pending_owner_is_local else {
                    return Err(SecureCommunicationError::InvalidState);
                };
                if Some(owner_is_local) != base_coordinator_is_local {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
            _ => {}
        }
        if pending.commit.is_some() && pending_owner_is_local != Some(true) {
            return Err(SecureCommunicationError::Conflict);
        }
        if pending.commit_ack.is_some() && pending_owner_is_local != Some(false) {
            return Err(SecureCommunicationError::Conflict);
        }
        if let Some(bytes) = pending.bootstrap_ack {
            let wire = MlsWireMessage::new(&bytes)?;
            let digest = sha256(&bytes);
            if self.state.bootstrap_ack_ciphertext_digest() != Some(digest) {
                return Err(SecureCommunicationError::Conflict);
            }
            let ack = self.state.bootstrap_ack_for_restore()?;
            self.bootstrap_ack_ticket = Some(MlsBootstrapAckTicket {
                ack,
                wire,
                wire_digest: digest,
            });
        } else if self.state.phase() == MlsSessionPhase::BootstrapAwaitingAck
            && self.state.bootstrap_ack_ciphertext_digest().is_some()
        {
            return Err(SecureCommunicationError::Conflict);
        }

        if let Some(bytes) = pending.commit {
            let bytes_message = MlsHandshakeMessage::new(&bytes)?;
            let digest = sha256(&bytes);
            let (epoch, expected_digest) = self.state.local_commit_for_restore()?;
            if digest != expected_digest {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
            self.commit_ticket = Some(MlsCommitTicket {
                epoch,
                digest,
                bytes: bytes_message,
            });
        } else if self.state.phase() == MlsSessionPhase::CommitPending {
            return Err(SecureCommunicationError::Conflict);
        }

        if let Some(bytes) = pending.commit_ack {
            let wire = MlsWireMessage::new(&bytes)?;
            let digest = sha256(&bytes);
            if self.state.pending_commit_ack_ciphertext_digest() != Some(digest) {
                return Err(SecureCommunicationError::Conflict);
            }
            let ack = self.state.commit_ack_for_restore()?;
            self.commit_ack_ticket = Some(MlsCommitAckTicket {
                ack,
                wire,
                wire_digest: digest,
            });
        } else if self.state.phase() == MlsSessionPhase::CommitAwaitingAck
            && self.state.pending_commit_ack_ciphertext_digest().is_some()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    fn freeze_error<T>(&mut self, error: SecureCommunicationError) -> SecureResult<T> {
        self.state.freeze();
        Err(error)
    }

    pub fn prepare_bootstrap(
        &mut self,
        local: &MlsCredentialBinding,
        peer_key_package: &[u8],
        invitation_id: [u8; 16],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<BootstrapBundleV1> {
        if self.state.phase() != MlsSessionPhase::PendingBootstrap {
            return Err(SecureCommunicationError::Conflict);
        }
        if nonzero_id(&invitation_id).is_err() || nonzero_id(&key_package_ref).is_err() {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let output = match self
            .provider
            .create_two_member_bootstrap(local, peer_key_package)
        {
            Ok(output) => output,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        if let Err(error) = output.validate() {
            return self.freeze_error(error);
        }
        if output.epoch() != self.state.epoch() {
            return self.freeze_error(SecureCommunicationError::Conflict);
        }
        let welcome = match MlsHandshakeMessage::new(output.welcome().as_bytes()) {
            Ok(value) => value,
            Err(error) => return self.freeze_error(error),
        };
        let bundle = match BootstrapBundleV1::new(invitation_id, key_package_ref, welcome, None) {
            Ok(bundle) => bundle,
            Err(error) => return self.freeze_error(error),
        };
        let digest = match bundle.digest() {
            Ok(value) => value,
            Err(error) => return self.freeze_error(error),
        };
        if let Err(error) = self
            .state
            .mark_bootstrap_prepared_with_transcript(digest, output.transcript_hash())
        {
            return self.freeze_error(error);
        }
        Ok(bundle)
    }

    pub fn join_bootstrap(
        &mut self,
        local: &MlsCredentialBinding,
        bundle: &BootstrapBundleV1,
    ) -> SecureResult {
        if self.state.phase() != MlsSessionPhase::PendingBootstrap {
            return Err(SecureCommunicationError::Conflict);
        }
        let digest = match bundle.digest() {
            Ok(value) => value,
            Err(error) => return self.freeze_error(error),
        };
        let output = match self
            .provider
            .join_two_member_bootstrap(local, bundle.welcome())
        {
            Ok(output) => output,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        if output.epoch() != self.state.epoch()
            || output.transcript_hash().iter().all(|byte| *byte == 0)
        {
            return self.freeze_error(SecureCommunicationError::Conflict);
        }
        if let Err(error) = self
            .state
            .mark_bootstrap_prepared_with_transcript(digest, output.transcript_hash())
        {
            return self.freeze_error(error);
        }
        Ok(())
    }

    /// Test-only metadata shortcut for provider-ordering tests. Production
    /// adapters must use the encrypted BootstrapAck barrier below.
    #[cfg(test)]
    fn acknowledge_bootstrap(
        &mut self,
        bundle_digest: [u8; 32],
        transcript_hash: [u8; 32],
    ) -> SecureResult {
        match self
            .state
            .acknowledge_bootstrap(bundle_digest, transcript_hash)
        {
            Ok(()) => Ok(()),
            Err(error) => self.freeze_error(error),
        }
    }

    /// Encrypts the one BootstrapAck control message for the joined group.
    /// The generated ticket is cached so repeated calls return the same
    /// ciphertext rather than advancing the MLS sender twice.
    pub fn prepare_bootstrap_ack(&mut self) -> SecureResult<MlsBootstrapAckTicket> {
        if let Some(ticket) = &self.bootstrap_ack_ticket {
            return Ok(ticket.clone());
        }
        let ack = self.state.pending_bootstrap_ack()?;
        let control = ControlMessageV1::BootstrapAck(ack.clone());
        let application = ApplicationMessageV1::new_control(
            self.state.conversation_generation(),
            control,
            RetentionPolicy::Ephemeral,
        )?;
        let plaintext = zeroize::Zeroizing::new(application.encode()?);
        let wire = match self.provider.encrypt_application(&plaintext) {
            Ok(message) => message,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        if wire.as_bytes().is_empty() || wire.as_bytes().len() > MAX_MLS_WIRE_BYTES {
            return self.freeze_error(SecureCommunicationError::InvalidLength);
        }
        let wire_digest = sha256(wire.as_bytes());
        if let Err(error) = self.state.bind_bootstrap_ack_ciphertext(&ack, wire_digest) {
            return self.freeze_error(error);
        }
        let ticket = MlsBootstrapAckTicket {
            ack,
            wire,
            wire_digest,
        };
        self.bootstrap_ack_ticket = Some(ticket.clone());
        Ok(ticket)
    }

    /// Publishes the joined member's active state only after the caller has
    /// durably enqueued the exact ticket bytes.
    pub fn confirm_bootstrap_ack_enqueued(
        &mut self,
        ticket: &MlsBootstrapAckTicket,
        update_slot: u64,
    ) -> SecureResult {
        let result = self.state.confirm_bootstrap_ack_enqueued(
            ticket.ack(),
            ticket.wire_digest(),
            update_slot,
        );
        match result {
            Ok(()) => {
                self.bootstrap_ack_ticket = None;
                Ok(())
            }
            Err(error) => self.freeze_error(error),
        }
    }

    /// Decrypts and admits the initiator's BootstrapAck. Once the state has
    /// already accepted the exact ciphertext, a duplicate is acknowledged by
    /// digest before provider decryption so retired sender generations are not
    /// resurrected.
    pub fn receive_bootstrap_ack(&mut self, message: &MlsWireMessage) -> SecureResult {
        let wire_digest = sha256(message.as_bytes());
        if self.state.phase() == MlsSessionPhase::Active
            && self.state.bootstrap_ack_ciphertext_digest() == Some(wire_digest)
        {
            return Ok(());
        }
        if self.state.phase() != MlsSessionPhase::BootstrapAwaitingAck {
            return Err(SecureCommunicationError::Conflict);
        }
        let plaintext = match self.provider.decrypt_application(message) {
            Ok(plaintext) => plaintext,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        let application = match ApplicationMessageV1::decode(&plaintext) {
            Ok(application) => application,
            Err(error) => return self.freeze_error(error),
        };
        if application.conversation_generation != self.state.conversation_generation()
            || application.kind != MessageKind::BootstrapAck
        {
            return self.freeze_error(SecureCommunicationError::Conflict);
        }
        let control = match application.decoded_control() {
            Ok(Some(ControlMessageV1::BootstrapAck(ack))) => ack,
            Ok(_) => return self.freeze_error(SecureCommunicationError::Conflict),
            Err(error) => return self.freeze_error(error),
        };
        match self.state.accept_bootstrap_ack(&control, wire_digest) {
            Ok(()) => Ok(()),
            Err(error) => self.freeze_error(error),
        }
    }

    pub fn send_application(&mut self, plaintext: &[u8]) -> SecureResult<MlsWireMessage> {
        if self.state.phase() != MlsSessionPhase::Active
            || plaintext.is_empty()
            || plaintext.len() > MAX_APPLICATION_BYTES
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let message = match self.provider.encrypt_application(plaintext) {
            Ok(message) => message,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        if message.as_bytes().is_empty() || message.as_bytes().len() > MAX_MLS_WIRE_BYTES {
            return self.freeze_error(SecureCommunicationError::InvalidLength);
        }
        if let Err(error) = self.state.note_application_message() {
            return self.freeze_error(error);
        }
        Ok(message)
    }

    pub fn receive_application(
        &mut self,
        message: &MlsWireMessage,
    ) -> SecureResult<zeroize::Zeroizing<Vec<u8>>> {
        if self.state.phase() != MlsSessionPhase::Active {
            return Err(SecureCommunicationError::Conflict);
        }
        match self.provider.decrypt_application(message) {
            Ok(plaintext) => {
                if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
                    return self.freeze_error(SecureCommunicationError::InvalidLength);
                }
                self.state.note_application_message()?;
                Ok(plaintext)
            }
            Err(error) if P::is_replay_error(&error) => {
                Err(SecureCommunicationError::ReplayDetected)
            }
            Err(_) => self.freeze_error(SecureCommunicationError::CryptoFailure),
        }
    }

    pub fn prepare_update(&mut self) -> SecureResult<MlsCommitTicket> {
        if let Some(ticket) = &self.commit_ticket {
            return Ok(ticket.clone());
        }
        // A pending state without the exact ticket can only happen after a
        // provider/object was copied or partially restored. Generating a new
        // Commit here could fork the sender ratchet, so fail closed.
        if self.state.phase() == MlsSessionPhase::CommitPending {
            return Err(SecureCommunicationError::Conflict);
        }
        if self.state.phase() != MlsSessionPhase::Active || !self.state.local_is_coordinator() {
            return Err(SecureCommunicationError::Conflict);
        }
        let commit = match self.provider.prepare_self_update() {
            Ok(commit) => commit,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        match self.state.prepare_local_commit(commit) {
            Ok(ticket) => {
                self.commit_ticket = Some(ticket.clone());
                Ok(ticket)
            }
            Err(error) => self.freeze_error(error),
        }
    }

    /// Confirms that the exact local Commit returned by [`Self::prepare_update`]
    /// was durably admitted to the outbox, then advances the provider and
    /// metadata state together. A digest mismatch never reaches the provider.
    pub fn confirm_local_commit_enqueued(
        &mut self,
        commit_digest: [u8; 32],
        update_slot: u64,
    ) -> SecureResult {
        let ticket = self
            .commit_ticket
            .clone()
            .ok_or(SecureCommunicationError::Conflict)?;
        if ticket.digest() != commit_digest {
            return Err(SecureCommunicationError::Conflict);
        }
        self.merge_local_commit_after_enqueue(ticket, update_slot)
    }

    pub fn process_remote_commit(
        &mut self,
        commit: &MlsHandshakeMessage,
    ) -> SecureResult<MlsCommitDisposition> {
        match self.state.preflight_remote_commit(commit) {
            Ok(RemoteCommitPreflight::Duplicate) => return Ok(MlsCommitDisposition::Duplicate),
            Ok(RemoteCommitPreflight::Process) => {}
            Err(error) => return Err(error),
        }
        let output = match self.provider.process_remote_commit(commit) {
            Ok(output) => output,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        match self.state.accept_remote_commit(commit, output) {
            Ok(MlsCommitDisposition::Applied) => Ok(MlsCommitDisposition::Applied),
            Ok(MlsCommitDisposition::Duplicate) => {
                self.freeze_error(SecureCommunicationError::Conflict)
            }
            Err(error) => self.freeze_error(error),
        }
    }

    pub fn merge_local_commit_after_enqueue(
        &mut self,
        ticket: MlsCommitTicket,
        update_slot: u64,
    ) -> SecureResult {
        self.state.validate_local_commit_ticket(&ticket)?;
        let output = match self.provider.merge_local_commit() {
            Ok(output) => output,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        match self
            .state
            .merge_local_commit_after_enqueue(&ticket, output, update_slot)
        {
            Ok(()) => {
                self.commit_ticket = None;
                Ok(())
            }
            Err(error) => self.freeze_error(error),
        }
    }

    /// Creates the one allowed new-epoch application message while a remote
    /// Commit is awaiting acknowledgement. The exact ciphertext must be
    /// durably enqueued and then confirmed with the returned ticket.
    pub fn prepare_commit_ack(&mut self) -> SecureResult<MlsCommitAckTicket> {
        if let Some(ticket) = &self.commit_ack_ticket {
            return Ok(ticket.clone());
        }
        let ack = self.state.pending_commit_ack()?;
        let control = ControlMessageV1::CommitAck(ack.clone());
        let application = ApplicationMessageV1::new_control(
            self.state.conversation_generation(),
            control,
            RetentionPolicy::Ephemeral,
        )?;
        let plaintext = zeroize::Zeroizing::new(application.encode()?);
        let wire = match self.provider.encrypt_application(&plaintext) {
            Ok(message) => message,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        if wire.as_bytes().is_empty() || wire.as_bytes().len() > MAX_MLS_WIRE_BYTES {
            return self.freeze_error(SecureCommunicationError::InvalidLength);
        }
        let wire_digest = sha256(wire.as_bytes());
        if let Err(error) = self.state.bind_commit_ack_ciphertext(&ack, wire_digest) {
            return self.freeze_error(error);
        }
        let ticket = MlsCommitAckTicket {
            ack,
            wire,
            wire_digest,
        };
        self.commit_ack_ticket = Some(ticket.clone());
        Ok(ticket)
    }

    pub fn confirm_commit_ack_enqueued(
        &mut self,
        ticket: &MlsCommitAckTicket,
        update_slot: u64,
    ) -> SecureResult {
        let result =
            self.state
                .confirm_commit_ack_enqueued(ticket.ack(), ticket.wire_digest(), update_slot);
        match result {
            Ok(()) => {
                self.commit_ack_ticket = None;
                Ok(())
            }
            Err(error) => self.freeze_error(error),
        }
    }

    /// Decrypts and validates a typed CommitAck while ordinary application
    /// receive remains blocked. A valid ACK activates the locally merged
    /// epoch; any authenticated protocol mismatch freezes the session.
    pub fn receive_commit_ack(&mut self, message: &MlsWireMessage) -> SecureResult {
        self.state
            .require_awaiting_commit(PendingCommitOwner::Local)?;
        let plaintext = match self.provider.decrypt_application(message) {
            Ok(plaintext) => plaintext,
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        let application = match ApplicationMessageV1::decode(&plaintext) {
            Ok(application) => application,
            Err(error) => return self.freeze_error(error),
        };
        if application.conversation_generation != self.state.conversation_generation()
            || application.kind != MessageKind::CommitAck
        {
            return self.freeze_error(SecureCommunicationError::Conflict);
        }
        let control = match application.decoded_control() {
            Ok(Some(ControlMessageV1::CommitAck(ack))) => ack,
            Ok(_) => return self.freeze_error(SecureCommunicationError::Conflict),
            Err(error) => return self.freeze_error(error),
        };
        match self.state.accept_commit_ack(&control) {
            Ok(()) => Ok(()),
            Err(error) => self.freeze_error(error),
        }
    }

    pub fn export_epoch_secret(
        &mut self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> SecureResult<zeroize::Zeroizing<Vec<u8>>> {
        if self.state.phase() != MlsSessionPhase::Active {
            return Err(SecureCommunicationError::Conflict);
        }
        if label.is_empty()
            || label.len() > MAX_EXPORT_LABEL_BYTES
            || context.len() > MAX_EXPORT_CONTEXT_BYTES
            || length == 0
            || length > MAX_EXPORT_SECRET_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        match self.provider.export_epoch_secret(label, context, length) {
            Ok(secret) if secret.len() == length => Ok(secret),
            Ok(_) => self.freeze_error(SecureCommunicationError::InvalidLength),
            Err(_) => self.freeze_error(SecureCommunicationError::CryptoFailure),
        }
    }
}

fn put_optional_digest(writer: &mut Writer, value: Option<&[u8; 32]>) -> SecureResult {
    match value {
        Some(value) => {
            writer.put_u8(1)?;
            writer.put_fixed(value)
        }
        None => writer.put_u8(0),
    }
}

fn read_optional_digest(reader: &mut Reader<'_>) -> SecureResult<Option<[u8; 32]>> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(reader.fixed()?)),
        _ => Err(SecureCommunicationError::NonCanonical),
    }
}

fn read_pending_commit(reader: &mut Reader<'_>) -> SecureResult<Option<PendingCommit>> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(PendingCommit {
            owner: PendingCommitOwner::try_from(reader.u8()?)?,
            base_epoch: reader.u64()?,
            digest: reader.fixed()?,
            ack_ciphertext_digest: read_optional_digest(reader)?,
        })),
        _ => Err(SecureCommunicationError::NonCanonical),
    }
}

fn validate_session_identity(
    conversation_generation: &[u8; 16],
    local_certificate_hash: &[u8; 32],
    peer_certificate_hash: &[u8; 32],
) -> SecureResult {
    nonzero_id(conversation_generation)?;
    nonzero_id(local_certificate_hash)?;
    nonzero_id(peer_certificate_hash)?;
    if local_certificate_hash == peer_certificate_hash {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(())
}

#[cfg(test)]
#[path = "session_state_tests.rs"]
mod tests;
