//! A bounded two-member MLS orchestration probe.
//!
//! This module is deliberately kept in the isolated candidate crate. It
//! exercises the OpenMLS API and the application-level coordination rules
//! without crossing into the default product feature graph, native ABI,
//! network, or persistent storage. It is evidence for Phase 1 design decisions,
//! not a production-ready session implementation.

use openmls::{
    credentials::{BasicCredential, CredentialWithKey},
    prelude::{
        ContentType, KeyPackageBundle, KeyPackageRef, LeafNodeParameters, MlsGroup,
        MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
        PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage, Sender,
        StagedWelcome,
    },
};
use openmls_traits::{crypto::OpenMlsCrypto as _, storage::StorageProvider};
use thiserror::Error;
use tls_codec::{Deserialize as _, Serialize as _};
use zeroize::Zeroizing;

use crate::openmls_probe::{
    REQUIRED_CIPHERSUITE, inspect_key_package, provider_supports_required_ciphersuite,
};
use crate::strict_provider::{StrictOpenMlsProvider, StrictSigner};

/// Maximum identity bytes accepted by the probe's application credential
/// policy. The product certificate codec will provide a stricter canonical
/// bound when it is integrated.
pub const MAX_IDENTITY_BYTES: usize = 512;

/// Maximum serialized MLS message accepted by this probe.
pub const MAX_WIRE_BYTES: usize = 256 * 1024;

/// Maximum application payload accepted before OpenMLS encryption.
pub const MAX_APPLICATION_BYTES: usize = 64 * 1024;

/// The only roles used by the first product session profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberRole {
    Initiator,
    Recipient,
}

impl MemberRole {
    fn opposite(self) -> Self {
        match self {
            Self::Initiator => Self::Recipient,
            Self::Recipient => Self::Initiator,
        }
    }
}

/// Result of delivering a commit to the remote member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitDisposition {
    Applied,
    Duplicate,
}

/// The exact bytes required by the product bootstrap contract. The Welcome
/// carries the ratchet-tree extension; neither an external tree nor the Add
/// Commit is duplicated into `BootstrapBundleV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapEvidence {
    pub welcome: Vec<u8>,
    pub key_package_ref: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingRoleState {
    Initiator,
    Recipient,
}

impl From<MemberRole> for PendingRoleState {
    fn from(value: MemberRole) -> Self {
        match value {
            MemberRole::Initiator => Self::Initiator,
            MemberRole::Recipient => Self::Recipient,
        }
    }
}

impl PendingRoleState {
    fn role(self) -> MemberRole {
        match self {
            Self::Initiator => MemberRole::Initiator,
            Self::Recipient => MemberRole::Recipient,
        }
    }
}

#[derive(Debug)]
struct PendingCommit {
    role: PendingRoleState,
    epoch: u64,
    bytes: Vec<u8>,
    owner_merged: bool,
    receiver_merged: bool,
    ack_bytes: Option<Vec<u8>>,
}

#[derive(Debug)]
struct Participant {
    identity: Vec<u8>,
    signature_key: Vec<u8>,
    provider: StrictOpenMlsProvider,
    signer: StrictSigner,
    group: MlsGroup,
    last_application: Option<Vec<u8>>,
    last_commit: Option<Vec<u8>>,
}

/// Errors intentionally contain categories only. OpenMLS/provider details are
/// not returned because they can include implementation-specific information
/// that should not become a UI or log oracle.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum TwoMemberError {
    #[error("identity is empty, duplicated, or exceeds the bounded credential policy")]
    InvalidIdentity,
    #[error("the required MLS ciphersuite is unavailable")]
    UnsupportedCiphersuite,
    #[error("input exceeds the bounded MLS wire or application limit")]
    BoundedInput,
    #[error("MLS wire encoding or decoding was rejected")]
    WireRejected,
    #[error("OpenMLS rejected the operation")]
    MlsRejected,
    #[error("the application credential policy rejected the member")]
    CredentialRejected,
    #[error("the message type is not valid for this operation")]
    UnexpectedMessage,
    #[error("the deterministic coordinator is the only member allowed to update")]
    NotCoordinator,
    #[error("a commit is already pending and must be resolved first")]
    PendingCommit,
    #[error("the commit is stale, duplicated, or from the wrong epoch")]
    StaleCommit,
    #[error("the application message was already accepted")]
    ReplayRejected,
    #[error("the two local group views are not synchronized")]
    Unsynchronized,
    #[error("the session is frozen after an MLS processing failure")]
    Frozen,
}

/// A pure-Rust, in-memory two-member MLS session used to prove the Phase 1
/// orchestration rules.
#[derive(Debug)]
pub struct TwoMemberSession {
    initiator: Participant,
    recipient: Participant,
    pending_commit: Option<PendingCommit>,
    recent_commit: Option<Vec<u8>>,
    frozen: bool,
}

impl TwoMemberSession {
    /// Create a group, add the recipient with one validated KeyPackage, and
    /// join through the same Welcome-only contract used by the product.
    pub fn create(
        initiator_identity: &[u8],
        recipient_identity: &[u8],
    ) -> Result<(Self, BootstrapEvidence), TwoMemberError> {
        validate_identity(initiator_identity)?;
        validate_identity(recipient_identity)?;
        if initiator_identity == recipient_identity {
            return Err(TwoMemberError::InvalidIdentity);
        }

        let initiator_material = MemberMaterial::new(initiator_identity)?;
        let recipient_material = MemberMaterial::new(recipient_identity)?;
        if !provider_supports_required_ciphersuite(initiator_material.provider.crypto())
            || !provider_supports_required_ciphersuite(recipient_material.provider.crypto())
        {
            return Err(TwoMemberError::UnsupportedCiphersuite);
        }

        let group_config = create_group_config();
        let mut initiator_group = MlsGroup::new(
            &initiator_material.provider,
            &initiator_material.signer,
            &group_config,
            initiator_material.credential,
        )
        .map_err(|_| TwoMemberError::MlsRejected)?;

        let (recipient_key_package, key_package_hash_ref, key_package_ref) =
            build_recipient_key_package(&recipient_material)?;

        let (commit, welcome, _group_info) = initiator_group
            .add_members(
                &initiator_material.provider,
                &initiator_material.signer,
                &[recipient_key_package.key_package().clone()],
            )
            .map_err(|_| TwoMemberError::MlsRejected)?;
        initiator_group
            .merge_pending_commit(&initiator_material.provider)
            .map_err(|_| TwoMemberError::MlsRejected)?;

        let commit_bytes = commit
            .to_bytes()
            .map_err(|_| TwoMemberError::WireRejected)?;
        let welcome_bytes = welcome
            .to_bytes()
            .map_err(|_| TwoMemberError::WireRejected)?;
        validate_commit_wire(&commit_bytes, initiator_group.epoch().as_u64() - 1)?;

        let recipient_group = join_recipient_group(
            &recipient_material.provider,
            &key_package_hash_ref,
            &welcome_bytes,
        )?;
        let initiator_signature_key = initiator_material.signer.to_public_vec();
        let recipient_signature_key = recipient_material.signer.to_public_vec();

        let initiator = Participant {
            identity: initiator_identity.to_vec(),
            signature_key: initiator_signature_key,
            provider: initiator_material.provider,
            signer: initiator_material.signer,
            group: initiator_group,
            last_application: None,
            last_commit: None,
        };
        let recipient = Participant {
            identity: recipient_identity.to_vec(),
            signature_key: recipient_signature_key,
            provider: recipient_material.provider,
            signer: recipient_material.signer,
            group: recipient_group,
            last_application: None,
            last_commit: None,
        };
        let session = Self {
            initiator,
            recipient,
            pending_commit: None,
            recent_commit: None,
            frozen: false,
        };
        session.validate_group_views()?;
        Ok((
            session,
            BootstrapEvidence {
                welcome: welcome_bytes,
                key_package_ref,
            },
        ))
    }

    /// Return the current epoch of each local group view.
    pub fn epochs(&self) -> (u64, u64) {
        (
            self.initiator.group.epoch().as_u64(),
            self.recipient.group.epoch().as_u64(),
        )
    }

    /// Whether both local views are at the same epoch and no commit is staged.
    pub fn synchronized(&self) -> bool {
        !self.frozen
            && self.pending_commit.is_none()
            && self.epochs().0 == self.epochs().1
            && self.group_views_match()
    }

    /// Whether a failed MLS processing attempt has put the session into the
    /// fail-closed state. Recovery is intentionally outside this probe.
    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Return the deterministic coordinator for an epoch. The ordering is
    /// over the canonical application credential identity bytes, matching the
    /// design rule used by the product protocol.
    pub fn coordinator_for_epoch(&self, epoch: u64) -> MemberRole {
        let first_is_initiator = self.initiator.identity <= self.recipient.identity;
        let lower = if first_is_initiator {
            MemberRole::Initiator
        } else {
            MemberRole::Recipient
        };
        if epoch.is_multiple_of(2) {
            lower
        } else {
            lower.opposite()
        }
    }

    /// Return the coordinator for the synchronized current epoch.
    pub fn coordinator(&self) -> Result<MemberRole, TwoMemberError> {
        if !self.synchronized() {
            return Err(TwoMemberError::Unsynchronized);
        }
        Ok(self.coordinator_for_epoch(self.epochs().0))
    }

    /// Confirm that both members derive the same bounded exporter output.
    /// The secret is compared in zeroizing buffers and is never returned.
    pub fn exporter_matches(&self) -> Result<bool, TwoMemberError> {
        self.ensure_not_frozen()?;
        if !self.synchronized() {
            return Err(TwoMemberError::Unsynchronized);
        }
        let left = Zeroizing::new(
            self.initiator
                .group
                .export_secret(
                    self.initiator.provider.crypto(),
                    "cvt-phase1-exporter",
                    b"bootstrap",
                    32,
                )
                .map_err(|_| TwoMemberError::MlsRejected)?,
        );
        let right = Zeroizing::new(
            self.recipient
                .group
                .export_secret(
                    self.recipient.provider.crypto(),
                    "cvt-phase1-exporter",
                    b"bootstrap",
                    32,
                )
                .map_err(|_| TwoMemberError::MlsRejected)?,
        );
        Ok(left == right)
    }

    /// Encrypt one bounded application payload for the selected member.
    /// New application messages are blocked while a commit is unresolved.
    pub fn send_application(
        &mut self,
        sender: MemberRole,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TwoMemberError> {
        self.ensure_not_frozen()?;
        if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
            return Err(TwoMemberError::BoundedInput);
        }
        if !self.synchronized() {
            return Err(TwoMemberError::Unsynchronized);
        }
        let result = (|| {
            let participant = self.participant_mut(sender);
            let message = participant
                .group
                .create_message(&participant.provider, &participant.signer, plaintext)
                .map_err(|_| TwoMemberError::MlsRejected)?;
            message.to_bytes().map_err(|_| TwoMemberError::WireRejected)
        })();
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(error) => {
                self.frozen = true;
                return Err(error);
            }
        };
        if let Err(error) = check_wire_bound(&bytes) {
            self.frozen = true;
            return Err(error);
        }
        Ok(bytes)
    }

    /// Authenticate and decrypt one application message at the opposite
    /// member. Exact duplicate bytes are rejected before touching MLS state.
    pub fn receive_application(
        &mut self,
        receiver: MemberRole,
        bytes: &[u8],
    ) -> Result<Vec<u8>, TwoMemberError> {
        self.ensure_not_frozen()?;
        check_wire_bound(bytes)?;
        let protocol = decode_protocol(bytes)?;
        if protocol.content_type() != ContentType::Application {
            return Err(TwoMemberError::UnexpectedMessage);
        }
        let expected_sender = receiver.opposite();
        let expected_identity = self.identity(expected_sender).to_vec();
        let expected_signature_key = self.participant(expected_sender).signature_key.clone();
        let participant = self.participant_mut(receiver);
        if participant.last_application.as_deref() == Some(bytes) {
            return Err(TwoMemberError::ReplayRejected);
        }
        let processed = match participant
            .group
            .process_message(&participant.provider, protocol)
        {
            Ok(processed) => processed,
            Err(_) => {
                self.frozen = true;
                return Err(TwoMemberError::MlsRejected);
            }
        };
        if let Err(error) = validate_processed_sender(
            &processed,
            &participant.group,
            &expected_identity,
            &expected_signature_key,
        ) {
            self.frozen = true;
            return Err(error);
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                let plaintext = application.into_bytes();
                if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
                    self.frozen = true;
                    return Err(TwoMemberError::BoundedInput);
                }
                participant.last_application = Some(bytes.to_vec());
                Ok(plaintext)
            }
            _ => {
                self.frozen = true;
                Err(TwoMemberError::UnexpectedMessage)
            }
        }
    }

    /// Stage one self-update commit. Only the deterministic coordinator may
    /// create it, and there can be at most one pending commit.
    pub fn prepare_update(&mut self, sender: MemberRole) -> Result<Vec<u8>, TwoMemberError> {
        self.ensure_not_frozen()?;
        if self.pending_commit.is_some() {
            return Err(TwoMemberError::PendingCommit);
        }
        if !self.synchronized() {
            return Err(TwoMemberError::Unsynchronized);
        }
        let epoch = self.epochs().0;
        if self.coordinator_for_epoch(epoch) != sender {
            return Err(TwoMemberError::NotCoordinator);
        }
        let result = (|| {
            let participant = self.participant_mut(sender);
            let leaf = participant
                .group
                .own_leaf_node()
                .ok_or(TwoMemberError::MlsRejected)?;
            let parameters = LeafNodeParameters::builder()
                .with_credential_with_key(CredentialWithKey::from(leaf))
                .with_capabilities(leaf.capabilities().clone())
                .with_extensions(leaf.extensions().clone())
                .build();
            let bundle = participant
                .group
                .self_update(&participant.provider, &participant.signer, parameters)
                .map_err(|_| TwoMemberError::MlsRejected)?;
            bundle
                .into_commit()
                .to_bytes()
                .map_err(|_| TwoMemberError::WireRejected)
        })();
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(error) => {
                self.frozen = true;
                return Err(error);
            }
        };
        if let Err(error) = check_wire_bound(&bytes) {
            self.frozen = true;
            return Err(error);
        }
        if let Err(error) = validate_commit_wire(&bytes, epoch) {
            self.frozen = true;
            return Err(error);
        }
        self.pending_commit = Some(PendingCommit {
            role: sender.into(),
            epoch,
            bytes: bytes.clone(),
            owner_merged: false,
            receiver_merged: false,
            ack_bytes: None,
        });
        Ok(bytes)
    }

    /// Process and merge a remote coordinator commit. The commit is only
    /// accepted after OpenMLS validation and the application credential check.
    pub fn receive_update(
        &mut self,
        receiver: MemberRole,
        bytes: &[u8],
    ) -> Result<CommitDisposition, TwoMemberError> {
        self.ensure_not_frozen()?;
        check_wire_bound(bytes)?;
        if self.recent_commit.as_deref() == Some(bytes)
            || self.participant(receiver).last_commit.as_deref() == Some(bytes)
        {
            return Ok(CommitDisposition::Duplicate);
        }
        let pending_matches = self.pending_commit.as_ref().is_some_and(|pending| {
            pending.role.role() != receiver && pending.owner_merged && !pending.receiver_merged
        });
        if !pending_matches {
            return Err(TwoMemberError::StaleCommit);
        }
        let protocol = decode_protocol(bytes)?;
        if protocol.content_type() != ContentType::Commit {
            return Err(TwoMemberError::UnexpectedMessage);
        }
        let current_epoch = self.participant(receiver).group.epoch().as_u64();
        if protocol.epoch().as_u64() != current_epoch {
            return Err(TwoMemberError::StaleCommit);
        }
        let expected_sender = self.coordinator_for_epoch(current_epoch);
        if expected_sender == receiver {
            return Err(TwoMemberError::NotCoordinator);
        }
        let expected_identity = self.identity(expected_sender).to_vec();
        let expected_signature_key = self.participant(expected_sender).signature_key.clone();
        let initiator_identity = self.initiator.identity.clone();
        let recipient_identity = self.recipient.identity.clone();
        let initiator_signature_key = self.initiator.signature_key.clone();
        let recipient_signature_key = self.recipient.signature_key.clone();
        let participant = self.participant_mut(receiver);
        let processed = match participant
            .group
            .process_message(&participant.provider, protocol)
        {
            Ok(processed) => processed,
            Err(_) => {
                self.frozen = true;
                return Err(TwoMemberError::MlsRejected);
            }
        };
        if let Err(error) = validate_processed_sender(
            &processed,
            &participant.group,
            &expected_identity,
            &expected_signature_key,
        ) {
            self.frozen = true;
            return Err(error);
        }
        let staged = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => *staged,
            _ => {
                self.frozen = true;
                return Err(TwoMemberError::UnexpectedMessage);
            }
        };
        if let Err(error) = validate_staged_commit(&staged, current_epoch + 1, &expected_identity) {
            self.frozen = true;
            return Err(error);
        }
        if participant
            .group
            .merge_staged_commit(&participant.provider, staged)
            .is_err()
        {
            self.frozen = true;
            return Err(TwoMemberError::MlsRejected);
        }
        if validate_group(
            &participant.group,
            &initiator_identity,
            &recipient_identity,
            &initiator_signature_key,
            &recipient_signature_key,
        )
        .is_err()
        {
            self.frozen = true;
            return Err(TwoMemberError::CredentialRejected);
        }
        participant.last_commit = Some(bytes.to_vec());
        let pending = self
            .pending_commit
            .as_mut()
            .ok_or(TwoMemberError::PendingCommit)?;
        pending.receiver_merged = true;
        Ok(CommitDisposition::Applied)
    }

    /// Merge the coordinator's own pending commit after the Commit bytes have
    /// entered the durable outbox and before exposing them to transports.
    pub fn merge_local_update(&mut self, sender: MemberRole) -> Result<(), TwoMemberError> {
        self.ensure_not_frozen()?;
        let (pending_role, pending_epoch, pending_bytes) = {
            let pending = self
                .pending_commit
                .as_ref()
                .ok_or(TwoMemberError::PendingCommit)?;
            if pending.owner_merged {
                return Err(TwoMemberError::PendingCommit);
            }
            (pending.role.role(), pending.epoch, pending.bytes.clone())
        };
        if pending_role != sender {
            return Err(TwoMemberError::NotCoordinator);
        }
        let participant = self.participant_mut(sender);
        if participant.group.epoch().as_u64() != pending_epoch {
            return Err(TwoMemberError::Unsynchronized);
        }
        if participant
            .group
            .merge_pending_commit(&participant.provider)
            .is_err()
        {
            self.frozen = true;
            return Err(TwoMemberError::MlsRejected);
        }
        participant.last_commit = Some(pending_bytes.clone());
        self.pending_commit
            .as_mut()
            .ok_or(TwoMemberError::PendingCommit)?
            .owner_merged = true;
        Ok(())
    }

    /// Encrypt the unique CommitAck from the non-owner after both views have
    /// merged the Commit. This is the only application send permitted while
    /// the update remains pending.
    pub fn prepare_commit_ack(&mut self, sender: MemberRole) -> Result<Vec<u8>, TwoMemberError> {
        self.ensure_not_frozen()?;
        let (owner, owner_merged, receiver_merged, ack_prepared) = {
            let pending = self
                .pending_commit
                .as_ref()
                .ok_or(TwoMemberError::PendingCommit)?;
            (
                pending.role.role(),
                pending.owner_merged,
                pending.receiver_merged,
                pending.ack_bytes.is_some(),
            )
        };
        if sender == owner {
            return Err(TwoMemberError::NotCoordinator);
        }
        if !owner_merged || !receiver_merged || ack_prepared || !self.group_views_match() {
            return Err(TwoMemberError::PendingCommit);
        }
        let payload = self.commit_ack_payload(sender)?;
        let participant = self.participant_mut(sender);
        let message = participant
            .group
            .create_message(&participant.provider, &participant.signer, &payload)
            .map_err(|_| TwoMemberError::MlsRejected)?;
        let bytes = message
            .to_bytes()
            .map_err(|_| TwoMemberError::WireRejected)?;
        check_wire_bound(&bytes)?;
        self.pending_commit
            .as_mut()
            .ok_or(TwoMemberError::PendingCommit)?
            .ack_bytes = Some(bytes.clone());
        Ok(bytes)
    }

    /// Authenticate the new-epoch CommitAck at the owner and only then clear
    /// the pending update barrier.
    pub fn receive_commit_ack(
        &mut self,
        receiver: MemberRole,
        bytes: &[u8],
    ) -> Result<(), TwoMemberError> {
        self.ensure_not_frozen()?;
        check_wire_bound(bytes)?;
        let (owner, commit_bytes, ack_matches) = {
            let pending = self
                .pending_commit
                .as_ref()
                .ok_or(TwoMemberError::PendingCommit)?;
            (
                pending.role.role(),
                pending.bytes.clone(),
                pending.ack_bytes.as_deref() == Some(bytes),
            )
        };
        if receiver != owner || !ack_matches {
            return Err(TwoMemberError::StaleCommit);
        }
        let expected_sender = receiver.opposite();
        let expected_payload = self.commit_ack_payload(expected_sender)?;
        let expected_identity = self.identity(expected_sender).to_vec();
        let expected_signature_key = self.participant(expected_sender).signature_key.clone();
        let protocol = decode_protocol(bytes)?;
        if protocol.content_type() != ContentType::Application {
            return Err(TwoMemberError::UnexpectedMessage);
        }
        let participant = self.participant_mut(receiver);
        let processed = participant
            .group
            .process_message(&participant.provider, protocol)
            .map_err(|_| TwoMemberError::MlsRejected)?;
        validate_processed_sender(
            &processed,
            &participant.group,
            &expected_identity,
            &expected_signature_key,
        )?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                if application.into_bytes() != expected_payload {
                    return Err(TwoMemberError::UnexpectedMessage);
                }
            }
            _ => return Err(TwoMemberError::UnexpectedMessage),
        }
        participant.last_application = Some(bytes.to_vec());
        self.recent_commit = Some(commit_bytes);
        self.pending_commit = None;
        if self.validate_group_views().is_err() {
            self.frozen = true;
            return Err(TwoMemberError::MlsRejected);
        }
        Ok(())
    }

    fn commit_ack_payload(&self, sender: MemberRole) -> Result<Vec<u8>, TwoMemberError> {
        const DOMAIN: &[u8] = b"cvt.secure-comm/commit-ack-probe/v1";
        let pending = self
            .pending_commit
            .as_ref()
            .ok_or(TwoMemberError::PendingCommit)?;
        let participant = self.participant(sender);
        let commit_digest = participant
            .provider
            .crypto()
            .hash(REQUIRED_CIPHERSUITE.hash_algorithm(), &pending.bytes)
            .map_err(|_| TwoMemberError::MlsRejected)?;
        let confirmation_tag = participant
            .group
            .confirmation_tag()
            .tls_serialize_detached()
            .map_err(|_| TwoMemberError::WireRejected)?;
        let acknowledged_epoch = pending
            .epoch
            .checked_add(1)
            .ok_or(TwoMemberError::StaleCommit)?;
        let mut payload =
            Vec::with_capacity(DOMAIN.len() + 8 + commit_digest.len() + confirmation_tag.len());
        payload.extend_from_slice(DOMAIN);
        payload.extend_from_slice(&acknowledged_epoch.to_be_bytes());
        payload.extend_from_slice(&commit_digest);
        payload.extend_from_slice(&confirmation_tag);
        if payload.len() > MAX_APPLICATION_BYTES {
            return Err(TwoMemberError::BoundedInput);
        }
        Ok(payload)
    }

    fn validate_group_views(&self) -> Result<(), TwoMemberError> {
        if !self.group_views_match() {
            return Err(TwoMemberError::Unsynchronized);
        }
        validate_group(
            &self.initiator.group,
            &self.initiator.identity,
            &self.recipient.identity,
            &self.initiator.signature_key,
            &self.recipient.signature_key,
        )?;
        validate_group(
            &self.recipient.group,
            &self.initiator.identity,
            &self.recipient.identity,
            &self.initiator.signature_key,
            &self.recipient.signature_key,
        )
    }

    fn group_views_match(&self) -> bool {
        self.initiator.group.group_id() == self.recipient.group.group_id()
            && self.initiator.group.epoch() == self.recipient.group.epoch()
            && self.initiator.group.confirmation_tag() == self.recipient.group.confirmation_tag()
    }

    fn identity(&self, role: MemberRole) -> &[u8] {
        match role {
            MemberRole::Initiator => &self.initiator.identity,
            MemberRole::Recipient => &self.recipient.identity,
        }
    }

    fn participant(&self, role: MemberRole) -> &Participant {
        match role {
            MemberRole::Initiator => &self.initiator,
            MemberRole::Recipient => &self.recipient,
        }
    }

    fn participant_mut(&mut self, role: MemberRole) -> &mut Participant {
        match role {
            MemberRole::Initiator => &mut self.initiator,
            MemberRole::Recipient => &mut self.recipient,
        }
    }

    fn ensure_not_frozen(&self) -> Result<(), TwoMemberError> {
        if self.frozen {
            Err(TwoMemberError::Frozen)
        } else {
            Ok(())
        }
    }
}

fn build_recipient_key_package(
    material: &MemberMaterial,
) -> Result<(KeyPackageBundle, KeyPackageRef, Vec<u8>), TwoMemberError> {
    let bundle = openmls::prelude::KeyPackage::builder()
        .build(
            REQUIRED_CIPHERSUITE,
            &material.provider,
            &material.signer,
            material.credential.clone(),
        )
        .map_err(|_| TwoMemberError::MlsRejected)?;
    let hash_ref = bundle
        .key_package()
        .hash_ref(material.provider.crypto())
        .map_err(|_| TwoMemberError::MlsRejected)?;
    let wire = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|_| TwoMemberError::WireRejected)?;
    let inspected = inspect_key_package(&wire, material.provider.crypto())
        .map_err(|_| TwoMemberError::CredentialRejected)?;
    if inspected.key_package_ref != hash_ref.as_slice()
        || inspected.mls_leaf_signing_key != material.signer.to_public_vec()
    {
        return Err(TwoMemberError::CredentialRejected);
    }
    let hash_ref_bytes = hash_ref.as_slice().to_vec();
    Ok((bundle, hash_ref, hash_ref_bytes))
}

fn join_recipient_group(
    provider: &StrictOpenMlsProvider,
    key_package_hash_ref: &KeyPackageRef,
    welcome_bytes: &[u8],
) -> Result<MlsGroup, TwoMemberError> {
    let welcome = decode_welcome(welcome_bytes)?;
    let group = StagedWelcome::new_from_welcome(provider, &join_group_config(), welcome, None)
        .map_err(|_| TwoMemberError::MlsRejected)?
        .into_group(provider)
        .map_err(|_| TwoMemberError::MlsRejected)?;
    let key_package_still_available = provider
        .storage()
        .key_package::<_, KeyPackageBundle>(key_package_hash_ref)
        .map_err(|_| TwoMemberError::MlsRejected)?
        .is_some();
    if key_package_still_available {
        return Err(TwoMemberError::CredentialRejected);
    }
    Ok(group)
}

struct MemberMaterial {
    provider: StrictOpenMlsProvider,
    signer: StrictSigner,
    credential: CredentialWithKey,
}

impl MemberMaterial {
    fn new(identity: &[u8]) -> Result<Self, TwoMemberError> {
        let provider = StrictOpenMlsProvider::default();
        let signer =
            StrictSigner::generate(provider.crypto()).map_err(|_| TwoMemberError::MlsRejected)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
        })
    }
}

fn create_group_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(REQUIRED_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build()
}

fn join_group_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build()
}

fn validate_identity(identity: &[u8]) -> Result<(), TwoMemberError> {
    if identity.is_empty() || identity.len() > MAX_IDENTITY_BYTES {
        return Err(TwoMemberError::InvalidIdentity);
    }
    Ok(())
}

fn check_wire_bound(bytes: &[u8]) -> Result<(), TwoMemberError> {
    if bytes.is_empty() || bytes.len() > MAX_WIRE_BYTES {
        return Err(TwoMemberError::BoundedInput);
    }
    Ok(())
}

fn decode_protocol(bytes: &[u8]) -> Result<ProtocolMessage, TwoMemberError> {
    let incoming =
        MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| TwoMemberError::WireRejected)?;
    incoming
        .try_into_protocol_message()
        .map_err(|_| TwoMemberError::WireRejected)
}

fn decode_welcome(bytes: &[u8]) -> Result<openmls::prelude::Welcome, TwoMemberError> {
    let incoming =
        MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| TwoMemberError::WireRejected)?;
    match incoming.extract() {
        MlsMessageBodyIn::Welcome(welcome) => Ok(welcome),
        _ => Err(TwoMemberError::UnexpectedMessage),
    }
}

fn validate_commit_wire(bytes: &[u8], expected_epoch: u64) -> Result<(), TwoMemberError> {
    let message = decode_protocol(bytes)?;
    if message.content_type() != ContentType::Commit || message.epoch().as_u64() != expected_epoch {
        return Err(TwoMemberError::UnexpectedMessage);
    }
    Ok(())
}

fn validate_processed_sender(
    processed: &openmls::prelude::ProcessedMessage,
    group: &MlsGroup,
    expected_identity: &[u8],
    expected_signature_key: &[u8],
) -> Result<(), TwoMemberError> {
    let sender_index = match processed.sender() {
        Sender::Member(index) => *index,
        _ => return Err(TwoMemberError::CredentialRejected),
    };
    let credential = BasicCredential::try_from(processed.credential().clone())
        .map_err(|_| TwoMemberError::CredentialRejected)?;
    let member = group
        .member_at(sender_index)
        .ok_or(TwoMemberError::CredentialRejected)?;
    if credential.identity() != expected_identity
        || member.credential != processed.credential().clone()
        || member.signature_key != expected_signature_key
    {
        return Err(TwoMemberError::CredentialRejected);
    }
    Ok(())
}

fn validate_staged_commit(
    staged: &openmls::prelude::StagedCommit,
    expected_epoch: u64,
    expected_identity: &[u8],
) -> Result<(), TwoMemberError> {
    if staged.epoch().as_u64() != expected_epoch
        || staged.group_context().ciphersuite() != REQUIRED_CIPHERSUITE
    {
        return Err(TwoMemberError::StaleCommit);
    }
    for credential in staged.credentials_to_verify() {
        let credential = BasicCredential::try_from(credential.clone())
            .map_err(|_| TwoMemberError::CredentialRejected)?;
        if credential.identity() != expected_identity {
            return Err(TwoMemberError::CredentialRejected);
        }
    }
    Ok(())
}

fn validate_group(
    group: &MlsGroup,
    initiator_identity: &[u8],
    recipient_identity: &[u8],
    initiator_signature_key: &[u8],
    recipient_signature_key: &[u8],
) -> Result<(), TwoMemberError> {
    if group.ciphersuite() != REQUIRED_CIPHERSUITE || group.members().count() != 2 {
        return Err(TwoMemberError::CredentialRejected);
    }
    let mut members = Vec::with_capacity(2);
    for member in group.members() {
        let credential = BasicCredential::try_from(member.credential)
            .map_err(|_| TwoMemberError::CredentialRejected)?;
        members.push((credential.identity().to_vec(), member.signature_key));
    }
    members.sort_by(|left, right| left.0.cmp(&right.0));
    let mut expected = vec![
        (
            initiator_identity.to_vec(),
            initiator_signature_key.to_vec(),
        ),
        (
            recipient_identity.to_vec(),
            recipient_signature_key.to_vec(),
        ),
    ];
    expected.sort();
    if members != expected {
        return Err(TwoMemberError::CredentialRejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_builds_two_members_and_shared_exporter() {
        let (session, evidence) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        assert_eq!(session.epochs().0, session.epochs().1);
        assert_eq!(session.epochs().0, 1);
        assert!(session.synchronized());
        assert!(session.exporter_matches().unwrap());
        assert!(!evidence.welcome.is_empty());
        assert!(!evidence.key_package_ref.is_empty());
    }

    #[test]
    fn application_messages_are_authenticated_and_bounded() {
        let (mut session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let wire = session
            .send_application(MemberRole::Initiator, b"hello")
            .unwrap();

        assert_eq!(
            session
                .receive_application(MemberRole::Recipient, &wire)
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            session.receive_application(MemberRole::Recipient, &wire),
            Err(TwoMemberError::ReplayRejected)
        );
        let reply = session
            .send_application(MemberRole::Recipient, b"reply")
            .unwrap();
        assert_eq!(
            session
                .receive_application(MemberRole::Initiator, &reply)
                .unwrap(),
            b"reply"
        );

        let (mut tamper_session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let tamper_wire = tamper_session
            .send_application(MemberRole::Initiator, b"hello")
            .unwrap();
        let mut tampered = tamper_wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            tamper_session.receive_application(MemberRole::Recipient, &tampered),
            Err(TwoMemberError::MlsRejected)
        );
        assert!(tamper_session.is_frozen());
        assert_eq!(
            tamper_session.receive_application(MemberRole::Recipient, &tamper_wire),
            Err(TwoMemberError::Frozen)
        );
        assert!(!tamper_session.synchronized());
    }

    #[test]
    fn only_coordinator_can_stage_one_commit_and_ack_barrier_rotates_epoch() {
        let (mut session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let owner = session.coordinator().unwrap();
        let non_owner = owner.opposite();
        assert_eq!(
            session.prepare_update(non_owner),
            Err(TwoMemberError::NotCoordinator)
        );
        let commit = session.prepare_update(owner).unwrap();
        assert!(!session.synchronized());
        assert_eq!(
            session.exporter_matches(),
            Err(TwoMemberError::Unsynchronized)
        );
        assert_eq!(
            session.prepare_update(owner),
            Err(TwoMemberError::PendingCommit)
        );
        assert_eq!(
            session.merge_local_update(non_owner),
            Err(TwoMemberError::NotCoordinator)
        );
        assert_eq!(
            session.receive_update(owner, &commit),
            Err(TwoMemberError::StaleCommit)
        );
        assert_eq!(
            session.send_application(owner, b"blocked"),
            Err(TwoMemberError::Unsynchronized)
        );
        session.merge_local_update(owner).unwrap();
        assert!(!session.synchronized());
        let receiver = owner.opposite();
        assert_eq!(
            session.receive_update(receiver, &commit).unwrap(),
            CommitDisposition::Applied
        );
        assert!(!session.synchronized());
        assert_eq!(
            session.exporter_matches(),
            Err(TwoMemberError::Unsynchronized)
        );
        assert_eq!(
            session.receive_update(receiver, &commit).unwrap(),
            CommitDisposition::Duplicate
        );
        let ack = session.prepare_commit_ack(receiver).unwrap();
        assert_eq!(
            session.prepare_commit_ack(receiver),
            Err(TwoMemberError::PendingCommit)
        );
        assert_eq!(
            session.send_application(receiver, b"still-blocked"),
            Err(TwoMemberError::Unsynchronized)
        );
        session.receive_commit_ack(owner, &ack).unwrap();
        assert!(session.synchronized());
        assert_eq!(session.epochs(), (2, 2));
        assert_eq!(session.coordinator().unwrap(), owner.opposite());
        assert!(session.exporter_matches().unwrap());

        let (mut tamper_session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let tamper_owner = tamper_session.coordinator().unwrap();
        let tamper_commit = tamper_session.prepare_update(tamper_owner).unwrap();
        tamper_session.merge_local_update(tamper_owner).unwrap();
        let tamper_receiver = tamper_owner.opposite();
        let mut tampered = tamper_commit.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            tamper_session.receive_update(tamper_receiver, &tampered),
            Err(TwoMemberError::MlsRejected)
        );
        assert_eq!(
            tamper_session.receive_update(tamper_receiver, &tamper_commit),
            Err(TwoMemberError::Frozen)
        );
        assert!(tamper_session.is_frozen());
    }

    #[test]
    fn credential_and_input_bounds_fail_closed() {
        assert_eq!(
            TwoMemberSession::create(&[], b"device-b").unwrap_err(),
            TwoMemberError::InvalidIdentity
        );
        assert_eq!(
            TwoMemberSession::create(b"same", b"same").unwrap_err(),
            TwoMemberError::InvalidIdentity
        );
        let (mut session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        assert_eq!(
            session.send_application(MemberRole::Initiator, &[]),
            Err(TwoMemberError::BoundedInput)
        );
        assert_eq!(
            session.send_application(
                MemberRole::Initiator,
                &vec![0_u8; MAX_APPLICATION_BYTES + 1]
            ),
            Err(TwoMemberError::BoundedInput)
        );
    }

    #[test]
    fn wire_decoding_is_exact_without_consuming_mls_state() {
        let (mut session, evidence) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let wire = session
            .send_application(MemberRole::Initiator, b"exact")
            .unwrap();

        let mut trailing_application = wire.clone();
        trailing_application.push(0);
        assert_eq!(
            session.receive_application(MemberRole::Recipient, &trailing_application),
            Err(TwoMemberError::WireRejected)
        );
        assert!(!session.is_frozen());
        assert_eq!(
            session
                .receive_application(MemberRole::Recipient, &wire)
                .unwrap(),
            b"exact"
        );

        let mut trailing_welcome = evidence.welcome.clone();
        trailing_welcome.push(0);
        assert_eq!(
            decode_welcome(&trailing_welcome),
            Err(TwoMemberError::WireRejected)
        );

        let owner = session.coordinator().unwrap();
        let mut trailing_commit = session.prepare_update(owner).unwrap();
        trailing_commit.push(0);
        assert_eq!(
            validate_commit_wire(&trailing_commit, 1),
            Err(TwoMemberError::WireRejected)
        );
    }

    #[test]
    fn credential_mismatch_freezes_after_authenticated_decryption() {
        let (mut session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let wire = session
            .send_application(MemberRole::Initiator, b"identity-bound")
            .unwrap();
        session.initiator.identity = b"unexpected-device".to_vec();

        assert_eq!(
            session.receive_application(MemberRole::Recipient, &wire),
            Err(TwoMemberError::CredentialRejected)
        );
        assert!(session.is_frozen());
        assert_eq!(
            session.receive_application(MemberRole::Recipient, &wire),
            Err(TwoMemberError::Frozen)
        );

        let (mut key_session, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let key_wire = key_session
            .send_application(MemberRole::Initiator, b"leaf-bound")
            .unwrap();
        key_session.initiator.signature_key[0] ^= 1;
        assert_eq!(
            key_session.receive_application(MemberRole::Recipient, &key_wire),
            Err(TwoMemberError::CredentialRejected)
        );
        assert!(key_session.is_frozen());
    }

    #[test]
    fn stale_epoch_commit_is_rejected_before_mls_processing() {
        let (mut current, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let current_owner = current.coordinator().unwrap();
        let current_commit = current.prepare_update(current_owner).unwrap();
        current.merge_local_update(current_owner).unwrap();
        let current_receiver = current_owner.opposite();
        current
            .receive_update(current_receiver, &current_commit)
            .unwrap();
        let current_ack = current.prepare_commit_ack(current_receiver).unwrap();
        current
            .receive_commit_ack(current_owner, &current_ack)
            .unwrap();
        assert_eq!(current.epochs(), (2, 2));

        let (mut stale_source, _) = TwoMemberSession::create(b"device-a", b"device-b").unwrap();
        let stale_owner = stale_source.coordinator().unwrap();
        let stale_commit = stale_source.prepare_update(stale_owner).unwrap();

        assert_eq!(
            current.receive_update(MemberRole::Recipient, &stale_commit),
            Err(TwoMemberError::StaleCommit)
        );
        assert!(!current.is_frozen());
        assert!(current.synchronized());
    }

    #[test]
    fn welcome_consumes_one_time_key_package_once() {
        let initiator_material = MemberMaterial::new(b"device-a").unwrap();
        let recipient_material = MemberMaterial::new(b"device-b").unwrap();
        let mut initiator_group = MlsGroup::new(
            &initiator_material.provider,
            &initiator_material.signer,
            &create_group_config(),
            initiator_material.credential,
        )
        .unwrap();
        let recipient_bundle = openmls::prelude::KeyPackage::builder()
            .build(
                REQUIRED_CIPHERSUITE,
                &recipient_material.provider,
                &recipient_material.signer,
                recipient_material.credential.clone(),
            )
            .unwrap();
        let key_package_hash_ref = recipient_bundle
            .key_package()
            .hash_ref(recipient_material.provider.crypto())
            .unwrap();
        let (_, welcome, _) = initiator_group
            .add_members(
                &initiator_material.provider,
                &initiator_material.signer,
                &[recipient_bundle.key_package().clone()],
            )
            .unwrap();
        initiator_group
            .merge_pending_commit(&initiator_material.provider)
            .unwrap();
        let welcome_bytes = welcome.to_bytes().unwrap();
        let first_welcome = decode_welcome(&welcome_bytes).unwrap();
        StagedWelcome::new_from_welcome(
            &recipient_material.provider,
            &join_group_config(),
            first_welcome,
            None,
        )
        .unwrap();
        assert!(
            recipient_material
                .provider
                .storage()
                .key_package::<_, openmls::prelude::KeyPackageBundle>(&key_package_hash_ref)
                .unwrap()
                .is_none()
        );

        let second_welcome = decode_welcome(&welcome_bytes).unwrap();
        assert!(
            StagedWelcome::new_from_welcome(
                &recipient_material.provider,
                &join_group_config(),
                second_welcome,
                None,
            )
            .is_err()
        );
    }
}
