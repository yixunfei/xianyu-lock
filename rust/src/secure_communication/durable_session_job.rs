//! Transactional product jobs for durable two-member OpenMLS sessions.
//!
//! No stateful MLS output crosses this boundary before the provider rows,
//! wrapper sidecar, metadata and exact queue row share one checkpoint commit.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use cipher_vault_secure_comm_core::secure_communication::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_APPLICATION_BYTES, MAX_BOOTSTRAP_BUNDLE_BYTES,
    MAX_DEVICE_CERTIFICATE_BYTES, MAX_MLS_WIRE_BYTES, PUBLIC_KEY_BYTES,
};
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::{
    OpenMlsSession, SessionRole,
};
use cipher_vault_secure_comm_core::secure_communication::{
    DeviceCertificateV1, DeviceIdentity, MlsSessionPhase, SecureCommunicationError,
    TrustedPeerContext,
};
use cipher_vault_secure_comm_durable::{
    BorrowedDurableOpenMlsProvider, DurableCommitReceipt, DurableProviderError,
    StoredOpenMlsSessionState,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::NativeError;

use super::durable_checkpoint_store::NativeDurableProviderCoordinator;
mod admission;
pub(crate) mod command;
mod local_publication;
mod outbox_history;
mod send_origin;
mod update;
use command::CommandOutcome;
pub(crate) use local_publication::{publish_local_recipient_key_package, read_session_outbox};
pub(crate) use outbox_history::list_session_outbox;
pub(crate) use send_origin::attest_committed_outbox;
pub(crate) use update::{receive_update_request_and_prepare_commit, send_update_request};

#[derive(Debug)]
pub enum NativeDurableSessionJobError {
    Provider(DurableProviderError),
    Session(SecureCommunicationError),
    OutputBoundary(NativeError),
    SessionNotFound,
}

impl fmt::Display for NativeDurableSessionJobError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(error) => error.fmt(formatter),
            Self::Session(error) => error.fmt(formatter),
            Self::OutputBoundary(error) => {
                write!(
                    formatter,
                    "native protected output boundary failed: {error:?}"
                )
            }
            Self::SessionNotFound => formatter.write_str("durable MLS session state is absent"),
        }
    }
}

impl Error for NativeDurableSessionJobError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            Self::Session(error) => Some(error),
            Self::OutputBoundary(_) | Self::SessionNotFound => None,
        }
    }
}

impl From<DurableProviderError> for NativeDurableSessionJobError {
    fn from(error: DurableProviderError) -> Self {
        Self::Provider(error)
    }
}

impl From<SecureCommunicationError> for NativeDurableSessionJobError {
    fn from(error: SecureCommunicationError) -> Self {
        Self::Session(error)
    }
}

impl From<NativeError> for NativeDurableSessionJobError {
    fn from(error: NativeError) -> Self {
        Self::OutputBoundary(error)
    }
}

/// Static trust inputs for one local endpoint. The current time slot remains
/// an operation input so certificate expiry is re-evaluated on every job.
pub struct NativeDurableSessionContext {
    admission: Option<cipher_vault_secure_comm_durable::StoredSessionAdmission>,
    pub(crate) command: Option<command::CommandJournal>,
    identity: Arc<DeviceIdentity>,
    peer_certificate: Vec<u8>,
    peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
    predecessor: Option<DeviceCertificateV1>,
    conversation_generation: [u8; 16],
    role: SessionRole,
}

impl NativeDurableSessionContext {
    pub fn new(
        identity: Arc<DeviceIdentity>,
        peer_certificate: Vec<u8>,
        peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
        peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
        predecessor: Option<DeviceCertificateV1>,
        conversation_generation: [u8; 16],
        role: SessionRole,
    ) -> Result<Self, SecureCommunicationError> {
        if peer_certificate.is_empty()
            || peer_certificate.len() > MAX_DEVICE_CERTIFICATE_BYTES
            || peer_leaf_signature_public_key.iter().all(|byte| *byte == 0)
            || peer_trusted_root_public_key.iter().all(|byte| *byte == 0)
            || conversation_generation.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            admission: None,
            command: None,
            identity,
            peer_certificate,
            peer_leaf_signature_public_key,
            peer_trusted_root_public_key,
            predecessor,
            conversation_generation,
            role,
        })
    }

    pub fn conversation_generation(&self) -> [u8; 16] {
        self.conversation_generation
    }

    pub fn role(&self) -> SessionRole {
        self.role
    }

    /// Builds the session trust context exclusively from a durable admission.
    /// The caller must keep the admission registry lock held while the
    /// resulting context is used for the transaction; this prevents identity
    /// rotation from racing a provider restore or commit.
    pub(crate) fn from_trusted_peer(
        identity: Arc<DeviceIdentity>,
        trusted: &TrustedPeerContext,
        conversation_generation: [u8; 16],
        role: SessionRole,
    ) -> Result<Self, SecureCommunicationError> {
        let binding = trusted.binding();
        let predecessor = binding
            .predecessor_certificate()
            .map(DeviceCertificateV1::decode)
            .transpose()?;
        Self::new(
            identity,
            binding.certificate().to_vec(),
            binding.leaf_signature_public_key(),
            binding.peer_root_public_key(),
            predecessor,
            conversation_generation,
            role,
        )
    }
}

impl fmt::Debug for NativeDurableSessionContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeDurableSessionContext")
            .field("role", &self.role)
            .field("has_predecessor", &self.predecessor.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableQueuedCommit {
    receipt: DurableCommitReceipt,
    object_id: [u8; 32],
}

impl DurableQueuedCommit {
    pub fn receipt(&self) -> DurableCommitReceipt {
        self.receipt
    }

    pub fn object_id(&self) -> [u8; 32] {
        self.object_id
    }
}

#[derive(Debug)]
pub struct DurableKeyPackagePublication {
    queued: DurableQueuedCommit,
    key_package: Vec<u8>,
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
}

impl DurableKeyPackagePublication {
    pub fn queued(&self) -> &DurableQueuedCommit {
        &self.queued
    }

    pub fn key_package(&self) -> &[u8] {
        &self.key_package
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }
}

#[derive(Debug)]
pub struct DurableBootstrapPublication {
    queued: DurableQueuedCommit,
    bootstrap: Vec<u8>,
    bundle_digest: [u8; 32],
    epoch: u64,
}

impl DurableBootstrapPublication {
    pub fn queued(&self) -> &DurableQueuedCommit {
        &self.queued
    }

    pub fn bootstrap(&self) -> &[u8] {
        &self.bootstrap
    }

    pub fn bundle_digest(&self) -> [u8; 32] {
        self.bundle_digest
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

#[derive(Debug)]
pub struct DurableBootstrapJoin {
    receipt: DurableCommitReceipt,
    inbound_object_id: [u8; 32],
    ack_object_id: [u8; 32],
    ack: Vec<u8>,
}

impl DurableBootstrapJoin {
    pub fn receipt(&self) -> DurableCommitReceipt {
        self.receipt
    }

    pub fn inbound_object_id(&self) -> [u8; 32] {
        self.inbound_object_id
    }

    pub fn ack_object_id(&self) -> [u8; 32] {
        self.ack_object_id
    }

    pub fn ack(&self) -> &[u8] {
        &self.ack
    }
}

#[derive(Debug)]
pub struct DurableCommitPublication {
    queued: DurableQueuedCommit,
    commit: Vec<u8>,
    commit_digest: [u8; 32],
    base_epoch: u64,
}

impl DurableCommitPublication {
    pub fn queued(&self) -> &DurableQueuedCommit {
        &self.queued
    }

    pub fn commit(&self) -> &[u8] {
        &self.commit
    }

    pub fn commit_digest(&self) -> [u8; 32] {
        self.commit_digest
    }

    pub fn base_epoch(&self) -> u64 {
        self.base_epoch
    }
}

#[derive(Debug)]
pub struct DurableCommitAcceptance {
    receipt: DurableCommitReceipt,
    inbound_object_id: [u8; 32],
    ack_object_id: [u8; 32],
    ack: Vec<u8>,
    commit_digest: [u8; 32],
    epoch: u64,
}

impl DurableCommitAcceptance {
    pub fn receipt(&self) -> DurableCommitReceipt {
        self.receipt
    }

    pub fn inbound_object_id(&self) -> [u8; 32] {
        self.inbound_object_id
    }

    pub fn ack_object_id(&self) -> [u8; 32] {
        self.ack_object_id
    }

    pub fn ack(&self) -> &[u8] {
        &self.ack
    }

    pub fn commit_digest(&self) -> [u8; 32] {
        self.commit_digest
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

#[derive(Debug)]
pub struct DurableOutboundApplication {
    queued: DurableQueuedCommit,
    wire: Vec<u8>,
}

impl DurableOutboundApplication {
    pub fn queued(&self) -> &DurableQueuedCommit {
        &self.queued
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }
}

pub struct DurableInboundApplication {
    receipt: DurableCommitReceipt,
    object_id: [u8; 32],
    plaintext: Zeroizing<Vec<u8>>,
}

#[derive(Debug)]
pub struct DurableRecoveredSession {
    receipt: DurableCommitReceipt,
    metadata: Vec<u8>,
    epoch: u64,
    phase: MlsSessionPhase,
    update_due: bool,
}

impl DurableRecoveredSession {
    pub fn receipt(&self) -> DurableCommitReceipt {
        self.receipt
    }

    pub fn metadata(&self) -> &[u8] {
        &self.metadata
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn phase(&self) -> MlsSessionPhase {
        self.phase
    }

    pub fn update_due(&self) -> bool {
        self.update_due
    }
}

impl DurableInboundApplication {
    pub fn receipt(&self) -> DurableCommitReceipt {
        self.receipt
    }

    pub fn object_id(&self) -> [u8; 32] {
        self.object_id
    }

    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }
}

impl fmt::Debug for DurableInboundApplication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableInboundApplication")
            .field("receipt", &self.receipt)
            .field("object_id", &self.object_id)
            .field("plaintext_bytes", &self.plaintext.len())
            .finish()
    }
}

pub fn create_recipient_key_package(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    initial_epoch: u64,
) -> Result<DurableKeyPackagePublication, NativeDurableSessionJobError> {
    require_role(context, SessionRole::Recipient)?;
    let transaction = coordinator.begin_transaction()?;
    if transaction
        .provider()
        .load_session_snapshot(&context.conversation_generation)?
        .is_some()
    {
        return Err(DurableProviderError::Conflict.into());
    }
    let mut session = create_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        initial_epoch,
    )?;
    let (key_package, key_package_ref) = session.export_key_package()?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_outbound(&state, &key_package)?;
    let receipt = transaction.commit()?;
    Ok(DurableKeyPackagePublication {
        queued: DurableQueuedCommit { receipt, object_id },
        key_package,
        key_package_ref,
    })
}

pub fn prepare_initiator_bootstrap(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    initial_epoch: u64,
    peer_key_package: &[u8],
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
) -> Result<DurableBootstrapPublication, NativeDurableSessionJobError> {
    require_role(context, SessionRole::Initiator)?;
    let transaction = coordinator.begin_transaction()?;
    if transaction
        .provider()
        .load_session_snapshot(&context.conversation_generation)?
        .is_some()
    {
        return Err(DurableProviderError::Conflict.into());
    }
    let mut session = create_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        initial_epoch,
    )?;
    let (bootstrap, bundle_digest, epoch) =
        session.prepare_bootstrap(peer_key_package, invitation_id, key_package_ref)?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_outbound(&state, &bootstrap)?;
    local_publication::consume_publication_if_present(
        &transaction,
        &context.conversation_generation,
    )?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: object_id,
            digest: bundle_digest,
            epoch,
            wire: &bootstrap,
            ..Default::default()
        },
    )?;
    context.consume_admission(&transaction)?;
    let receipt = transaction.commit()?;
    Ok(DurableBootstrapPublication {
        queued: DurableQueuedCommit { receipt, object_id },
        bootstrap,
        bundle_digest,
        epoch,
    })
}

pub fn join_recipient_bootstrap(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    update_slot: u64,
    bootstrap: &[u8],
) -> Result<DurableBootstrapJoin, NativeDurableSessionJobError> {
    require_role(context, SessionRole::Recipient)?;
    if bootstrap.is_empty() || bootstrap.len() > MAX_BOOTSTRAP_BUNDLE_BYTES {
        return Err(SecureCommunicationError::InvalidLength.into());
    }
    let transaction = coordinator.begin_transaction()?;
    let mut session = local_publication::load_join_session(&transaction, context, current_slot)?;
    session.join_bootstrap(bootstrap)?;
    let joined_state = session.export_durable_state()?;
    transaction.stage_openmls_session_state(&joined_state)?;
    let (ack, ack_digest, _) = session.prepare_bootstrap_ack()?;
    let ack_bound_state = session.export_durable_state()?;
    transaction.stage_openmls_session_state(&ack_bound_state)?;
    session.confirm_bootstrap_ack_enqueued(ack_digest, update_slot)?;
    let state = session.export_durable_state()?;
    drop(session);
    let inbound_object_id = transaction.stage_openmls_inbound(&state, bootstrap)?;
    let ack_object_id = transaction.stage_openmls_outbound(&state, &ack)?;
    local_publication::consume_publication_if_present(
        &transaction,
        &context.conversation_generation,
    )?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: inbound_object_id,
            secondary: ack_object_id,
            wire: &ack,
            ..Default::default()
        },
    )?;
    context.consume_admission(&transaction)?;
    let receipt = transaction.commit()?;
    Ok(DurableBootstrapJoin {
        receipt,
        inbound_object_id,
        ack_object_id,
        ack,
    })
}

pub fn accept_initiator_bootstrap_ack(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    ack: &[u8],
) -> Result<DurableQueuedCommit, NativeDurableSessionJobError> {
    require_role(context, SessionRole::Initiator)?;
    validate_mls_wire(ack)?;
    let transaction = coordinator.begin_transaction()?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    session.receive_bootstrap_ack(ack)?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_inbound(&state, ack)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: object_id,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok(DurableQueuedCommit { receipt, object_id })
}

pub fn prepare_commit(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    update_slot: u64,
) -> Result<DurableCommitPublication, NativeDurableSessionJobError> {
    let transaction = coordinator.begin_transaction()?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    let (commit, commit_digest, base_epoch) = session.prepare_commit()?;
    let prepared_state = session.export_durable_state()?;
    transaction.stage_openmls_session_state(&prepared_state)?;
    session.confirm_commit_enqueued(commit_digest, update_slot)?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_outbound(&state, &commit)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: object_id,
            digest: commit_digest,
            epoch: base_epoch,
            wire: &commit,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok(DurableCommitPublication {
        queued: DurableQueuedCommit { receipt, object_id },
        commit,
        commit_digest,
        base_epoch,
    })
}

pub fn receive_commit_and_prepare_ack(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    update_slot: u64,
    commit: &[u8],
) -> Result<DurableCommitAcceptance, NativeDurableSessionJobError> {
    validate_mls_wire(commit)?;
    let transaction = coordinator.begin_transaction()?;
    reject_durable_replay(&transaction, context, commit)?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    if session.receive_commit(commit)? != 1 {
        return Err(SecureCommunicationError::ReplayDetected.into());
    }
    let merged_state = session.export_durable_state()?;
    transaction.stage_openmls_session_state(&merged_state)?;
    let (ack, ack_digest, epoch) = session.prepare_commit_ack()?;
    let ack_bound_state = session.export_durable_state()?;
    transaction.stage_openmls_session_state(&ack_bound_state)?;
    session.confirm_commit_ack_enqueued(ack_digest, update_slot)?;
    let state = session.export_durable_state()?;
    drop(session);
    let inbound_object_id = transaction.stage_openmls_inbound(&state, commit)?;
    let ack_object_id = transaction.stage_openmls_outbound(&state, &ack)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: inbound_object_id,
            secondary: ack_object_id,
            epoch,
            wire: &ack,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok(DurableCommitAcceptance {
        receipt,
        inbound_object_id,
        ack_object_id,
        commit_digest: ack_digest,
        ack,
        epoch,
    })
}

pub fn accept_commit_ack(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    ack: &[u8],
) -> Result<DurableQueuedCommit, NativeDurableSessionJobError> {
    validate_mls_wire(ack)?;
    let transaction = coordinator.begin_transaction()?;
    reject_durable_replay(&transaction, context, ack)?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    session.acknowledge_commit(ack)?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_inbound(&state, ack)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: object_id,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok(DurableQueuedCommit { receipt, object_id })
}

pub fn send_application(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    plaintext: &[u8],
) -> Result<DurableOutboundApplication, NativeDurableSessionJobError> {
    if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
        return Err(SecureCommunicationError::InvalidLength.into());
    }
    let transaction = coordinator.begin_transaction()?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    let wire = session.send_at(plaintext, current_slot)?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_outbound(&state, &wire)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: object_id,
            wire: &wire,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok(DurableOutboundApplication {
        queued: DurableQueuedCommit { receipt, object_id },
        wire,
    })
}

pub fn receive_application(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    wire: &[u8],
) -> Result<DurableInboundApplication, NativeDurableSessionJobError> {
    let (receipt, object_id, plaintext) =
        receive_application_with_output(coordinator, context, current_slot, wire, |plaintext| {
            Ok(Zeroizing::new(plaintext.to_vec()))
        })?;
    Ok(DurableInboundApplication {
        receipt,
        object_id,
        plaintext,
    })
}

/// Runs the plaintext sink before committing the authenticated inbound state.
/// A sink failure therefore leaves the old provider rows, inbox and checkpoint
/// authoritative. Returned sink values are dropped if the later commit fails.
pub(crate) fn receive_application_with_output<T>(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    wire: &[u8],
    sink: impl FnOnce(&[u8]) -> Result<T, NativeDurableSessionJobError>,
) -> Result<(DurableCommitReceipt, [u8; 32], T), NativeDurableSessionJobError> {
    validate_mls_wire(wire)?;
    let transaction = coordinator.begin_transaction()?;
    reject_durable_replay(&transaction, context, wire)?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    let plaintext = session.receive(wire)?;
    let output = sink(&plaintext)?;
    let state = session.export_durable_state()?;
    drop(session);
    let object_id = transaction.stage_openmls_inbound(&state, wire)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: object_id,
            plaintext: &plaintext,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok((receipt, object_id, output))
}

/// Authenticates the stored runtime and returns only bounded recovery evidence.
/// The provider rows and runtime sidecar stay in the durable database; this is
/// deliberately not an independent provider backup.
pub fn inspect_recovered_session(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
) -> Result<DurableRecoveredSession, NativeDurableSessionJobError> {
    let receipt = coordinator.checkpoint().committed();
    let transaction = coordinator.begin_transaction()?;
    if transaction.base_generation() != receipt.generation() {
        return Err(DurableProviderError::Conflict.into());
    }
    let stored = load_session_state(&transaction, context)?;
    let session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    let epoch = session.epoch();
    let phase = session.phase();
    let update_due = session.update_due(current_slot);
    drop(session);
    let metadata = stored.metadata().encode()?;
    transaction.abort()?;
    Ok(DurableRecoveredSession {
        receipt,
        metadata,
        epoch,
        phase,
        update_due,
    })
}

fn reject_durable_replay(
    transaction: &cipher_vault_secure_comm_durable::CoordinatedDurableProviderTransaction<
        '_,
        super::durable_checkpoint_store::NativeCheckpointStore,
    >,
    context: &NativeDurableSessionContext,
    exact_wire: &[u8],
) -> Result<(), NativeDurableSessionJobError> {
    let object_id: [u8; 32] = Sha256::digest(exact_wire).into();
    if transaction
        .provider()
        .load_inbox_exact(&context.conversation_generation, &object_id)?
        .is_some()
    {
        return Err(SecureCommunicationError::ReplayDetected.into());
    }
    Ok(())
}

fn load_session_state(
    transaction: &cipher_vault_secure_comm_durable::CoordinatedDurableProviderTransaction<
        '_,
        super::durable_checkpoint_store::NativeCheckpointStore,
    >,
    context: &NativeDurableSessionContext,
) -> Result<StoredOpenMlsSessionState, NativeDurableSessionJobError> {
    context.verify_admission(transaction)?;
    transaction
        .load_openmls_session_state(&context.conversation_generation)?
        .ok_or(NativeDurableSessionJobError::SessionNotFound)
}

fn create_session<'a>(
    provider: BorrowedDurableOpenMlsProvider<'a>,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    initial_epoch: u64,
) -> Result<OpenMlsSession<BorrowedDurableOpenMlsProvider<'a>>, NativeDurableSessionJobError> {
    Ok(OpenMlsSession::create_with_provider_and_generation(
        provider,
        Arc::clone(&context.identity),
        &context.peer_certificate,
        context.peer_leaf_signature_public_key,
        context.peer_trusted_root_public_key,
        context.predecessor.as_ref(),
        context.conversation_generation,
        current_slot,
        initial_epoch,
        context.role,
    )?)
}

fn restore_session<'a>(
    provider: BorrowedDurableOpenMlsProvider<'a>,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    stored: &StoredOpenMlsSessionState,
) -> Result<OpenMlsSession<BorrowedDurableOpenMlsProvider<'a>>, NativeDurableSessionJobError> {
    Ok(OpenMlsSession::restore_with_provider(
        provider,
        Arc::clone(&context.identity),
        &context.peer_certificate,
        context.peer_leaf_signature_public_key,
        context.peer_trusted_root_public_key,
        context.predecessor.as_ref(),
        current_slot,
        context.role,
        stored.metadata(),
        stored.runtime_snapshot_bytes(),
    )?)
}

fn require_role(
    context: &NativeDurableSessionContext,
    expected: SessionRole,
) -> Result<(), NativeDurableSessionJobError> {
    if context.role != expected {
        return Err(SecureCommunicationError::Conflict.into());
    }
    Ok(())
}

fn validate_mls_wire(wire: &[u8]) -> Result<(), NativeDurableSessionJobError> {
    if wire.is_empty() || wire.len() > MAX_MLS_WIRE_BYTES {
        return Err(SecureCommunicationError::InvalidLength.into());
    }
    Ok(())
}
