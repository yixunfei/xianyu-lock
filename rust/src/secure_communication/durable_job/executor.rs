use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};

use cipher_vault_secure_comm_durable::{DurableCommitReceipt, DurableProviderError};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret;
use crate::secure_communication::TrustedPeerContext;
use crate::secure_communication::durable_checkpoint_store::{
    NativeDurableProviderCoordinator, NativeDurableProviderError,
    initialize_native_durable_provider, recover_native_durable_provider,
};
use crate::secure_communication::durable_session_job::NativeDurableSessionContext;
use crate::secure_communication::durable_session_job::{
    NativeDurableSessionJobError, accept_commit_ack, accept_initiator_bootstrap_ack,
    inspect_recovered_session, join_recipient_bootstrap, prepare_commit,
    prepare_initiator_bootstrap, publish_local_recipient_key_package, read_session_outbox,
    receive_application_with_output, receive_commit_and_prepare_ack,
    receive_update_request_and_prepare_commit, send_application, send_update_request,
};

use super::abi::{
    MAX_JOB_OUTPUT_BYTES, OperationKind, RECOVERY_TOKEN_BYTES, RESULT_HAS_EPOCH,
    RESULT_HAS_KEY_PACKAGE_REF, RESULT_HAS_PRIMARY_OBJECT_ID, RESULT_HAS_PROTOCOL_DIGEST,
    RESULT_HAS_RECEIPT, RESULT_HAS_SECONDARY_OBJECT_ID, RESULT_HAS_SESSION_PHASE,
    RESULT_IS_RECOVERY_TOKEN,
};
use super::model::{
    Job, JobOperation, JobResult, JobResultMetadata, OperationPayload, OwnedProtectedMessage,
};
use super::recovery;

const MAX_JOBS: usize = 32;
const MAX_QUEUED_JOBS: usize = 8;
const WORKER_COUNT: usize = 2;

static JOBS: OnceLock<Mutex<HandleTable<Job>>> = OnceLock::new();
static EXECUTOR: OnceLock<NativeResult<SyncSender<Arc<Job>>>> = OnceLock::new();

fn jobs() -> &'static Mutex<HandleTable<Job>> {
    JOBS.get_or_init(|| Mutex::new(HandleTable::new(MAX_JOBS)))
}

pub(super) fn revoke_runtime() {
    if let Some(jobs) = JOBS.get()
        && let Ok(jobs) = jobs.lock()
    {
        for job in jobs.values() {
            job.revoke_runtime();
        }
    }
}

fn executor() -> NativeResult<&'static SyncSender<Arc<Job>>> {
    match EXECUTOR.get_or_init(start_executor) {
        Ok(sender) => Ok(sender),
        Err(error) => Err(*error),
    }
}

fn start_executor() -> NativeResult<SyncSender<Arc<Job>>> {
    let (sender, receiver) = sync_channel::<Arc<Job>>(MAX_QUEUED_JOBS);
    let receiver = Arc::new(Mutex::new(receiver));
    for index in 0..WORKER_COUNT {
        let worker_receiver = Arc::clone(&receiver);
        std::thread::Builder::new()
            .name(format!("cvt-secure-comm-{index}"))
            .spawn(move || worker_loop(&worker_receiver))
            .map_err(|_| NativeError::ThreadPoolFailure)?;
    }
    Ok(sender)
}

fn worker_loop(receiver: &Mutex<Receiver<Arc<Job>>>) {
    loop {
        let next = match receiver.lock() {
            Ok(receiver) => receiver.recv(),
            Err(_) => return,
        };
        match next {
            Ok(job) => run_job(&job),
            Err(_) => return,
        }
    }
}

fn run_job(job: &Arc<Job>) {
    let operation = match job.begin() {
        Ok(Some(operation)) => operation,
        Ok(None) => return,
        Err(error) => {
            job.fail(error);
            return;
        }
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| process(operation, job)));
    match outcome {
        Ok(Ok(result)) => {
            if let Err(error) = job.finish(result) {
                job.fail(error);
            }
        }
        Ok(Err(error)) => job.fail(error),
        Err(_) => job.fail(NativeError::InternalPanic),
    }
}

fn process(operation: JobOperation, job: &Job) -> NativeResult<JobResult> {
    let reservation = if matches!(
        operation.kind,
        OperationKind::ApplicationReceive
            | OperationKind::CommandResultRead
            | OperationKind::InboxResultRead
    ) {
        Some(protected_secret::ReservedCredential::reserve(
            crate::secure_communication::limits::MAX_APPLICATION_BYTES,
        )?)
    } else {
        None
    };
    job.begin_commit()?;
    operation.identity_lease.verify_anchor()?;
    if operation.kind == OperationKind::RecipientKeyPackage {
        return operation.identity_lease.with_verified_device(|identity| {
            let coordinator = open_coordinator(operation.kind, &operation.database_path)?;
            process_recipient_key_package(&operation, identity, &coordinator)
        });
    }
    operation
        .admission_lease
        .as_ref()
        .ok_or(NativeError::InvalidHandle)?
        .with_verified_registry(
            operation.current_slot,
            |registry, identity, trusted, identity_generation| {
                let mut context = NativeDurableSessionContext::from_trusted_peer(
                    identity,
                    &trusted,
                    operation.conversation_generation,
                    operation.role,
                )
                .map_err(crate::secure_communication::ffi::map_error)?;
                context
                    .bind_admission(&trusted, identity_generation)
                    .map_err(map_job_error)?;
                process_admitted(&operation, job, registry, &trusted, context, reservation)
            },
        )
}

fn process_admitted(
    operation: &JobOperation,
    job: &Job,
    registry: &mut crate::secure_communication::durable_identity_store::NativeDurableIdentityRegistry,
    trusted: &TrustedPeerContext,
    mut context: NativeDurableSessionContext,
    mut reservation: Option<protected_secret::ReservedCredential>,
) -> NativeResult<JobResult> {
    let (entry, card) = super::workflow::bound_entry(registry, operation, trusted)?;
    let coordinator = open_admitted_coordinator(operation, trusted, entry.is_some())?;
    super::workflow::verify_aggregate(entry.as_ref(), &coordinator)?;
    super::command_recovery::bind(operation, &mut context, trusted)?;
    let restored =
        super::command_recovery::try_restore(operation, &context, &coordinator, &mut reservation);
    if matches!(restored, Err(NativeError::NotFound)) {
        drop(coordinator);
        if operation.kind == OperationKind::CommandResultRead {
            super::workflow::reconcile_missing(registry, operation, trusted)?;
        }
        return Err(NativeError::NotFound);
    }
    if let Some(result) = restored? {
        super::workflow::complete(registry, operation)
            .map_err(|_| NativeError::RecoveryRequired)?;
        return bind_send_origin(operation, &context, &coordinator, result);
    }
    if matches!(
        operation.kind,
        OperationKind::InitiatorBootstrap | OperationKind::RecipientJoin
    ) {
        trusted
            .validate_bootstrap_at(operation.current_slot)
            .map_err(crate::secure_communication::ffi::map_error)?;
    }
    super::workflow::validate_successor(entry.as_ref(), operation)?;
    let before = coordinator.checkpoint().committed().encode();
    super::workflow::begin(
        registry,
        operation,
        &context,
        trusted,
        before,
        card.as_ref(),
    )?;
    let result = process_with_coordinator(operation, &context, trusted, reservation, &coordinator);
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            drop(coordinator);
            super::workflow::abort_if_uncommitted(registry, operation, before)?;
            if operation.kind.journals_result() {
                job.prove_not_committed();
            }
            return Err(error);
        }
    };
    super::workflow::complete(registry, operation).map_err(|_| NativeError::RecoveryRequired)?;
    bind_send_origin(operation, &context, &coordinator, result)
}

fn bind_send_origin(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    coordinator: &NativeDurableProviderCoordinator,
    mut result: JobResult,
) -> NativeResult<JobResult> {
    if !result.output.is_empty()
        && matches!(
            operation.kind,
            OperationKind::InitiatorBootstrap
                | OperationKind::RecipientJoin
                | OperationKind::ApplicationSend
                | OperationKind::CommitPrepare
                | OperationKind::CommitReceive
                | OperationKind::UpdateRequestSend
                | OperationKind::UpdateRequestReceive
                | OperationKind::CommandResultRead
                | OperationKind::InboxResultRead
                | OperationKind::OutboxRead
        )
    {
        result.send_origin = Some(
            crate::secure_communication::durable_session_job::attest_committed_outbox(
                coordinator,
                context,
                operation.current_slot,
                &result.output,
            )
            .map_err(|_| NativeError::RecoveryRequired)?,
        );
    }
    Ok(result)
}

fn process_with_coordinator(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    trusted: &TrustedPeerContext,
    reservation: Option<protected_secret::ReservedCredential>,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let result = match (operation.kind, &operation.payload) {
        (OperationKind::InitiatorBootstrap, OperationPayload::Bootstrap) => {
            process_initiator_bootstrap(
                operation,
                context,
                trusted.key_package(),
                trusted.binding().invitation_id(),
                trusted.binding().key_package_ref(),
                coordinator,
            )
        }
        (OperationKind::RecipientJoin, OperationPayload::Wire(wire)) => {
            process_recipient_join(operation, context, wire, coordinator)
        }
        (OperationKind::InitiatorBootstrapAck, OperationPayload::Wire(wire)) => {
            process_bootstrap_ack(operation, context, wire, coordinator)
        }
        (OperationKind::ApplicationSend, OperationPayload::ProtectedSend { plaintext }) => {
            process_application_send(operation, context, plaintext.handle(), coordinator)
        }
        (OperationKind::ApplicationReceive, OperationPayload::Wire(wire)) => {
            process_application_receive(operation, context, wire, reservation, coordinator)
        }
        (OperationKind::UpdateRequestSend, OperationPayload::None) => {
            process_update_request_send(operation, context, coordinator)
        }
        (OperationKind::UpdateRequestReceive, OperationPayload::Wire(wire)) => {
            process_update_request_receive(operation, context, wire, coordinator)
        }
        (OperationKind::CommitPrepare, OperationPayload::None) => {
            process_commit_prepare(operation, context, coordinator)
        }
        (OperationKind::CommitReceive, OperationPayload::Wire(wire)) => {
            process_commit_receive(operation, context, wire, coordinator)
        }
        (OperationKind::CommitAck, OperationPayload::Wire(wire)) => {
            process_commit_ack(operation, context, wire, coordinator)
        }
        (OperationKind::SnapshotExport, OperationPayload::None) => {
            process_snapshot_export(operation, context, coordinator)
        }
        (OperationKind::SnapshotRestore, OperationPayload::Wire(token)) => {
            process_snapshot_restore(operation, context, token, coordinator)
        }
        (OperationKind::OutboxRead, OperationPayload::Wire(sequence)) => {
            process_outbox_read(operation, context, sequence, coordinator)
        }
        (OperationKind::OutboxList, OperationPayload::Wire(cursor)) => {
            process_outbox_list(operation, context, cursor, coordinator)
        }
        _ => return Err(NativeError::InvalidParameter),
    }?;
    if result.output.len() > MAX_JOB_OUTPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok(result)
}

fn process_recipient_key_package(
    operation: &JobOperation,
    identity: Arc<crate::secure_communication::DeviceIdentity>,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    // Public-card packages are minted only with their one-time ledger. A
    // generic publication must never advance that shared provider checkpoint.
    let transaction = coordinator
        .begin_transaction()
        .map_err(map_provider_error)?;
    let has_card = transaction
        .provider()
        .load_public_card_state()
        .map_err(map_provider_error)?
        .is_some();
    transaction.abort().map_err(map_provider_error)?;
    if has_card {
        return Err(NativeError::Conflict);
    }
    let published = publish_local_recipient_key_package(
        coordinator,
        identity,
        operation.conversation_generation,
        operation.current_slot,
        operation.initial_epoch,
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(published.queued().receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID | RESULT_HAS_KEY_PACKAGE_REF;
    metadata.primary_object_id = published.queued().object_id();
    metadata.key_package_ref = published.key_package_ref();
    JobResult::new(
        operation.kind,
        published.key_package().to_vec(),
        metadata,
        None,
    )
}

fn process_initiator_bootstrap(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    key_package: &[u8],
    invitation_id: [u8; 16],
    key_package_ref: [u8; 32],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let published = prepare_initiator_bootstrap(
        coordinator,
        context,
        operation.current_slot,
        operation.initial_epoch,
        key_package,
        invitation_id,
        key_package_ref,
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(published.queued().receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID | RESULT_HAS_PROTOCOL_DIGEST | RESULT_HAS_EPOCH;
    metadata.primary_object_id = published.queued().object_id();
    metadata.protocol_digest = published.bundle_digest();
    metadata.epoch = published.epoch();
    JobResult::new(
        operation.kind,
        published.bootstrap().to_vec(),
        metadata,
        None,
    )
}

fn process_recipient_join(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    wire: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let joined = join_recipient_bootstrap(
        coordinator,
        context,
        operation.current_slot,
        operation.update_slot,
        wire,
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(joined.receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID | RESULT_HAS_SECONDARY_OBJECT_ID;
    metadata.primary_object_id = joined.inbound_object_id();
    metadata.secondary_object_id = joined.ack_object_id();
    JobResult::new(operation.kind, joined.ack().to_vec(), metadata, None)
}

fn process_bootstrap_ack(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    wire: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let accepted =
        accept_initiator_bootstrap_ack(coordinator, context, operation.current_slot, wire)
            .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(accepted.receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID;
    metadata.primary_object_id = accepted.object_id();
    JobResult::new(operation.kind, Vec::new(), metadata, None)
}

fn process_application_send(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    plaintext_handle: u64,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let published = protected_secret::with_credential_bytes(plaintext_handle, |plaintext| {
        send_application(coordinator, context, operation.current_slot, plaintext)
            .map_err(map_job_error)
    })?;
    let mut metadata = metadata_for_receipt(published.queued().receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID;
    metadata.primary_object_id = published.queued().object_id();
    JobResult::new(operation.kind, published.wire().to_vec(), metadata, None)
}

fn process_application_receive(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    wire: &[u8],
    reservation: Option<protected_secret::ReservedCredential>,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let reservation = reservation.ok_or(NativeError::InternalPanic)?;
    let (receipt, object_id, protected) = receive_application_with_output(
        coordinator,
        context,
        operation.current_slot,
        wire,
        move |plaintext| {
            let length = plaintext.len();
            let (handle, protection) = reservation.commit(plaintext)?;
            OwnedProtectedMessage::new(handle, length, protection).map_err(Into::into)
        },
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(receipt);
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID;
    metadata.primary_object_id = object_id;
    JobResult::new(operation.kind, Vec::new(), metadata, Some(protected))
}

fn process_commit_prepare(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let published = prepare_commit(
        coordinator,
        context,
        operation.current_slot,
        operation.update_slot,
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(published.queued().receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID | RESULT_HAS_PROTOCOL_DIGEST | RESULT_HAS_EPOCH;
    metadata.primary_object_id = published.queued().object_id();
    metadata.protocol_digest = published.commit_digest();
    metadata.epoch = published.base_epoch();
    JobResult::new(operation.kind, published.commit().to_vec(), metadata, None)
}

fn process_commit_receive(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    wire: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let accepted = receive_commit_and_prepare_ack(
        coordinator,
        context,
        operation.current_slot,
        operation.update_slot,
        wire,
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(accepted.receipt());
    metadata.flags |=
        RESULT_HAS_PRIMARY_OBJECT_ID | RESULT_HAS_SECONDARY_OBJECT_ID | RESULT_HAS_EPOCH;
    metadata.primary_object_id = accepted.inbound_object_id();
    metadata.secondary_object_id = accepted.ack_object_id();
    metadata.epoch = accepted.epoch();
    JobResult::new(operation.kind, accepted.ack().to_vec(), metadata, None)
}

fn process_commit_ack(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    wire: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let accepted = accept_commit_ack(coordinator, context, operation.current_slot, wire)
        .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(accepted.receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID;
    metadata.primary_object_id = accepted.object_id();
    JobResult::new(operation.kind, Vec::new(), metadata, None)
}

fn process_snapshot_export(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let recovered = inspect_recovered_session(coordinator, context, operation.current_slot)
        .map_err(map_job_error)?;
    let token = recovery::encode(context.conversation_generation(), &recovered);
    let mut metadata = metadata_for_receipt(recovered.receipt());
    metadata.flags |= RESULT_HAS_EPOCH | RESULT_HAS_SESSION_PHASE | RESULT_IS_RECOVERY_TOKEN;
    if recovered.update_due() {
        metadata.flags |= super::abi::RESULT_UPDATE_DUE;
    }
    metadata.epoch = recovered.epoch();
    metadata.session_phase = recovered.phase() as u8;
    JobResult::new(operation.kind, token.to_vec(), metadata, None)
}

fn process_snapshot_restore(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    token: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let recovered = inspect_recovered_session(coordinator, context, operation.current_slot)
        .map_err(map_job_error)?;
    let expected = recovery::encode(context.conversation_generation(), &recovered);
    recovery::verify_exact(&expected, token)?;
    let mut metadata = metadata_for_receipt(recovered.receipt());
    metadata.flags |= RESULT_HAS_EPOCH | RESULT_HAS_SESSION_PHASE;
    if recovered.update_due() {
        metadata.flags |= super::abi::RESULT_UPDATE_DUE;
    }
    metadata.epoch = recovered.epoch();
    metadata.session_phase = recovered.phase() as u8;
    JobResult::new(operation.kind, Vec::new(), metadata, None)
}

fn metadata_for_receipt(receipt: DurableCommitReceipt) -> JobResultMetadata {
    JobResultMetadata {
        flags: RESULT_HAS_RECEIPT,
        receipt: receipt.encode(),
        ..JobResultMetadata::default()
    }
}

fn process_outbox_read(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    bytes: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let sequence = u64::from_be_bytes(bytes.try_into().map_err(|_| NativeError::InvalidLength)?);
    let published = read_session_outbox(coordinator, context, operation.current_slot, sequence)
        .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(published.queued().receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID;
    metadata.primary_object_id = published.queued().object_id();
    JobResult::new(operation.kind, published.wire().to_vec(), metadata, None)
}

fn process_outbox_list(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    bytes: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let before = u64::from_be_bytes(bytes.try_into().map_err(|_| NativeError::InvalidLength)?);
    let output = crate::secure_communication::durable_session_job::list_session_outbox(
        coordinator,
        context,
        operation.current_slot,
        before,
    )
    .map_err(map_job_error)?;
    let metadata = metadata_for_receipt(
        coordinator
            .provider()
            .current_receipt()
            .map_err(map_provider_error)?,
    );
    JobResult::new(operation.kind, output, metadata, None)
}

fn open_coordinator(
    kind: OperationKind,
    path: &std::path::Path,
) -> NativeResult<NativeDurableProviderCoordinator> {
    match recover_native_durable_provider(path) {
        Ok(coordinator) => Ok(coordinator),
        Err(NativeDurableProviderError::Provider(
            DurableProviderError::CheckpointJournalMissing,
        )) if kind.creates_session() => {
            initialize_native_durable_provider(path).map_err(map_native_provider_error)
        }
        Err(error) => Err(map_native_provider_error(error)),
    }
}

fn open_admitted_coordinator(
    operation: &JobOperation,
    trusted: &TrustedPeerContext,
    known_session: bool,
) -> NativeResult<NativeDurableProviderCoordinator> {
    if known_session {
        return recover_native_durable_provider(&operation.database_path)
            .map_err(|_| NativeError::RecoveryRequired);
    }
    if matches!(
        operation.kind,
        OperationKind::InitiatorBootstrap | OperationKind::RecipientJoin
    ) && let Err(error) = trusted.validate_bootstrap_at(operation.current_slot)
    {
        if !operation.database_path.is_file() {
            return Err(crate::secure_communication::ffi::map_error(error));
        }
        // Expired invitations may recover an existing committed outcome,
        // but must never initialize a new database or advance MLS state.
        return recover_native_durable_provider(&operation.database_path)
            .map_err(map_native_provider_error);
    }
    open_coordinator(operation.kind, &operation.database_path)
}

fn map_native_provider_error(error: NativeDurableProviderError) -> NativeError {
    match error {
        NativeDurableProviderError::DeviceKeyUnavailable => NativeError::Unavailable,
        NativeDurableProviderError::DeviceKeyRejected => NativeError::AuthenticationFailed,
        NativeDurableProviderError::KeyDerivationFailed => NativeError::CryptoFailure,
        NativeDurableProviderError::Provider(error) => map_provider_error(error),
    }
}

pub(super) fn map_job_error(error: NativeDurableSessionJobError) -> NativeError {
    match error {
        NativeDurableSessionJobError::Provider(error) => map_provider_error(error),
        NativeDurableSessionJobError::Session(error) => {
            crate::secure_communication::ffi::map_error(error)
        }
        NativeDurableSessionJobError::OutputBoundary(error) => error,
        NativeDurableSessionJobError::SessionNotFound => NativeError::InvalidHandle,
    }
}

fn map_provider_error(error: DurableProviderError) -> NativeError {
    match error {
        DurableProviderError::LimitExceeded => NativeError::InvalidLength,
        DurableProviderError::InvalidInput => NativeError::InvalidParameter,
        DurableProviderError::CheckpointStoreUnavailable => NativeError::Unavailable,
        DurableProviderError::CheckpointStoreIndeterminate
        | DurableProviderError::CheckpointFinalizationRequired => NativeError::RecoveryRequired,
        DurableProviderError::TransactionAlreadyActive => NativeError::ThreadPoolFailure,
        DurableProviderError::SqlCipher(_)
        | DurableProviderError::Database(_)
        | DurableProviderError::Storage(_)
        | DurableProviderError::Migration(_)
        | DurableProviderError::InjectedFault => NativeError::CryptoFailure,
        DurableProviderError::InvalidKey
        | DurableProviderError::Integrity
        | DurableProviderError::UnsupportedSchema { .. }
        | DurableProviderError::RollbackDetected
        | DurableProviderError::TrustedCheckpointMismatch
        | DurableProviderError::ForkDetected
        | DurableProviderError::CheckpointJournalCorrupt
        | DurableProviderError::CheckpointJournalMissing
        | DurableProviderError::CheckpointTransitionConflict
        | DurableProviderError::Frozen
        | DurableProviderError::Conflict
        | DurableProviderError::GenerationExhausted => NativeError::AuthenticationFailed,
    }
}

pub(crate) fn submit(operation: JobOperation) -> NativeResult<u64> {
    let sender = executor()?;
    let job = Arc::new(Job::new(operation));
    let handle = jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::clone(&job))?;
    match sender.try_send(job) {
        Ok(()) => Ok(handle),
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
            let _ = jobs()
                .lock()
                .map_err(|_| NativeError::ThreadPoolFailure)?
                .destroy(handle);
            Err(NativeError::ThreadPoolFailure)
        }
    }
}

pub(crate) fn get(handle: u64) -> NativeResult<Arc<Job>> {
    jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    let job = {
        let mut table = jobs().lock().map_err(|_| NativeError::ThreadPoolFailure)?;
        match table.get(handle) {
            Ok(job) => job,
            Err(NativeError::InvalidHandle) => return table.destroy(handle),
            Err(error) => return Err(error),
        }
    };
    let _ = job.cancel()?;
    jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

#[cfg(test)]
pub(crate) fn insert_cancellation_fixture(status: u32) -> NativeResult<u64> {
    jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(Job::cancellation_fixture(status)))
}

const _: () = assert!(RECOVERY_TOKEN_BYTES <= MAX_JOB_OUTPUT_BYTES);

fn process_update_request_send(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let published =
        send_update_request(coordinator, context, operation.current_slot).map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(published.queued().receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID;
    metadata.primary_object_id = published.queued().object_id();
    JobResult::new(operation.kind, published.wire().to_vec(), metadata, None)
}

fn process_update_request_receive(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    wire: &[u8],
    coordinator: &NativeDurableProviderCoordinator,
) -> NativeResult<JobResult> {
    let published = receive_update_request_and_prepare_commit(
        coordinator,
        context,
        operation.current_slot,
        operation.update_slot,
        wire,
    )
    .map_err(map_job_error)?;
    let mut metadata = metadata_for_receipt(published.receipt());
    metadata.flags |= RESULT_HAS_PRIMARY_OBJECT_ID
        | RESULT_HAS_SECONDARY_OBJECT_ID
        | RESULT_HAS_PROTOCOL_DIGEST
        | RESULT_HAS_EPOCH;
    metadata.primary_object_id = published.inbound_object_id();
    metadata.secondary_object_id = published.ack_object_id();
    metadata.protocol_digest = published.commit_digest();
    metadata.epoch = published.epoch();
    JobResult::new(operation.kind, published.ack().to_vec(), metadata, None)
}
