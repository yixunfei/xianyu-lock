use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{abi::*, executor::map_job_error, model::*};
use crate::error::{NativeError, NativeResult};
use crate::protected_secret;
use crate::secure_communication::durable_checkpoint_store::NativeDurableProviderCoordinator;
use crate::secure_communication::durable_session_job::command::{
    CommandJournal, RestoredCommandOutcome,
};
use crate::secure_communication::{
    TrustedPeerContext, durable_session_job::NativeDurableSessionContext,
};

pub(super) fn bind(
    operation: &JobOperation,
    context: &mut NativeDurableSessionContext,
    trusted: &TrustedPeerContext,
) -> NativeResult {
    if !operation.kind.journals_result() && !operation.kind.reads_command() {
        return Ok(());
    }
    let mut request = Zeroizing::new(Vec::new());
    request.extend_from_slice(&operation.update_slot.to_be_bytes());
    request.extend_from_slice(&operation.initial_epoch.to_be_bytes());
    request.extend_from_slice(&trusted.binding().invitation_id());
    request.extend_from_slice(&trusted.binding().key_package_ref());
    request.extend_from_slice(&Sha256::digest(trusted.key_package()));
    match &operation.payload {
        OperationPayload::Wire(wire) => request.extend_from_slice(wire),
        OperationPayload::ProtectedSend { plaintext } => {
            protected_secret::with_credential_bytes(plaintext.handle(), |bytes| {
                request.extend_from_slice(bytes);
                Ok(())
            })?;
        }
        OperationPayload::None | OperationPayload::Bootstrap => {}
    }
    context.command = Some(
        CommandJournal::new(
            context,
            operation.command_id,
            operation.kind as u32,
            &request,
        )
        .map_err(map_job_error)?,
    );
    Ok(())
}

pub(super) fn try_restore(
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    coordinator: &NativeDurableProviderCoordinator,
    reservation: &mut Option<protected_secret::ReservedCredential>,
) -> NativeResult<Option<JobResult>> {
    let Some(command) = &context.command else {
        return Ok(None);
    };
    let transaction = coordinator
        .begin_transaction()
        .map_err(|e| map_job_error(e.into()))?;
    let stored = transaction
        .provider()
        .load_command_result(&context.conversation_generation(), &command.id)
        .map_err(|e| map_job_error(e.into()))?;
    let receipt = coordinator.checkpoint().committed();
    if stored.is_some() {
        context
            .verify_admission(&transaction)
            .map_err(map_job_error)?;
    }
    if transaction.base_generation() != receipt.generation() {
        return Err(NativeError::Conflict);
    }
    transaction.abort().map_err(|e| map_job_error(e.into()))?;
    let Some(stored) = stored else {
        return if operation.kind.reads_command() {
            Err(NativeError::NotFound)
        } else {
            Ok(None)
        };
    };
    let restored = command
        .restore(stored, !operation.kind.reads_command())
        .map_err(map_job_error)?;
    if operation.kind.reads_command() {
        let OperationPayload::Wire(expected) = &operation.payload else {
            return Err(NativeError::InvalidParameter);
        };
        let valid = if operation.kind == OperationKind::InboxResultRead {
            expected.len() == 36
                && expected[..4] == restored.operation.to_be_bytes()
                && expected[4..] == restored.primary
        } else {
            expected.as_slice() == restored.operation.to_be_bytes()
        };
        if !valid {
            return Err(NativeError::Conflict);
        }
    }
    result_from_restored(operation.kind, restored, receipt.encode(), reservation).map(Some)
}

fn result_from_restored(
    kind: OperationKind,
    restored: RestoredCommandOutcome,
    receipt: [u8; 48],
    reservation: &mut Option<protected_secret::ReservedCredential>,
) -> NativeResult<JobResult> {
    let mut flags = RESULT_HAS_RECEIPT | RESULT_HAS_PRIMARY_OBJECT_ID;
    match restored.operation {
        OP_INITIATOR_BOOTSTRAP | OP_COMMIT_PREPARE => {
            flags |= RESULT_HAS_PROTOCOL_DIGEST | RESULT_HAS_EPOCH
        }
        OP_RECIPIENT_JOIN => flags |= RESULT_HAS_SECONDARY_OBJECT_ID,
        OP_UPDATE_REQUEST_RECEIVE => {
            flags |= RESULT_HAS_SECONDARY_OBJECT_ID | RESULT_HAS_PROTOCOL_DIGEST | RESULT_HAS_EPOCH
        }
        OP_COMMIT_RECEIVE => flags |= RESULT_HAS_SECONDARY_OBJECT_ID | RESULT_HAS_EPOCH,
        OP_INITIATOR_BOOTSTRAP_ACK
        | OP_APPLICATION_SEND
        | OP_UPDATE_REQUEST_SEND
        | OP_APPLICATION_RECEIVE
        | OP_COMMIT_ACK => {}
        _ => return Err(NativeError::StorageCorrupt),
    }
    let protected = if restored.operation == OP_APPLICATION_RECEIVE {
        let buffer = reservation.take().ok_or(NativeError::InternalPanic)?;
        let length = restored.plaintext.len();
        let (handle, protection) = buffer.commit(&restored.plaintext)?;
        Some(OwnedProtectedMessage::new(handle, length, protection)?)
    } else {
        None
    };
    JobResult::new(
        kind,
        restored.wire,
        JobResultMetadata {
            flags,
            receipt,
            primary_object_id: restored.primary,
            secondary_object_id: restored.secondary,
            protocol_digest: restored.digest,
            key_package_ref: restored.key_package_ref,
            epoch: restored.epoch,
            ..Default::default()
        },
        protected,
    )
}
