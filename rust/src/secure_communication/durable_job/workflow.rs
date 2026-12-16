use super::model::JobOperation;
use crate::error::{NativeError, NativeResult};
use crate::secure_communication::durable_identity_ffi::map_core_error;
use crate::secure_communication::durable_identity_store::NativeDurableIdentityRegistry;
use crate::secure_communication::durable_session_job::NativeDurableSessionContext;
use crate::secure_communication::{DurableWorkflowEntry, TrustedPeerContext};

#[path = "public_card_scope.rs"]
mod public_card;

pub(super) fn bound_entry(
    registry: &mut NativeDurableIdentityRegistry,
    operation: &JobOperation,
    trusted: &TrustedPeerContext,
) -> NativeResult<(
    Option<DurableWorkflowEntry>,
    Option<crate::secure_communication::PublicCardSessionCardState>,
)> {
    let card = public_card::authenticate(registry, operation)?;
    if let Some(card) = &card {
        let entry = registry
            .verify_public_card_workflow_binding(
                &operation.conversation_generation,
                &trusted.binding().admission_id(),
                if operation.role.is_initiator() { 1 } else { 2 },
                operation
                    .database_path
                    .to_str()
                    .ok_or(NativeError::InvalidParameter)?,
                card,
            )
            .map_err(map_core_error)?;
        return Ok((entry, Some(card.clone())));
    }
    let entry = registry
        .verify_workflow_binding(
            &operation.conversation_generation,
            &trusted.binding().admission_id(),
            if operation.role.is_initiator() { 1 } else { 2 },
            operation
                .database_path
                .to_str()
                .ok_or(NativeError::InvalidParameter)?,
        )
        .map_err(map_core_error)?;
    Ok((entry, None))
}

pub(super) fn verify_aggregate(
    entry: Option<&DurableWorkflowEntry>,
    coordinator: &crate::secure_communication::durable_checkpoint_store::NativeDurableProviderCoordinator,
) -> NativeResult {
    let Some(entry) = entry else {
        return Ok(());
    };
    let transaction = coordinator
        .begin_transaction()
        .map_err(|_| NativeError::RecoveryRequired)?;
    let stored = transaction
        .provider()
        .load_command_result(&entry.conversation_generation, &entry.command_id)
        .map_err(|_| NativeError::RecoveryRequired)?;
    transaction
        .abort()
        .map_err(|_| NativeError::RecoveryRequired)?;
    match stored {
        Some(stored) if !entry.aborted && stored.request_digest == entry.request_digest => Ok(()),
        // An authenticated abort already proved this command uncommitted.
        // Other settled card sessions may subsequently advance the provider.
        None if entry.aborted => Ok(()),
        None if !entry.completed
            && coordinator.checkpoint().committed().encode() == entry.base_receipt =>
        {
            Ok(())
        }
        _ => Err(NativeError::RecoveryRequired),
    }
}

pub(super) fn validate_successor(
    entry: Option<&DurableWorkflowEntry>,
    operation: &JobOperation,
) -> NativeResult {
    if !operation.kind.journals_result() {
        return Ok(());
    }
    let sequence = cipher_vault_secure_comm_durable::command_sequence(&operation.command_id)
        .map_err(|_| NativeError::InvalidParameter)?;
    if let Some(entry) = entry {
        let previous = cipher_vault_secure_comm_durable::command_sequence(&entry.command_id)
            .map_err(|_| NativeError::RecoveryRequired)?;
        if sequence <= previous {
            return Err(NativeError::Conflict);
        }
        if !entry.completed && !entry.aborted {
            return Err(NativeError::RecoveryRequired);
        }
    }
    Ok(())
}

pub(super) fn begin(
    registry: &mut NativeDurableIdentityRegistry,
    operation: &JobOperation,
    context: &NativeDurableSessionContext,
    trusted: &TrustedPeerContext,
    base_receipt: [u8; 48],
    card: Option<&crate::secure_communication::PublicCardSessionCardState>,
) -> NativeResult {
    if !operation.kind.journals_result() {
        return Ok(());
    }
    let command = context
        .command
        .as_ref()
        .ok_or(NativeError::InvalidParameter)?;
    let entry = DurableWorkflowEntry {
        conversation_generation: operation.conversation_generation,
        admission_id: trusted.binding().admission_id(),
        role: if operation.role.is_initiator() { 1 } else { 2 },
        database_path: operation
            .database_path
            .to_str()
            .ok_or(NativeError::InvalidParameter)?
            .to_owned(),
        command_id: operation.command_id,
        operation: operation.kind as u32,
        request_digest: command.request_digest(),
        base_receipt,
        completed: false,
        aborted: false,
    };
    match card {
        Some(card) => registry.begin_public_card_workflow_command(entry, card),
        None => registry.begin_workflow_command(entry),
    }
    .map_err(map_core_error)
}

pub(super) fn abort_if_uncommitted(
    registry: &mut NativeDurableIdentityRegistry,
    operation: &JobOperation,
    before: [u8; 48],
) -> NativeResult {
    if !operation.kind.journals_result()
        && operation.kind != super::abi::OperationKind::CommandResultRead
    {
        return Ok(());
    }
    let coordinator =
        crate::secure_communication::durable_checkpoint_store::recover_native_durable_provider(
            &operation.database_path,
        )
        .map_err(|_| NativeError::RecoveryRequired)?;
    if coordinator.checkpoint().committed().encode() != before {
        return Err(NativeError::RecoveryRequired);
    }
    let transaction = coordinator
        .begin_transaction()
        .map_err(|_| NativeError::RecoveryRequired)?;
    let stored = transaction
        .provider()
        .load_command_result(&operation.conversation_generation, &operation.command_id)
        .map_err(|_| NativeError::RecoveryRequired)?;
    transaction
        .abort()
        .map_err(|_| NativeError::RecoveryRequired)?;
    if stored.is_some() {
        return Err(NativeError::RecoveryRequired);
    }
    registry
        .abort_workflow_command(&operation.conversation_generation, &operation.command_id)
        .map_err(map_core_error)
}

pub(super) fn reconcile_missing(
    registry: &mut NativeDurableIdentityRegistry,
    operation: &JobOperation,
    trusted: &TrustedPeerContext,
) -> NativeResult {
    let Some(entry) = registry
        .workflow_for_session(&operation.conversation_generation)
        .map_err(map_core_error)?
    else {
        return Ok(());
    };
    if entry.command_id != operation.command_id || entry.completed || entry.aborted {
        return Ok(());
    }
    let super::model::OperationPayload::Wire(expected) = &operation.payload else {
        return Err(NativeError::InvalidParameter);
    };
    if expected.as_slice() != entry.operation.to_be_bytes()
        || operation.database_path.to_str() != Some(entry.database_path.as_str())
        || entry.admission_id != trusted.binding().admission_id()
        || entry.role != if operation.role.is_initiator() { 1 } else { 2 }
    {
        return Err(NativeError::Conflict);
    }
    // Unlike retrying MLS, this read proves a crashed pre-commit intent did
    // not advance the aggregate. It is safe without the original plaintext.
    abort_if_uncommitted(registry, operation, entry.base_receipt)
}

pub(super) fn complete(
    registry: &mut NativeDurableIdentityRegistry,
    operation: &JobOperation,
) -> NativeResult {
    if operation.command_id == [0; 16] {
        return Ok(());
    }
    if operation.kind == super::abi::OperationKind::InboxResultRead {
        let entry = registry
            .workflow_for_session(&operation.conversation_generation)
            .map_err(map_core_error)?;
        if entry.is_none_or(|entry| entry.command_id != operation.command_id) {
            return Ok(());
        }
    }
    registry
        .complete_workflow_command(&operation.conversation_generation, &operation.command_id)
        .map_err(map_core_error)
}
