use super::*;
use crate::secure_communication::send_origin::{self, ORIGIN_BYTES, SendOriginFacts};

/// Called only after the workflow and provider commits have completed.
pub(crate) fn attest_committed_outbox(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    slot: u64,
    wire: &[u8],
) -> Result<[u8; ORIGIN_BYTES], NativeDurableSessionJobError> {
    let object = Sha256::digest(wire).into();
    let transaction = coordinator.begin_transaction()?;
    context.verify_admission(&transaction)?;
    let provider = transaction.provider();
    let stored = provider
        .load_outbox_exact(&context.conversation_generation, &object)?
        .ok_or(NativeError::NotFound)?;
    if stored != wire {
        return Err(DurableProviderError::Integrity.into());
    }
    let source = provider
        .load_outbox_command(&context.conversation_generation, &object)?
        .ok_or(DurableProviderError::Integrity)?;
    let command = source.command_id;
    let operation = source.operation;
    let facts = SendOriginFacts {
        operation,
        command,
        object,
        slot,
        role: if context.role.is_initiator() { 1 } else { 2 },
        conversation: context.conversation_generation,
        identity: Sha256::digest(context.identity.certificate().encode()?).into(),
        wire_length: u32::try_from(wire.len()).map_err(|_| NativeError::InvalidLength)?,
    };
    transaction.abort()?;
    send_origin::attest(&facts).map_err(Into::into)
}
