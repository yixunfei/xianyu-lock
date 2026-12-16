//! Authenticated update requests share the provider, inbox and outbox commit.
use super::*;

pub(crate) fn send_update_request(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
) -> Result<DurableOutboundApplication, NativeDurableSessionJobError> {
    let transaction = coordinator.begin_transaction()?;
    let stored = load_session_state(&transaction, context)?;
    let mut session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    let wire = session.prepare_update_request()?;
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

pub(crate) fn receive_update_request_and_prepare_commit(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    update_slot: u64,
    wire: &[u8],
) -> Result<DurableCommitAcceptance, NativeDurableSessionJobError> {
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
    session.receive_update_request(wire)?;
    let (commit, digest, epoch) = session.prepare_commit()?;
    transaction.stage_openmls_session_state(&session.export_durable_state()?)?;
    session.confirm_commit_enqueued(digest, update_slot)?;
    let state = session.export_durable_state()?;
    drop(session);
    let inbound_object_id = transaction.stage_openmls_inbound(&state, wire)?;
    let ack_object_id = transaction.stage_openmls_outbound(&state, &commit)?;
    context.stage_command(
        &transaction,
        CommandOutcome {
            primary: inbound_object_id,
            secondary: ack_object_id,
            digest,
            epoch,
            wire: &commit,
            ..Default::default()
        },
    )?;
    let receipt = transaction.commit()?;
    Ok(DurableCommitAcceptance {
        receipt,
        inbound_object_id,
        ack_object_id,
        commit_digest: digest,
        ack: commit,
        epoch,
    })
}
