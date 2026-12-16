use super::super::durable_checkpoint_store::NativeCheckpointStore;
use super::*;
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::{
    discard_local_key_package, publish_local_key_package,
};
use cipher_vault_secure_comm_durable::{
    CoordinatedDurableProviderTransaction, StoredLocalKeyPackage,
};

pub(crate) fn publish_local_recipient_key_package(
    coordinator: &NativeDurableProviderCoordinator,
    identity: Arc<DeviceIdentity>,
    generation: [u8; 16],
    current_slot: u64,
    initial_epoch: u64,
) -> Result<DurableKeyPackagePublication, NativeDurableSessionJobError> {
    if !identity.certificate().valid_at(current_slot) {
        return Err(SecureCommunicationError::Expired.into());
    }
    let certificate_hash = identity.certificate().canonical_hash()?;
    let transaction = coordinator.begin_transaction()?;
    if transaction
        .provider()
        .load_session_snapshot(&generation)?
        .is_some()
    {
        return Err(DurableProviderError::Conflict.into());
    }
    if let Some(record) = transaction.provider().load_local_key_package(&generation)? {
        if record.consumed
            || record.certificate_hash != certificate_hash
            || record.initial_epoch != initial_epoch
        {
            return Err(DurableProviderError::Conflict.into());
        }
        transaction.abort()?;
        return Ok(publication(
            record,
            coordinator.provider().current_receipt()?,
        ));
    }
    let (exact_bytes, key_package_ref) =
        publish_local_key_package(&transaction.openmls_provider(), identity, current_slot)?;
    let record = StoredLocalKeyPackage {
        certificate_hash,
        initial_epoch,
        key_package_ref,
        exact_bytes,
        consumed: false,
    };
    transaction.stage_local_key_package(&generation, &record)?;
    let receipt = transaction.commit()?;
    Ok(publication(record, receipt))
}

fn publication(
    record: StoredLocalKeyPackage,
    receipt: DurableCommitReceipt,
) -> DurableKeyPackagePublication {
    DurableKeyPackagePublication {
        queued: DurableQueuedCommit {
            receipt,
            object_id: Sha256::digest(&record.exact_bytes).into(),
        },
        key_package: record.exact_bytes,
        key_package_ref: record.key_package_ref,
    }
}

pub(super) fn load_join_session<'a>(
    transaction: &'a CoordinatedDurableProviderTransaction<'_, NativeCheckpointStore>,
    context: &NativeDurableSessionContext,
    current_slot: u64,
) -> Result<OpenMlsSession<BorrowedDurableOpenMlsProvider<'a>>, NativeDurableSessionJobError> {
    if let Some(stored) =
        transaction.load_openmls_session_state(&context.conversation_generation)?
    {
        return restore_session(
            transaction.openmls_provider(),
            context,
            current_slot,
            &stored,
        );
    }
    let record = transaction
        .provider()
        .load_local_key_package(&context.conversation_generation)?
        .ok_or(NativeDurableSessionJobError::SessionNotFound)?;
    if record.consumed
        || record.certificate_hash != context.identity.certificate().canonical_hash()?
    {
        return Err(DurableProviderError::Conflict.into());
    }
    let mut session = create_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        record.initial_epoch,
    )?;
    session.adopt_local_key_package(&record.exact_bytes, &record.key_package_ref)?;
    Ok(session)
}

pub(super) fn consume_publication_if_present(
    transaction: &CoordinatedDurableProviderTransaction<'_, NativeCheckpointStore>,
    generation: &[u8; 16],
) -> Result<(), NativeDurableSessionJobError> {
    if let Some(record) = transaction.provider().load_local_key_package(generation)? {
        discard_local_key_package(&transaction.openmls_provider(), &record.key_package_ref)?;
        transaction.consume_local_key_package(generation)?;
        cipher_vault_secure_comm_durable::public_cards::consume_public_card_entry(
            transaction,
            *generation,
            record.key_package_ref,
        )?;
    }
    Ok(())
}

pub(crate) fn read_session_outbox(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    sequence: u64,
) -> Result<DurableOutboundApplication, NativeDurableSessionJobError> {
    let transaction = coordinator.begin_transaction()?;
    let stored = load_session_state(&transaction, context)?;
    let session = restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?;
    drop(session);
    let (object_id, wire) = transaction
        .provider()
        .load_outbox_sequence(
            &context.conversation_generation,
            sequence,
            MAX_BOOTSTRAP_BUNDLE_BYTES,
        )?
        .ok_or(NativeError::NotFound)?;
    transaction.abort()?;
    let receipt = coordinator.provider().current_receipt()?;
    Ok(DurableOutboundApplication {
        queued: DurableQueuedCommit { receipt, object_id },
        wire,
    })
}
