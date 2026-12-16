use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use cipher_vault_secure_comm_durable::{
    DurableOpenMlsProvider, OUTBOX_PAGE_SIZE, OutboxRowMetadata,
};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryPage {
    version: u8,
    entries: Vec<HistoryEntry>,
    next_before: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryEntry {
    sequence: u64,
    object_id: String,
    command_id: String,
    operation: u32,
    recorded_at_ms: u64,
    byte_length: usize,
}

/// Reads metadata under the same authenticated admission as exact outbox reads.
/// Command plaintext is never exported; its native allocation is zeroized.
pub(crate) fn list_session_outbox(
    coordinator: &NativeDurableProviderCoordinator,
    context: &NativeDurableSessionContext,
    current_slot: u64,
    before: u64,
) -> Result<Vec<u8>, NativeDurableSessionJobError> {
    let transaction = coordinator.begin_transaction()?;
    let stored = load_session_state(&transaction, context)?;
    drop(restore_session(
        transaction.openmls_provider(),
        context,
        current_slot,
        &stored,
    )?);
    let provider = transaction.provider();
    let mut rows = provider.outbox_page(&context.conversation_generation, before)?;
    let has_more = rows.len() > OUTBOX_PAGE_SIZE;
    rows.truncate(OUTBOX_PAGE_SIZE);
    let entries = authenticate_entries(provider, context, &rows)?;
    let next_before = if has_more {
        Some(rows.last().ok_or(DurableProviderError::Integrity)?.sequence)
    } else {
        None
    };
    let encoded = serde_json::to_vec(&HistoryPage {
        version: 1,
        entries,
        next_before,
    })
    .map_err(|_| NativeError::InvalidParameter)?;
    transaction.abort()?;
    Ok(encoded)
}

fn authenticate_entries(
    provider: &DurableOpenMlsProvider,
    context: &NativeDurableSessionContext,
    rows: &[OutboxRowMetadata],
) -> Result<Vec<HistoryEntry>, NativeDurableSessionJobError> {
    rows.iter()
        .map(|row| {
            let source = provider
                .load_outbox_command(&context.conversation_generation, &row.object_id)?
                .ok_or(DurableProviderError::Integrity)?;
            Ok(HistoryEntry {
                sequence: row.sequence,
                object_id: URL_SAFE.encode(row.object_id),
                command_id: URL_SAFE.encode(source.command_id),
                operation: source.operation,
                recorded_at_ms: source.recorded_at_ms,
                byte_length: row.byte_length,
            })
        })
        .collect()
}
