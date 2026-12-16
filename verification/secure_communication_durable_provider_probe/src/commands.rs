//! Bounded, authenticated command outcomes committed with their MLS transition.

use rusqlite::{OptionalExtension, params};

use crate::{DurableOpenMlsProvider, DurableProviderError};

pub const MAX_COMMAND_RESULT_BYTES: usize = 1024 * 1024;
const MAX_COMMANDS: i64 = 256;
const MAX_COMMAND_STORAGE_BYTES: i64 = 16 * 1024 * 1024;

pub struct StoredCommandResult {
    pub request_digest: [u8; 32],
    pub sealed_result: Vec<u8>,
}

/// Sequence is authenticated by the command binding and rollback checkpoint.
/// The random suffix distinguishes concurrent proposals of the same sequence.
pub fn command_sequence(id: &[u8; 16]) -> Result<u64, DurableProviderError> {
    let sequence = u64::from_be_bytes(id[..8].try_into().unwrap());
    if sequence == 0 || sequence > i64::MAX as u64 {
        return Err(DurableProviderError::InvalidInput);
    }
    Ok(sequence)
}

impl DurableOpenMlsProvider {
    /// Bounded identifiers only; sealed outcomes stay inside the native caller.
    pub fn command_ids(
        &self,
        session_id: &[u8; 16],
    ) -> Result<Vec<[u8; 16]>, DurableProviderError> {
        self.require_active_transaction()?;
        let mut statement = self.connection().prepare(
            "SELECT command_id FROM cvt_command_results WHERE session_id=?1 ORDER BY command_id LIMIT ?2;",
        )?;
        let ids = statement
            .query_map(params![session_id, MAX_COMMANDS + 1], |row| row.get(0))?
            .collect::<Result<Vec<[u8; 16]>, _>>()?;
        if ids.len() > MAX_COMMANDS as usize {
            return Err(DurableProviderError::LimitExceeded);
        }
        Ok(ids)
    }

    pub fn load_command_result(
        &self,
        session_id: &[u8; 16],
        command_id: &[u8; 16],
    ) -> Result<Option<StoredCommandResult>, DurableProviderError> {
        self.require_active_transaction()?;
        self.connection()
            .query_row(
                "SELECT request_digest, sealed_result FROM cvt_command_results \
             WHERE session_id=?1 AND command_id=?2;",
                params![session_id, command_id],
                |row| {
                    Ok(StoredCommandResult {
                        request_digest: row.get(0)?,
                        sealed_result: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }
}

pub(crate) fn insert(
    provider: &DurableOpenMlsProvider,
    session_id: &[u8; 16],
    command_id: &[u8; 16],
    result: &StoredCommandResult,
) -> Result<(), DurableProviderError> {
    provider.require_active_transaction()?;
    if *session_id == [0; 16]
        || *command_id == [0; 16]
        || result.request_digest == [0; 32]
        || !(40..=MAX_COMMAND_RESULT_BYTES).contains(&result.sealed_result.len())
    {
        return Err(DurableProviderError::InvalidInput);
    }
    let next = command_sequence(command_id)?;
    // A successor is the caller's acknowledgement of the previously adopted
    // result. Delete and replace in this transaction: an abort retains it.
    if let Some(previous) = provider.command_ids(session_id)?.first() {
        if next <= command_sequence(previous)? {
            return Err(DurableProviderError::Conflict);
        }
    }
    provider.connection().execute(
        "DELETE FROM cvt_command_results WHERE session_id=?1;",
        [session_id.as_slice()],
    )?;
    let (count, bytes): (i64, i64) = provider.connection().query_row(
        "SELECT count(*), coalesce(sum(length(sealed_result)), 0) FROM cvt_command_results;",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if count >= MAX_COMMANDS
        || bytes + result.sealed_result.len() as i64 > MAX_COMMAND_STORAGE_BYTES
    {
        return Err(DurableProviderError::LimitExceeded);
    }
    provider.connection().execute(
        "INSERT INTO cvt_command_results VALUES (?1, ?2, ?3, ?4);",
        params![
            session_id,
            command_id,
            result.request_digest,
            result.sealed_result
        ],
    )?;
    Ok(())
}
