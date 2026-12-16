use crate::{DurableOpenMlsProvider, DurableProviderError, MAX_EXACT_OBJECT_BYTES};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

pub type ExactOutboxEntry = ([u8; 32], Vec<u8>);

pub const OUTBOX_PAGE_SIZE: usize = 32;

pub struct OutboxRowMetadata {
    pub sequence: u64,
    pub object_id: [u8; 32],
    pub byte_length: usize,
}

pub struct StoredOutboxCommand {
    pub command_id: [u8; 16],
    pub operation: u32,
    pub recorded_at_ms: u64,
}

impl DurableOpenMlsProvider {
    pub fn load_outbox_command(
        &self,
        session: &[u8; 16],
        object: &[u8; 32],
    ) -> Result<Option<StoredOutboxCommand>, DurableProviderError> {
        self.require_active_transaction()?;
        self.connection().query_row(
            "SELECT command_id, operation, recorded_at_ms FROM cvt_outbox_commands WHERE session_id=?1 AND object_id=?2;",
            params![session, object],
            |row| Ok(StoredOutboxCommand {
                command_id: row.get(0)?,
                operation: row.get(1)?,
                recorded_at_ms: row.get(2)?,
            }),
        ).optional().map_err(Into::into)
    }
    /// One lookahead row supplies a stable, exclusive sequence cursor.
    pub fn outbox_page(
        &self,
        id: &[u8; 16],
        before: u64,
    ) -> Result<Vec<OutboxRowMetadata>, DurableProviderError> {
        self.require_active_transaction()?;
        if *id == [0; 16] || before > i64::MAX as u64 {
            return Err(DurableProviderError::InvalidInput);
        }
        let mut statement = self.connection().prepare(
            "SELECT sequence, object_id, length(exact_bytes) FROM cvt_outbox \
             WHERE session_id=?1 AND (?2=0 OR sequence<?2) \
             ORDER BY sequence DESC LIMIT ?3;",
        )?;
        let rows = statement
            .query_map(params![id, before, OUTBOX_PAGE_SIZE + 1], |row| {
                Ok(OutboxRowMetadata {
                    sequence: row.get(0)?,
                    object_id: row.get(1)?,
                    byte_length: row.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows
            .iter()
            .any(|row| row.byte_length == 0 || row.byte_length > MAX_EXACT_OBJECT_BYTES)
        {
            return Err(DurableProviderError::Integrity);
        }
        Ok(rows)
    }

    /// Reads one immutable queue row within the authenticated transaction.
    /// The byte budget is checked before allocating the SQLite blob.
    pub fn load_outbox_sequence(
        &self,
        id: &[u8; 16],
        sequence: u64,
        maximum: usize,
    ) -> Result<Option<ExactOutboxEntry>, DurableProviderError> {
        self.require_active_transaction()?;
        if *id == [0; 16]
            || sequence > i64::MAX as u64
            || maximum == 0
            || maximum > MAX_EXACT_OBJECT_BYTES
        {
            return Err(DurableProviderError::InvalidInput);
        }
        let length: Option<i64> = self
            .connection()
            .query_row(
                "SELECT length(exact_bytes) FROM cvt_outbox WHERE session_id=?1 AND sequence=?2;",
                params![id, sequence],
                |row| row.get(0),
            )
            .optional()?;
        let Some(length) = length else {
            return Ok(None);
        };
        if length <= 0 || length > maximum as i64 {
            return Err(DurableProviderError::LimitExceeded);
        }
        let (object_id, bytes): ([u8; 32], Vec<u8>) = self.connection().query_row(
            "SELECT object_id, exact_bytes FROM cvt_outbox WHERE session_id=?1 AND sequence=?2;",
            params![id, sequence],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if object_id != <[u8; 32]>::from(Sha256::digest(&bytes)) {
            return Err(DurableProviderError::Integrity);
        }
        Ok(Some((object_id, bytes)))
    }
}

pub(crate) fn insert_command(
    provider: &DurableOpenMlsProvider,
    session: &[u8; 16],
    object: &[u8; 32],
    command: &StoredOutboxCommand,
) -> Result<(), DurableProviderError> {
    provider.require_active_transaction()?;
    crate::command_sequence(&command.command_id)?;
    if !matches!(command.operation, 2 | 3 | 5 | 7 | 8 | 16 | 17)
        || !(1..=253_402_300_799_999).contains(&command.recorded_at_ms)
    {
        return Err(DurableProviderError::InvalidInput);
    }
    provider.connection().execute(
        "INSERT INTO cvt_outbox_commands VALUES (?1, ?2, ?3, ?4, ?5);",
        params![session, object, command.command_id, command.operation, command.recorded_at_ms],
    )?;
    Ok(())
}
