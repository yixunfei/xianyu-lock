//! One-time trusted admission consumption inside the session aggregate.

use crate::{DurableOpenMlsProvider, DurableProviderError};
use rusqlite::{OptionalExtension, params};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredSessionAdmission {
    pub admission_id: [u8; 16],
    pub invitation_id: [u8; 16],
    pub key_package_ref: [u8; 32],
    pub binding_digest: [u8; 32],
    pub local_certificate_hash: [u8; 32],
    pub peer_certificate_hash: [u8; 32],
    pub identity_generation: u64,
}

impl StoredSessionAdmission {
    pub fn matches_recovered(&self, current: &Self) -> bool {
        self.admission_id == current.admission_id
            && self.invitation_id == current.invitation_id
            && self.key_package_ref == current.key_package_ref
            && self.binding_digest == current.binding_digest
            && self.local_certificate_hash == current.local_certificate_hash
            && self.peer_certificate_hash == current.peer_certificate_hash
            && self.identity_generation <= current.identity_generation
    }
}

impl DurableOpenMlsProvider {
    pub fn load_session_admission(
        &self,
        id: &[u8; 16],
    ) -> Result<Option<StoredSessionAdmission>, DurableProviderError> {
        self.require_active_transaction()?;
        self.connection().query_row(
            "SELECT admission_id, invitation_id, key_package_ref, binding_digest, local_certificate_hash, \
             peer_certificate_hash, identity_generation FROM cvt_session_admissions WHERE session_id=?1;",
            [id.as_slice()], |row| Ok(StoredSessionAdmission {
                admission_id: row.get(0)?, invitation_id: row.get(1)?, key_package_ref: row.get(2)?,
                binding_digest: row.get(3)?, local_certificate_hash: row.get(4)?,
                peer_certificate_hash: row.get(5)?, identity_generation: row.get(6)?,
            }),
        ).optional().map_err(Into::into)
    }

    pub(crate) fn validate_session_admissions(&self) -> Result<(), DurableProviderError> {
        let mut query = self
            .connection()
            .prepare("SELECT session_id FROM cvt_session_admissions LIMIT 65;")?;
        let ids = query
            .query_map([], |row| row.get::<_, [u8; 16]>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if ids.len() > 64 {
            return Err(DurableProviderError::LimitExceeded);
        }
        for id in ids {
            let record = self
                .load_session_admission(&id)?
                .ok_or(DurableProviderError::Integrity)?;
            validate_record(self, &id, &record)?;
        }
        Ok(())
    }
}

fn validate_record(
    provider: &DurableOpenMlsProvider,
    id: &[u8; 16],
    record: &StoredSessionAdmission,
) -> Result<(), DurableProviderError> {
    if *id == [0; 16]
        || record.admission_id == [0; 16]
        || record.invitation_id == [0; 16]
        || record.key_package_ref == [0; 32]
        || record.binding_digest == [0; 32]
        || record.identity_generation == 0
        || record.identity_generation > i64::MAX as u64
    {
        return Err(DurableProviderError::InvalidInput);
    }
    let session = provider
        .load_session_snapshot(id)?
        .ok_or(DurableProviderError::Conflict)?;
    if session.local_certificate_hash() != record.local_certificate_hash
        || session.peer_certificate_hash() != record.peer_certificate_hash
    {
        return Err(DurableProviderError::Conflict);
    }
    Ok(())
}

pub(crate) fn insert(
    provider: &DurableOpenMlsProvider,
    id: &[u8; 16],
    record: &StoredSessionAdmission,
) -> Result<(), DurableProviderError> {
    provider.require_active_transaction()?;
    validate_record(provider, id, record)?;
    let used: bool = provider.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM cvt_session_admissions WHERE session_id=?1 OR invitation_id=?2 OR key_package_ref=?3);",
        params![id, record.invitation_id, record.key_package_ref], |row| row.get(0),
    )?;
    if used {
        return Err(DurableProviderError::Conflict);
    }
    let count: i64 = provider.connection().query_row(
        "SELECT count(*) FROM cvt_session_admissions;",
        [],
        |row| row.get(0),
    )?;
    if count >= 64 {
        return Err(DurableProviderError::LimitExceeded);
    }
    provider.connection().execute(
        "INSERT INTO cvt_session_admissions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
        params![
            id,
            record.admission_id,
            record.invitation_id,
            record.key_package_ref,
            record.binding_digest,
            record.local_certificate_hash,
            record.peer_certificate_hash,
            record.identity_generation
        ],
    )?;
    Ok(())
}
