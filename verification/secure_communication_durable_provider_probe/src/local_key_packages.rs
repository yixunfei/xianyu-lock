//! Authenticated local publications, created before a peer is known.

use crate::{DurableOpenMlsProvider, DurableProviderError};
use cipher_vault_secure_comm_core::secure_communication::PublicCardBurnReason;
use rusqlite::{OptionalExtension, params};

const MAX_PUBLICATIONS: i64 = 64;

pub struct StoredLocalKeyPackage {
    pub certificate_hash: [u8; 32],
    pub initial_epoch: u64,
    pub key_package_ref: [u8; 32],
    pub exact_bytes: Vec<u8>,
    pub consumed: bool,
}

impl StoredLocalKeyPackage {
    fn validate(&self) -> Result<(), DurableProviderError> {
        if self.certificate_hash == [0; 32]
            || self.key_package_ref == [0; 32]
            || self.initial_epoch == 0
            || self.initial_epoch > i64::MAX as u64
            || self.exact_bytes.is_empty()
            || self.exact_bytes.len() > 65536
        {
            return Err(DurableProviderError::InvalidInput);
        }
        Ok(())
    }
}

impl DurableOpenMlsProvider {
    pub(crate) fn validate_local_publications(&self) -> Result<(), DurableProviderError> {
        let mut query = self.connection().prepare(
            "SELECT session_id FROM cvt_local_key_packages ORDER BY session_id LIMIT 65;",
        )?;
        let ids = query
            .query_map([], |row| row.get::<_, [u8; 16]>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if ids.len() > MAX_PUBLICATIONS as usize {
            return Err(DurableProviderError::LimitExceeded);
        }
        let card = self.load_public_card_state()?;
        for id in ids {
            if id == [0; 16] {
                return Err(DurableProviderError::Integrity);
            }
            let record = self
                .load_local_key_package(&id)?
                .ok_or(DurableProviderError::Integrity)?;
            if let Some(card) = &card {
                let status = card.status(id).ok();
                if let Some(status) = status {
                    let should_be_consumed = status
                        .reason
                        .is_some_and(|reason| reason != PublicCardBurnReason::Reserved)
                        || card.permits_retired_publication(id, record.key_package_ref);
                    if record.consumed != should_be_consumed {
                        return Err(DurableProviderError::Integrity);
                    }
                }
                if card.current_bindings().iter().any(|binding| {
                    binding.entry_id == id && binding.key_package_ref != record.key_package_ref
                }) {
                    return Err(DurableProviderError::Integrity);
                }
            }
            match (record.consumed, self.load_session_snapshot(&id)?) {
                (false, None) => {}
                (true, None)
                    if card.as_ref().is_some_and(|state| {
                        state.permits_retired_publication(id, record.key_package_ref)
                    }) => {}
                (true, Some(session))
                    if session.local_certificate_hash() == record.certificate_hash => {}
                _ => return Err(DurableProviderError::Integrity),
            }
        }
        Ok(())
    }

    pub fn load_local_key_package(
        &self,
        id: &[u8; 16],
    ) -> Result<Option<StoredLocalKeyPackage>, DurableProviderError> {
        self.require_active_transaction()?;
        let record = self
            .connection()
            .query_row(
                "SELECT certificate_hash, initial_epoch, key_package_ref, exact_bytes, consumed \
             FROM cvt_local_key_packages WHERE session_id=?1;",
                [id.as_slice()],
                |row| {
                    Ok(StoredLocalKeyPackage {
                        certificate_hash: row.get(0)?,
                        initial_epoch: row.get(1)?,
                        key_package_ref: row.get(2)?,
                        exact_bytes: row.get(3)?,
                        consumed: row.get(4)?,
                    })
                },
            )
            .optional()?;
        if let Some(record) = &record {
            record.validate()?;
        }
        Ok(record)
    }
}

pub(crate) fn insert(
    provider: &DurableOpenMlsProvider,
    id: &[u8; 16],
    record: &StoredLocalKeyPackage,
) -> Result<(), DurableProviderError> {
    provider.require_active_transaction()?;
    record.validate()?;
    if *id == [0; 16]
        || record.consumed
        || provider.load_session_snapshot(id)?.is_some()
        || provider.load_local_key_package(id)?.is_some()
    {
        return Err(DurableProviderError::Conflict);
    }
    let count: i64 = provider.connection().query_row(
        "SELECT count(*) FROM cvt_local_key_packages;",
        [],
        |row| row.get(0),
    )?;
    if count >= MAX_PUBLICATIONS {
        return Err(DurableProviderError::LimitExceeded);
    }
    provider.connection().execute(
        "INSERT INTO cvt_local_key_packages VALUES (?1, ?2, ?3, ?4, ?5, 0);",
        params![
            id,
            record.certificate_hash,
            record.initial_epoch,
            record.key_package_ref,
            record.exact_bytes
        ],
    )?;
    Ok(())
}

pub(crate) fn consume(
    provider: &DurableOpenMlsProvider,
    id: &[u8; 16],
) -> Result<(), DurableProviderError> {
    provider.require_active_transaction()?;
    let record = provider
        .load_local_key_package(id)?
        .ok_or(DurableProviderError::Conflict)?;
    let session = provider
        .load_session_snapshot(id)?
        .ok_or(DurableProviderError::Conflict)?;
    if record.consumed || session.local_certificate_hash() != record.certificate_hash {
        return Err(DurableProviderError::Conflict);
    }
    if provider.connection().execute(
        "UPDATE cvt_local_key_packages SET consumed=1 WHERE session_id=?1 AND consumed=0;",
        [id.as_slice()],
    )? != 1
    {
        return Err(DurableProviderError::Conflict);
    }
    Ok(())
}
