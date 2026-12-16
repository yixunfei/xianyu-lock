use std::{cell::Cell, path::Path, rc::Rc};

use cipher_vault_secure_comm_core::secure_communication::{
    DeliveryChainMode, DeliveryChainSnapshot, MlsSessionPhase, MlsSessionSnapshot,
    PublicCardSessionCardState,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_sqlite_storage::SqliteStorageProvider;
use openmls_traits::OpenMlsProvider;
use rusqlite::{Connection, OptionalExtension};
use secure_communication_openmls_probe::{
    openmls_probe::REQUIRED_CIPHERSUITE, strict_provider::StrictCrypto,
};
use secure_communication_sqlcipher_probe::SqlCipherDatabase;
use zeroize::Zeroizing;

use crate::{
    SESSION_ID_BYTES,
    checkpoint::{DurableCheckpointJournal, DurableDatabaseInspection},
    error::DurableProviderError,
    integrity::{AnchorRecord, DurableCommitReceipt, compute_state_digests},
    schema::{
        application_schema_exists, create_application_schema, uninitialized_database_is_empty,
        validate_application_schema, validate_provider_schema,
    },
    session_runtime::StoredOpenMlsSessionState,
    storage::{DurableOpenMlsStorage, JsonCodec},
    transaction::DurableProviderTransaction,
};

#[cfg(test)]
#[path = "provider_storage_fault_tests.rs"]
mod storage_fault_tests;

#[derive(Clone, Copy)]
enum DurableProviderOpenMode {
    InitializeEmpty,
    Inspect,
    Recover(DurableCommitReceipt),
}

pub struct DurableOpenMlsProvider {
    crypto: StrictCrypto,
    storage: DurableOpenMlsStorage,
    anchor_key: Zeroizing<[u8; 32]>,
    trusted_checkpoint: Cell<DurableCommitReceipt>,
    pending_checkpoint: Cell<Option<DurableCommitReceipt>>,
    rollback_floor: Cell<u64>,
    frozen: Cell<bool>,
}

/// Transaction-scoped OpenMLS provider view. Construction is intentionally
/// restricted to the coordinator transaction so product session code cannot
/// mutate durable MLS rows outside the exact checkpoint protocol.
pub struct BorrowedDurableOpenMlsProvider<'a> {
    provider: &'a DurableOpenMlsProvider,
}

impl<'a> BorrowedDurableOpenMlsProvider<'a> {
    pub(crate) fn new(provider: &'a DurableOpenMlsProvider) -> Self {
        Self { provider }
    }
}

pub(crate) struct PreparedDurableProviderInitialization {
    provider: DurableOpenMlsProvider,
    checkpoint: DurableCheckpointJournal,
}

impl PreparedDurableProviderInitialization {
    pub(crate) fn checkpoint(&self) -> DurableCheckpointJournal {
        self.checkpoint
    }

    pub(crate) fn finalize_after_checkpoint_creation(
        self,
        settled_checkpoint: DurableCheckpointJournal,
    ) -> Result<DurableOpenMlsProvider, DurableProviderError> {
        if settled_checkpoint != self.checkpoint {
            self.provider.freeze();
            return Err(DurableProviderError::CheckpointTransitionConflict);
        }
        self.provider
            .finalize_database_commit(self.checkpoint.committed(), settled_checkpoint)?;
        Ok(self.provider)
    }
}

impl DurableOpenMlsProvider {
    pub(crate) fn initialize_empty(
        path: &Path,
        database_key: &[u8; 32],
        anchor_key: [u8; 32],
    ) -> Result<PreparedDurableProviderInitialization, DurableProviderError> {
        let provider = Self::open_inner(
            path,
            database_key,
            anchor_key,
            DurableProviderOpenMode::InitializeEmpty,
        )?;
        let receipt = provider.trusted_checkpoint.get();
        provider.pending_checkpoint.set(Some(receipt));
        Ok(PreparedDurableProviderInitialization {
            provider,
            checkpoint: DurableCheckpointJournal::new(receipt),
        })
    }

    pub(crate) fn inspect_database(
        path: &Path,
        database_key: &[u8; 32],
        anchor_key: [u8; 32],
    ) -> Result<DurableDatabaseInspection, DurableProviderError> {
        let provider = Self::open_inner(
            path,
            database_key,
            anchor_key,
            DurableProviderOpenMode::Inspect,
        )?;
        Ok(DurableDatabaseInspection::new(
            provider.trusted_checkpoint.get(),
        ))
    }

    pub(crate) fn recover_with_settled_checkpoint(
        path: &Path,
        database_key: &[u8; 32],
        anchor_key: [u8; 32],
        checkpoint: DurableCheckpointJournal,
    ) -> Result<Self, DurableProviderError> {
        if checkpoint.pending().is_some() {
            return Err(DurableProviderError::CheckpointFinalizationRequired);
        }
        Self::open_inner(
            path,
            database_key,
            anchor_key,
            DurableProviderOpenMode::Recover(checkpoint.committed()),
        )
    }

    fn open_inner(
        path: &Path,
        database_key: &[u8; 32],
        anchor_key: [u8; 32],
        mode: DurableProviderOpenMode,
    ) -> Result<Self, DurableProviderError> {
        if database_key.iter().all(|byte| *byte == 0) || anchor_key.iter().all(|byte| *byte == 0) {
            return Err(DurableProviderError::InvalidKey);
        }
        let sqlcipher = SqlCipherDatabase::open(path, database_key)?;
        let mut connection = sqlcipher.into_connection();
        let trusted_checkpoint = prepare_database(&mut connection, &anchor_key, mode)?;
        let connection = Rc::new(connection);
        let provider = Self {
            crypto: StrictCrypto::default(),
            storage: DurableOpenMlsStorage::new(connection),
            anchor_key: Zeroizing::new(anchor_key),
            trusted_checkpoint: Cell::new(trusted_checkpoint),
            pending_checkpoint: Cell::new(None),
            rollback_floor: Cell::new(trusted_checkpoint.generation()),
            frozen: Cell::new(false),
        };
        provider.verify()?;
        Ok(provider)
    }

    pub(crate) fn begin_transaction(
        &self,
    ) -> Result<DurableProviderTransaction<'_>, DurableProviderError> {
        self.ensure_ready()?;
        if !self.connection().is_autocommit() {
            return Err(DurableProviderError::TransactionAlreadyActive);
        }
        self.connection().execute_batch("BEGIN IMMEDIATE;")?;
        match self.verify_locked_state() {
            Ok(anchor) => Ok(DurableProviderTransaction::new(self, anchor.generation)),
            Err(error) => {
                let _ = self.connection().execute_batch("ROLLBACK;");
                self.frozen.set(true);
                Err(error)
            }
        }
    }

    pub fn verify(&self) -> Result<(), DurableProviderError> {
        self.ensure_ready()?;
        if !self.connection().is_autocommit() {
            return Err(DurableProviderError::TransactionAlreadyActive);
        }
        self.connection().execute_batch("BEGIN IMMEDIATE;")?;
        let result = self.verify_locked_state().map(|_| ());
        let rollback = self.connection().execute_batch("ROLLBACK;");
        match (result, rollback) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), _) => {
                self.frozen.set(true);
                Err(error)
            }
            (Ok(()), Err(error)) => {
                self.frozen.set(true);
                Err(error.into())
            }
        }
    }

    pub fn generation(&self) -> Result<u64, DurableProviderError> {
        Ok(self.current_receipt()?.generation())
    }

    pub fn current_receipt(&self) -> Result<DurableCommitReceipt, DurableProviderError> {
        self.verify()?;
        Ok(self.trusted_checkpoint.get())
    }

    pub fn rollback_floor(&self) -> u64 {
        self.rollback_floor.get()
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen.get()
    }

    pub fn load_session_snapshot(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
    ) -> Result<Option<MlsSessionSnapshot>, DurableProviderError> {
        self.storage.require_transaction()?;
        let bytes = self
            .connection()
            .query_row(
                "SELECT snapshot FROM cvt_session_snapshots WHERE session_id=?1;",
                [session_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        bytes
            .map(|value| {
                MlsSessionSnapshot::decode(&value).map_err(|_| DurableProviderError::Integrity)
            })
            .transpose()
    }

    pub fn load_openmls_session_state(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
    ) -> Result<Option<StoredOpenMlsSessionState>, DurableProviderError> {
        let Some(metadata) = self.load_session_snapshot(session_id)? else {
            return Ok(None);
        };
        let (metadata_digest, runtime_snapshot) = self
            .connection()
            .query_row(
                "SELECT metadata_digest, runtime_snapshot FROM cvt_session_runtime \
                 WHERE session_id=?1;",
                [session_id.as_slice()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
            .ok_or(DurableProviderError::Integrity)?;
        Ok(Some(StoredOpenMlsSessionState::new(
            metadata,
            &metadata_digest,
            runtime_snapshot,
        )?))
    }

    pub fn load_public_card_state(
        &self,
    ) -> Result<Option<PublicCardSessionCardState>, DurableProviderError> {
        self.storage.require_transaction()?;
        let bytes = self
            .connection()
            .query_row(
                "SELECT state FROM cvt_public_card_state WHERE singleton=1;",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        bytes
            .map(|value| {
                PublicCardSessionCardState::decode(&value)
                    .map_err(|_| DurableProviderError::Integrity)
            })
            .transpose()
    }

    pub fn load_delivery_chain_snapshot(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        mode: DeliveryChainMode,
    ) -> Result<Option<DeliveryChainSnapshot>, DurableProviderError> {
        self.storage.require_transaction()?;
        let bytes = self
            .connection()
            .query_row(
                "SELECT snapshot FROM cvt_delivery_chains WHERE session_id=?1 AND mode=?2;",
                rusqlite::params![session_id, mode as u8],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        bytes
            .map(|value| {
                DeliveryChainSnapshot::decode_owned(Zeroizing::new(value))
                    .map_err(|_| DurableProviderError::Integrity)
            })
            .transpose()
    }

    pub fn load_outbox_exact(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        object_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, DurableProviderError> {
        self.load_exact("cvt_outbox", session_id, object_id)
    }

    pub fn load_inbox_exact(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        object_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, DurableProviderError> {
        self.load_exact("cvt_inbox", session_id, object_id)
    }

    pub(crate) fn connection(&self) -> &Connection {
        self.storage.connection()
    }

    pub(crate) fn require_active_transaction(&self) -> Result<(), DurableProviderError> {
        self.storage.require_transaction()?;
        Ok(())
    }

    pub(crate) fn anchor_key(&self) -> &[u8; 32] {
        &self.anchor_key
    }

    pub(crate) fn trusted_checkpoint(&self) -> DurableCommitReceipt {
        self.trusted_checkpoint.get()
    }

    pub(crate) fn mark_database_commit_pending(
        &self,
        receipt: DurableCommitReceipt,
    ) -> Result<(), DurableProviderError> {
        if self.pending_checkpoint.get().is_some() {
            self.freeze();
            return Err(DurableProviderError::CheckpointFinalizationRequired);
        }
        self.pending_checkpoint.set(Some(receipt));
        Ok(())
    }

    pub(crate) fn finalize_database_commit(
        &self,
        receipt: DurableCommitReceipt,
        settled_checkpoint: DurableCheckpointJournal,
    ) -> Result<(), DurableProviderError> {
        if self.pending_checkpoint.get() != Some(receipt)
            || settled_checkpoint.pending().is_some()
            || settled_checkpoint.committed() != receipt
        {
            self.freeze();
            return Err(DurableProviderError::CheckpointTransitionConflict);
        }
        self.trusted_checkpoint.set(receipt);
        self.rollback_floor
            .set(self.rollback_floor.get().max(receipt.generation()));
        self.pending_checkpoint.set(None);
        Ok(())
    }

    pub(crate) fn freeze(&self) {
        self.frozen.set(true);
    }

    fn ensure_ready(&self) -> Result<(), DurableProviderError> {
        if self.frozen.get() {
            return Err(DurableProviderError::Frozen);
        }
        if self.pending_checkpoint.get().is_some() {
            return Err(DurableProviderError::CheckpointFinalizationRequired);
        }
        Ok(())
    }

    pub(crate) fn validate_session_bindings(&self) -> Result<(), DurableProviderError> {
        self.validate_local_publications()?;
        self.validate_session_admissions()?;
        self.validate_public_card_state()?;
        let mut statement = self.connection().prepare(concat!(
            "SELECT sessions.session_id, sessions.snapshot, runtime.metadata_digest, ",
            "runtime.runtime_snapshot FROM cvt_session_snapshots AS sessions ",
            "LEFT JOIN cvt_session_runtime AS runtime ",
            "ON runtime.session_id=sessions.session_id ORDER BY sessions.session_id;"
        ))?;
        let mut rows = statement.query([])?;
        let mut group_session_ids = Vec::new();
        while let Some(row) = rows.next()? {
            let session_id = session_id_array(row.get(0)?)?;
            let snapshot_bytes: Vec<u8> = row.get(1)?;
            let snapshot = MlsSessionSnapshot::decode(&snapshot_bytes)
                .map_err(|_| DurableProviderError::Integrity)?;
            if snapshot.conversation_generation() != session_id {
                return Err(DurableProviderError::Integrity);
            }
            let runtime_digest = row.get::<_, Option<Vec<u8>>>(2)?;
            let runtime_snapshot = row.get::<_, Option<Vec<u8>>>(3)?;
            match (runtime_digest, runtime_snapshot) {
                (Some(digest), Some(runtime)) => {
                    StoredOpenMlsSessionState::new(snapshot.clone(), &digest, runtime)?;
                }
                (None, None) => {}
                _ => return Err(DurableProviderError::Integrity),
            }
            let group_id = GroupId::from_slice(&session_id);
            let group = MlsGroup::load(self.storage(), &group_id)?;
            match (snapshot.phase(), group) {
                (MlsSessionPhase::PendingBootstrap, None) => {}
                (MlsSessionPhase::PendingBootstrap, Some(_)) | (_, None) => {
                    return Err(DurableProviderError::Integrity);
                }
                (_, Some(group)) => {
                    if group.epoch().as_u64() != snapshot.epoch()
                        || group.ciphersuite() != REQUIRED_CIPHERSUITE
                    {
                        return Err(DurableProviderError::Integrity);
                    }
                    group_session_ids.push(
                        serde_json::to_vec(&group_id)
                            .map_err(|_| DurableProviderError::Integrity)?,
                    );
                }
            }
        }

        let orphan_runtime_rows: i64 = self.connection().query_row(
            "SELECT count(*) FROM cvt_session_runtime AS runtime LEFT JOIN \
             cvt_session_snapshots AS sessions ON sessions.session_id=runtime.session_id \
             WHERE sessions.session_id IS NULL;",
            [],
            |row| row.get(0),
        )?;
        if orphan_runtime_rows != 0 {
            return Err(DurableProviderError::Integrity);
        }

        let mut statement = self.connection().prepare(
            "SELECT DISTINCT group_id FROM openmls_group_data \
             WHERE data_type='group_state' ORDER BY group_id;",
        )?;
        let group_ids = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if group_ids != group_session_ids {
            return Err(DurableProviderError::Integrity);
        }
        self.validate_delivery_chain_bindings()?;
        Ok(())
    }

    fn validate_delivery_chain_bindings(&self) -> Result<(), DurableProviderError> {
        let mut statement = self.connection().prepare(concat!(
            "SELECT delivery.session_id, delivery.mode, delivery.snapshot, sessions.snapshot ",
            "FROM cvt_delivery_chains AS delivery ",
            "LEFT JOIN cvt_session_snapshots AS sessions ",
            "ON sessions.session_id=delivery.session_id ",
            "ORDER BY delivery.session_id, delivery.mode;"
        ))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let session_id = session_id_array(row.get(0)?)?;
            let mode_value =
                u8::try_from(row.get::<_, i64>(1)?).map_err(|_| DurableProviderError::Integrity)?;
            let mode = DeliveryChainMode::try_from(mode_value)
                .map_err(|_| DurableProviderError::Integrity)?;
            let delivery = DeliveryChainSnapshot::decode_owned(Zeroizing::new(row.get(2)?))
                .map_err(|_| DurableProviderError::Integrity)?;
            let session_bytes = row
                .get::<_, Option<Vec<u8>>>(3)?
                .ok_or(DurableProviderError::Integrity)?;
            let session = MlsSessionSnapshot::decode(&session_bytes)
                .map_err(|_| DurableProviderError::Integrity)?;
            if delivery.conversation_generation() != session_id || delivery.mode() != mode {
                return Err(DurableProviderError::Integrity);
            }
            delivery
                .validate_session_binding(&session)
                .map_err(|_| DurableProviderError::Integrity)?;
        }
        Ok(())
    }

    fn validate_public_card_state(&self) -> Result<(), DurableProviderError> {
        let bytes = self
            .connection()
            .query_row(
                "SELECT state FROM cvt_public_card_state WHERE singleton=1;",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(bytes) = bytes {
            PublicCardSessionCardState::decode(&bytes)
                .map_err(|_| DurableProviderError::Integrity)?;
        }
        Ok(())
    }

    fn verify_locked_state(&self) -> Result<AnchorRecord, DurableProviderError> {
        validate_application_schema(self.connection())?;
        validate_provider_schema(self.connection())?;
        let anchor = AnchorRecord::load(self.connection())?;
        anchor.verify_authenticator(self.anchor_key())?;
        let trusted = self.trusted_checkpoint.get();
        if anchor.generation < trusted.generation() {
            return Err(DurableProviderError::RollbackDetected);
        }
        if anchor.generation > trusted.generation() {
            return Err(DurableProviderError::TrustedCheckpointMismatch);
        }
        if compute_state_digests(self.connection())? != anchor.digests {
            return Err(DurableProviderError::Integrity);
        }
        if anchor.receipt() != trusted {
            return Err(DurableProviderError::ForkDetected);
        }
        self.validate_session_bindings()?;
        self.rollback_floor
            .set(self.rollback_floor.get().max(anchor.generation));
        Ok(anchor)
    }

    fn load_exact(
        &self,
        table: &'static str,
        session_id: &[u8; SESSION_ID_BYTES],
        object_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, DurableProviderError> {
        self.storage.require_transaction()?;
        let sql = match table {
            "cvt_outbox" => {
                "SELECT exact_bytes FROM cvt_outbox WHERE session_id=?1 AND object_id=?2;"
            }
            "cvt_inbox" => {
                "SELECT exact_bytes FROM cvt_inbox WHERE session_id=?1 AND object_id=?2;"
            }
            _ => return Err(DurableProviderError::InvalidInput),
        };
        Ok(self
            .connection()
            .query_row(sql, [session_id.as_slice(), object_id.as_slice()], |row| {
                row.get(0)
            })
            .optional()?)
    }
}

impl OpenMlsProvider for DurableOpenMlsProvider {
    type CryptoProvider = StrictCrypto;
    type RandProvider = StrictCrypto;
    type StorageProvider = DurableOpenMlsStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

impl OpenMlsProvider for BorrowedDurableOpenMlsProvider<'_> {
    type CryptoProvider = <DurableOpenMlsProvider as OpenMlsProvider>::CryptoProvider;
    type RandProvider = <DurableOpenMlsProvider as OpenMlsProvider>::RandProvider;
    type StorageProvider = <DurableOpenMlsProvider as OpenMlsProvider>::StorageProvider;

    fn storage(&self) -> &Self::StorageProvider {
        self.provider.storage()
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.provider.crypto()
    }

    fn rand(&self) -> &Self::RandProvider {
        self.provider.rand()
    }
}

fn prepare_database(
    connection: &mut Connection,
    anchor_key: &[u8; 32],
    mode: DurableProviderOpenMode,
) -> Result<DurableCommitReceipt, DurableProviderError> {
    match mode {
        DurableProviderOpenMode::InitializeEmpty => {
            initialize_empty_database(connection, anchor_key)?;
            Ok(AnchorRecord::load(connection)?.receipt())
        }
        DurableProviderOpenMode::Inspect => {
            require_recoverable_database(connection)?;
            Ok(AnchorRecord::load(connection)?.receipt())
        }
        DurableProviderOpenMode::Recover(receipt) => {
            require_recoverable_database(connection)?;
            Ok(receipt)
        }
    }
}

fn require_recoverable_database(connection: &Connection) -> Result<(), DurableProviderError> {
    if application_schema_exists(connection)? {
        return Ok(());
    }
    if uninitialized_database_is_empty(connection)? {
        Err(DurableProviderError::RollbackDetected)
    } else {
        Err(DurableProviderError::Integrity)
    }
}

fn initialize_empty_database(
    connection: &mut Connection,
    anchor_key: &[u8; 32],
) -> Result<(), DurableProviderError> {
    if application_schema_exists(connection)? || !uninitialized_database_is_empty(connection)? {
        return Err(DurableProviderError::Integrity);
    }
    run_openmls_migrations(connection)?;
    validate_provider_schema(connection)?;
    connection.execute_batch("BEGIN IMMEDIATE;")?;
    let result = (|| {
        create_application_schema(connection)?;
        let anchor = AnchorRecord::new(0, compute_state_digests(connection)?, anchor_key)?;
        anchor.insert_initial(connection)
    })();
    finish_setup_transaction(connection, result)
}

fn run_openmls_migrations(connection: &mut Connection) -> Result<(), DurableProviderError> {
    let mut storage = SqliteStorageProvider::<JsonCodec, &mut Connection>::new(connection);
    storage
        .run_migrations()
        .map_err(|error| DurableProviderError::Migration(error.to_string()))
}

fn finish_setup_transaction(
    connection: &Connection,
    result: Result<(), DurableProviderError>,
) -> Result<(), DurableProviderError> {
    match result {
        Ok(()) => {
            connection.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK;");
            Err(error)
        }
    }
}

fn session_id_array(value: Vec<u8>) -> Result<[u8; SESSION_ID_BYTES], DurableProviderError> {
    value
        .try_into()
        .map_err(|_| DurableProviderError::Integrity)
}
