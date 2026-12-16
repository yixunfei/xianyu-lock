use thiserror::Error;

#[derive(Debug, Error)]
pub enum DurableStorageError {
    #[error("OpenMLS storage access attempted outside the aggregate transaction")]
    AccessOutsideTransaction,
    #[error("OpenMLS SQLite storage operation failed: {0}")]
    Database(#[from] rusqlite::Error),
}

#[derive(Debug, Error)]
pub enum DurableProviderError {
    #[error("SQLCipher connection setup failed: {0}")]
    SqlCipher(#[from] secure_communication_sqlcipher_probe::SqlCipherProbeError),
    #[error("durable provider database operation failed: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("OpenMLS storage operation failed: {0}")]
    Storage(#[from] DurableStorageError),
    #[error("OpenMLS storage migration failed: {0}")]
    Migration(String),
    #[error("durable provider key material is invalid")]
    InvalidKey,
    #[error("durable provider schema or authenticated state is invalid")]
    Integrity,
    #[error("durable provider schema version is unsupported")]
    UnsupportedSchema { application: i64, openmls: i64 },
    #[error("durable provider state is older than the trusted rollback floor")]
    RollbackDetected,
    #[error("durable provider state is newer than the exact trusted checkpoint")]
    TrustedCheckpointMismatch,
    #[error("durable provider state conflicts with the trusted checkpoint")]
    ForkDetected,
    #[error("durable checkpoint journal is malformed or non-canonical")]
    CheckpointJournalCorrupt,
    #[error("durable checkpoint journal is missing")]
    CheckpointJournalMissing,
    #[error("durable checkpoint journal transition conflicts with its exact state")]
    CheckpointTransitionConflict,
    #[error("durable checkpoint store is unavailable before the operation started")]
    CheckpointStoreUnavailable,
    #[error("durable checkpoint store outcome is indeterminate")]
    CheckpointStoreIndeterminate,
    #[error("durable database commit requires exact checkpoint finalization")]
    CheckpointFinalizationRequired,
    #[error("durable provider transaction is already active")]
    TransactionAlreadyActive,
    #[error("durable provider is frozen after an integrity failure")]
    Frozen,
    #[error("durable provider state transition conflicts with persisted state")]
    Conflict,
    #[error("durable provider input exceeds a fixed resource limit")]
    LimitExceeded,
    #[error("durable provider input is malformed")]
    InvalidInput,
    #[error("durable provider generation cannot advance")]
    GenerationExhausted,
    #[error("injected commit fault before publication")]
    InjectedFault,
}
