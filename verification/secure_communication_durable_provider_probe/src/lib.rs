//! SQLCipher provider for atomically publishing OpenMLS and application state.
//!
//! Product builds pair this provider with native device keys and exact external
//! checkpoints. Provider tests prove transaction and recovery invariants;
//! platform runtime admission remains the responsibility of the native host.

#![forbid(unsafe_code)]

mod checkpoint;
mod commands;
mod coordinator;
mod error;
mod integrity;
mod local_key_packages;
mod outbox;
mod probe_material;
mod provider;
#[cfg(feature = "product-openmls-session")]
pub mod public_cards;
#[cfg(feature = "product-openmls-session")]
pub mod online_cards;
mod schema;
mod session_admissions;
mod session_runtime;
mod storage;
mod transaction;

pub use checkpoint::{
    DURABLE_CHECKPOINT_JOURNAL_BYTES, DurableCheckpointJournal, DurableCheckpointRecovery,
    DurableCheckpointRecoveryAction, DurableDatabaseInspection,
};
pub use commands::{MAX_COMMAND_RESULT_BYTES, StoredCommandResult, command_sequence};
pub use coordinator::{
    CoordinatedDurableProviderTransaction, DurableCheckpointStore, DurableCheckpointStoreRead,
    DurableCheckpointStoreWriteStatus, DurableProviderCoordinator,
};
pub use error::{DurableProviderError, DurableStorageError};
pub use integrity::{DURABLE_COMMIT_RECEIPT_BYTES, DurableCommitReceipt};
pub use local_key_packages::StoredLocalKeyPackage;
pub use outbox::{OUTBOX_PAGE_SIZE, OutboxRowMetadata, StoredOutboxCommand};
pub use provider::{BorrowedDurableOpenMlsProvider, DurableOpenMlsProvider};
pub use session_admissions::StoredSessionAdmission;
pub use session_runtime::StoredOpenMlsSessionState;
pub use storage::DurableOpenMlsStorage;
pub use transaction::CommitFaultPoint;

pub const SESSION_ID_BYTES: usize = 16;
pub const OBJECT_ID_BYTES: usize = 32;
pub const MAX_EXACT_OBJECT_BYTES: usize = 8 * 1024 * 1024;

/// Exact disposable runtime-probe namespace: application schema in the high
/// 32 bits, OpenMLS storage schema in the low 32 bits. Never a migration policy
/// or an authority to replace business databases or their trusted checkpoints.
pub const DURABLE_SCHEMA_ID: u64 =
    ((schema::APPLICATION_SCHEMA_VERSION as u64) << 32) | schema::OPENMLS_STORAGE_VERSION as u64;
