//! Native-only runtime admission for the device-bound SQLCipher aggregate.

use std::path::{Component, Path};
use std::slice;
use std::sync::Mutex;

use cipher_vault_secure_comm_durable::DurableProviderError;

use crate::error::{NativeError, NativeResult};

use super::durable_checkpoint_store::{
    NativeDurableProviderCoordinator, NativeDurableProviderError,
    initialize_native_durable_provider, recover_native_durable_provider,
};
use super::durable_job::abi::MAX_DATABASE_PATH_BYTES;
use super::runtime_probe_diagnostics::trace;

static PROBE_LOCK: Mutex<()> = Mutex::new(());

/// Native hosts use the linked provider's exact format for their dedicated
/// self-test database. Business identity/session paths must not use this ID.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_encrypted_store_probe_schema() -> u64 {
    cipher_vault_secure_comm_durable::DURABLE_SCHEMA_ID
}

/// Opens or initializes a dedicated platform-selected probe aggregate and
/// verifies its SQLCipher settings, authenticated state, and exact journal.
/// This symbol is intentionally absent from every Dart binding.
///
/// # Safety
///
/// For a bounded non-zero `database_path_len`, `database_path` must reference
/// that many readable bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_encrypted_store_probe(
    database_path: *const u8,
    database_path_len: usize,
) -> i32 {
    let code = crate::ffi_support::catch_result(|| unsafe {
        let path = parse_database_path(database_path, database_path_len)?;
        probe_encrypted_store(&path)
    });
    if code != 0 {
        super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
    }
    code
}

pub(crate) fn probe_encrypted_store(path: &Path) -> NativeResult {
    let evidence_revision =
        super::runtime_capabilities::begin_storage_probe().ok_or(NativeError::Unavailable)?;
    validate_database_path(path)?;
    let _guard = PROBE_LOCK
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let coordinator = match recover_native_durable_provider(path) {
        Ok(coordinator) => coordinator,
        Err(NativeDurableProviderError::Provider(
            DurableProviderError::CheckpointJournalMissing,
        )) => trace(
            "initialize",
            initialize_native_durable_provider(path).map_err(map_provider_error),
        )?,
        Err(error) => return trace("recover", Err(map_provider_error(error))),
    };
    trace("verify", verify_coordinator(&coordinator))?;
    // Verify the same commit/promotion/reopen path used by durable jobs.
    let before = coordinator
        .provider()
        .current_receipt()
        .map_err(map_durable_error)?;
    coordinator
        .begin_transaction()
        .map_err(map_durable_error)?
        .abort()
        .map_err(map_durable_error)?;
    if coordinator
        .provider()
        .current_receipt()
        .map_err(map_durable_error)?
        != before
    {
        return Err(NativeError::StorageCorrupt);
    }
    let committed = coordinator
        .begin_transaction()
        .map_err(map_durable_error)?
        .commit()
        .map_err(map_durable_error)?;
    drop(coordinator);
    let reopened = trace(
        "reopen",
        recover_native_durable_provider(path).map_err(map_provider_error),
    )?;
    trace("verify_reopened", verify_coordinator(&reopened))?;
    if reopened.checkpoint().committed() != committed {
        return Err(NativeError::StorageCorrupt);
    }
    #[cfg(feature = "secure-communication-openmls-provider")]
    let local_core_ready = {
        let identities = trace(
            "identities",
            super::durable_identity_ffi::revalidate_open_identities(),
        )?;
        if identities.is_empty() {
            false
        } else {
            trace(
                "mls_provider",
                super::provider_runtime_probe::verify_provider(reopened, path, &identities),
            )?;
            trace(
                "protected_io",
                super::provider_runtime_probe::verify_protected_io(),
            )?;
            true
        }
    };
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    let local_core_ready = false;
    if !super::runtime_capabilities::storage_verified(evidence_revision, local_core_ready) {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}

unsafe fn parse_database_path(
    pointer: *const u8,
    length: usize,
) -> NativeResult<std::path::PathBuf> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    if length == 0 || length > MAX_DATABASE_PATH_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let bytes = unsafe { slice::from_raw_parts(pointer, length) };
    if bytes.contains(&0) {
        return Err(NativeError::InvalidParameter);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    Ok(Path::new(value).to_path_buf())
}

fn validate_database_path(path: &Path) -> NativeResult {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(NativeError::InvalidParameter);
    }
    if path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn verify_coordinator(coordinator: &NativeDurableProviderCoordinator) -> NativeResult {
    coordinator.provider().verify().map_err(map_durable_error)?;
    let receipt = coordinator
        .provider()
        .current_receipt()
        .map_err(map_durable_error)?;
    let checkpoint = coordinator.checkpoint();
    if checkpoint.pending().is_some()
        || checkpoint.committed() != receipt
        || coordinator.provider().rollback_floor() != receipt.generation()
    {
        return Err(NativeError::StorageCorrupt);
    }
    Ok(())
}

fn map_provider_error(error: NativeDurableProviderError) -> NativeError {
    match error {
        NativeDurableProviderError::DeviceKeyUnavailable => NativeError::Unavailable,
        NativeDurableProviderError::DeviceKeyRejected
        | NativeDurableProviderError::KeyDerivationFailed => NativeError::CryptoFailure,
        NativeDurableProviderError::Provider(error) => map_durable_error(error),
    }
}

fn map_durable_error(error: DurableProviderError) -> NativeError {
    match error {
        DurableProviderError::UnsupportedSchema {
            application,
            openmls,
        } => {
            super::runtime_probe_diagnostics::record("unsupported_application_schema", application);
            super::runtime_probe_diagnostics::record("unsupported_openmls_schema", openmls);
            NativeError::StorageCorrupt
        }
        DurableProviderError::RollbackDetected => NativeError::RollbackDetected,
        DurableProviderError::Integrity
        | DurableProviderError::TrustedCheckpointMismatch
        | DurableProviderError::ForkDetected
        | DurableProviderError::CheckpointJournalCorrupt => NativeError::StorageCorrupt,
        DurableProviderError::Conflict | DurableProviderError::CheckpointTransitionConflict => {
            NativeError::Conflict
        }
        DurableProviderError::InvalidInput | DurableProviderError::InvalidKey => {
            NativeError::InvalidParameter
        }
        _ => NativeError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::secure_communication::checkpoint_host;
    use crate::secure_communication::device_key_host::test_support as device_key_test_support;

    static DATABASE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn probe_initializes_recovers_and_rejects_another_device_key() {
        let _checkpoint_guard = checkpoint_host::tests::lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        checkpoint_host::tests::reset_test_host();
        checkpoint_host::tests::enable_keyed_storage();
        checkpoint_host::tests::test_host_handle();
        device_key_test_support::configure(0);
        device_key_test_support::select_storage_scope(0);
        device_key_test_support::host_handle();
        let database = TempDatabase::new();

        probe_encrypted_store(database.path()).unwrap();
        probe_encrypted_store(database.path()).unwrap();
        assert_ne!(
            super::super::runtime_capabilities::snapshot()
                & super::super::ffi::CAPABILITY_ENCRYPTED_STORAGE,
            0
        );
        let header = std::fs::read(database.path()).unwrap();
        assert_ne!(header.get(..16), Some(b"SQLite format 3\0".as_slice()));

        device_key_test_support::select_storage_scope(1);
        assert!(probe_encrypted_store(database.path()).is_err());
        assert_eq!(
            super::super::runtime_capabilities::snapshot(),
            super::super::ffi::CAPABILITIES
        );
        device_key_test_support::select_storage_scope(0);
        probe_encrypted_store(database.path()).unwrap();
        super::super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
        checkpoint_host::tests::reset_test_host();
    }

    #[test]
    fn raw_probe_rejects_unbounded_or_non_absolute_paths() {
        let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
        assert_eq!(
            unsafe { cvt_secure_communication_encrypted_store_probe(std::ptr::null(), 1) },
            NativeError::NullPointer.code()
        );
        let byte = b'x';
        assert_eq!(
            unsafe { cvt_secure_communication_encrypted_store_probe(&byte, 0) },
            NativeError::InvalidLength.code()
        );
        assert_eq!(
            unsafe {
                cvt_secure_communication_encrypted_store_probe(&byte, MAX_DATABASE_PATH_BYTES + 1)
            },
            NativeError::InvalidLength.code()
        );
        let relative = b"relative.sqlite3";
        assert_eq!(
            unsafe {
                cvt_secure_communication_encrypted_store_probe(relative.as_ptr(), relative.len())
            },
            NativeError::InvalidParameter.code()
        );
        let nul = b"absolute\0.sqlite3";
        assert_eq!(
            unsafe { cvt_secure_communication_encrypted_store_probe(nul.as_ptr(), nul.len()) },
            NativeError::InvalidParameter.code()
        );
        let traversing = std::env::temp_dir()
            .join("cvt-probe-parent")
            .join("..")
            .join("aggregate.sqlite3");
        let traversing = traversing.to_string_lossy();
        assert_eq!(
            unsafe {
                cvt_secure_communication_encrypted_store_probe(
                    traversing.as_bytes().as_ptr(),
                    traversing.len(),
                )
            },
            NativeError::InvalidParameter.code()
        );
    }

    #[test]
    fn runtime_probe_cannot_advance_or_replace_a_session_checkpoint() {
        let _checkpoint_guard = checkpoint_host::tests::lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        checkpoint_host::tests::reset_test_host();
        checkpoint_host::tests::enable_keyed_storage();
        checkpoint_host::tests::test_host_handle();
        device_key_test_support::configure(0);
        device_key_test_support::select_storage_scope(0);
        device_key_test_support::host_handle();
        let session = TempDatabase::new();
        let probe = TempDatabase::new();
        let session_store = initialize_native_durable_provider(session.path()).unwrap();
        let before = session_store.begin_transaction().unwrap().commit().unwrap();
        drop(session_store);
        probe_encrypted_store(probe.path()).unwrap();
        probe_encrypted_store(probe.path()).unwrap();
        let session_store = recover_native_durable_provider(session.path()).unwrap();
        assert_eq!(session_store.checkpoint().committed(), before);
        let after = session_store.begin_transaction().unwrap().commit().unwrap();
        drop(session_store);
        probe_encrypted_store(probe.path()).unwrap();
        assert_eq!(
            recover_native_durable_provider(session.path())
                .unwrap()
                .checkpoint()
                .committed(),
            after
        );
        let copy = TempDatabase::new();
        std::fs::copy(session.path(), copy.path()).unwrap();
        assert!(recover_native_durable_provider(copy.path()).is_err());
        assert!(probe_encrypted_store(copy.path()).is_err());
        checkpoint_host::tests::reset_test_host();
    }

    struct TempDatabase {
        path: std::path::PathBuf,
    }

    #[test]
    fn retained_anchor_detects_whole_database_rollback_but_joint_snapshot_has_no_freshness() {
        let _checkpoint_guard = checkpoint_host::tests::lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        checkpoint_host::tests::reset_test_host();
        checkpoint_host::tests::enable_keyed_storage();
        checkpoint_host::tests::test_host_handle();
        device_key_test_support::configure(0);
        device_key_test_support::select_storage_scope(0);
        device_key_test_support::host_handle();
        let database = TempDatabase::new();
        let coordinator = initialize_native_durable_provider(database.path()).unwrap();
        let original = coordinator.checkpoint().committed();
        drop(coordinator);
        let old_database = std::fs::read(database.path()).unwrap();
        let old_anchor = checkpoint_host::tests::snapshot_keyed_storage();
        let coordinator = recover_native_durable_provider(database.path()).unwrap();
        coordinator.begin_transaction().unwrap().commit().unwrap();
        drop(coordinator);
        std::fs::write(database.path(), &old_database).unwrap();
        assert!(recover_native_durable_provider(database.path()).is_err());
        checkpoint_host::tests::restore_keyed_storage(old_anchor);
        let restored = recover_native_durable_provider(database.path()).unwrap();
        assert_eq!(restored.checkpoint().committed(), original);
        // This acceptance demonstrates the threat boundary, NOT rollback safety.
        assert_eq!(
            super::super::runtime_capabilities::snapshot()
                & super::super::ffi::CAPABILITY_ROLLBACK_PROTECTION,
            0
        );
        checkpoint_host::tests::reset_test_host();
    }

    impl TempDatabase {
        fn new() -> Self {
            let sequence = DATABASE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            Self {
                path: std::env::temp_dir().join(format!(
                    "cvt-encrypted-store-probe-{}-{sequence}.sqlite3",
                    std::process::id()
                )),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDatabase {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{}", self.path.display(), suffix));
            }
        }
    }
}
