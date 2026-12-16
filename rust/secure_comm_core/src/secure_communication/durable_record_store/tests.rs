use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

pub(super) struct TempDirectory(pub(super) PathBuf);

impl TempDirectory {
    pub(super) fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cvt-secure-comm-records-{}-{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key() -> StorageRootKey {
    StorageRootKey::from_bytes([7; 32]).unwrap()
}

#[test]
fn aggregate_replacement_preserves_other_domains_and_removes_old_fragments() {
    let directory = TempDirectory::new();
    let anchor = MemoryRollbackAnchorStore::default();
    let mut store = open_test(&directory.0, key(), anchor.clone()).unwrap();
    store
        .put(RecordDomain::Identity, [1; 16], b"identity")
        .unwrap();
    store
        .put(RecordDomain::DeliveryState, [2; 16], b"old")
        .unwrap();
    let old = store.generation();
    store
        .replace_domain(
            RecordDomain::DeliveryState,
            [
                ([3; 16], b"header".as_slice()),
                ([4; 16], b"payload".as_slice()),
            ],
        )
        .unwrap();
    assert!(store.generation() > old);
    let anchor = store.anchor_store.clone();
    drop(store);
    let mut reopened = open_test(&directory.0, key(), anchor).unwrap();
    assert_eq!(reopened.record_count(), 3);
    assert_eq!(
        &**reopened.get(RecordDomain::Identity, &[1; 16]).unwrap(),
        b"identity"
    );
    assert!(reopened.get(RecordDomain::DeliveryState, &[2; 16]).is_err());
    assert_eq!(
        &**reopened.get(RecordDomain::DeliveryState, &[4; 16]).unwrap(),
        b"payload"
    );
}

#[test]
fn aggregate_validation_and_capacity_failures_leave_previous_snapshot_untouched() {
    let directory = TempDirectory::new();
    let anchor = MemoryRollbackAnchorStore::default();
    let limits = DurableStoreLimits {
        max_records: 2,
        max_bytes: 1024,
    };
    let mut store = open_test_with_limits(&directory.0, key(), anchor.clone(), limits).unwrap();
    store
        .put(RecordDomain::Identity, [1; 16], b"identity")
        .unwrap();
    store
        .put(RecordDomain::DeliveryState, [2; 16], b"pending")
        .unwrap();
    let generation = store.generation();
    for ids in [[3, 3], [3, 4]] {
        assert!(
            store
                .replace_domain(
                    RecordDomain::DeliveryState,
                    [
                        ([ids[0]; 16], b"header".as_slice()),
                        ([ids[1]; 16], b"payload".as_slice()),
                    ]
                )
                .is_err()
        );
        assert_eq!(store.generation(), generation);
    }
    let anchor = store.anchor_store.clone();
    drop(store);
    let mut reopened = open_test(&directory.0, key(), anchor).unwrap();
    assert_eq!(reopened.generation(), generation);
    assert_eq!(reopened.record_count(), 2);
    assert_eq!(
        &**reopened.get(RecordDomain::DeliveryState, &[2; 16]).unwrap(),
        b"pending"
    );
}

#[derive(Clone, Copy, Debug, Default)]
struct TestDurabilityBarrier;

impl FileDurabilityBarrier for TestDurabilityBarrier {
    fn sync_file(&self, file: &File) -> SecureResult {
        file.sync_all().map_err(map_io)
    }

    fn sync_directory(&self, _directory: &Path) -> SecureResult {
        // The test exercises ordering and recovery selection. It does not
        // claim a power-loss guarantee for the host filesystem.
        Ok(())
    }
}

/// Fault injector used to exercise every publication barrier without
/// pretending that a host test filesystem is a power-loss proof.  A
/// failure leaves the call site deterministic while the recovery check
/// below always reopens with a healthy barrier.
#[derive(Clone, Debug, Default)]
struct FaultDurabilityBarrier {
    file_calls: Arc<AtomicU64>,
    directory_calls: Arc<AtomicU64>,
    fail_file_call: Arc<AtomicU64>,
    fail_directory_call: Arc<AtomicU64>,
}

impl FaultDurabilityBarrier {
    fn fail_next_file(&self) {
        let next = self.file_calls.load(Ordering::Relaxed).saturating_add(1);
        self.fail_file_call.store(next, Ordering::Relaxed);
    }
}

impl FileDurabilityBarrier for FaultDurabilityBarrier {
    fn sync_file(&self, file: &File) -> SecureResult {
        let call = self.file_calls.fetch_add(1, Ordering::Relaxed) + 1;
        if call == self.fail_file_call.load(Ordering::Relaxed) {
            return Err(SecureCommunicationError::Unavailable);
        }
        file.sync_all().map_err(map_io)
    }

    fn sync_directory(&self, directory: &Path) -> SecureResult {
        let call = self.directory_calls.fetch_add(1, Ordering::Relaxed) + 1;
        if call == self.fail_directory_call.load(Ordering::Relaxed) {
            return Err(SecureCommunicationError::Unavailable);
        }
        let _ = directory;
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct CasFailureAnchor(Arc<Mutex<CasFailureAnchorState>>);

#[derive(Clone, Copy, Debug, Default)]
struct CasFailureAnchorState {
    anchor: Option<RollbackAnchorV1>,
    fail_next_compare: bool,
}

impl CasFailureAnchor {
    fn fail_next_compare_and_write(&self) {
        self.0.lock().unwrap().fail_next_compare = true;
    }
}

impl RollbackAnchorStore for CasFailureAnchor {
    fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>> {
        Ok(self.0.lock().unwrap().anchor)
    }

    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> SecureResult {
        let mut state = self.0.lock().unwrap();
        if state.fail_next_compare {
            state.fail_next_compare = false;
            return Err(SecureCommunicationError::Conflict);
        }
        replacement.validate()?;
        let matches = match (state.anchor, expected) {
            (None, None) => true,
            (Some(current), Some(expected)) => anchors_equal(current, *expected),
            _ => false,
        };
        if !matches {
            return Err(SecureCommunicationError::Conflict);
        }
        state.anchor = Some(*replacement);
        Ok(())
    }
}

fn open_test(
    directory: &Path,
    root_key: StorageRootKey,
    anchor: MemoryRollbackAnchorStore,
) -> SecureResult<DurableEncryptedRecordStore<MemoryRollbackAnchorStore, TestDurabilityBarrier>> {
    DurableEncryptedRecordStore::open_with_barrier(
        directory,
        root_key,
        anchor,
        DurableStoreLimits::default(),
        TestDurabilityBarrier,
    )
}

fn open_test_with_limits(
    directory: &Path,
    root_key: StorageRootKey,
    anchor: MemoryRollbackAnchorStore,
    limits: DurableStoreLimits,
) -> SecureResult<DurableEncryptedRecordStore<MemoryRollbackAnchorStore, TestDurabilityBarrier>> {
    DurableEncryptedRecordStore::open_with_barrier(
        directory,
        root_key,
        anchor,
        limits,
        TestDurabilityBarrier,
    )
}

#[test]
fn encrypted_snapshot_survives_drop_and_reopen() {
    let directory = TempDirectory::new();
    let anchor = MemoryRollbackAnchorStore::default();
    let mut store = open_test(&directory.0, key(), anchor).unwrap();
    store
        .put(RecordDomain::MlsState, [1; 16], b"session state")
        .unwrap();
    let trusted = store.anchor();
    let anchor_store = MemoryRollbackAnchorStore {
        anchor: Some(trusted),
        unavailable: false,
    };
    drop(store);
    let mut reopened = open_test(&directory.0, key(), anchor_store).unwrap();
    assert_eq!(reopened.generation(), 1);
    assert_eq!(
        &*reopened.get(RecordDomain::MlsState, &[1; 16]).unwrap(),
        b"session state"
    );
}

#[test]
fn initial_record_is_published_with_the_first_anchor() {
    let directory = TempDirectory::new();
    let record_id = [17; OBJECT_ID_BYTES];
    let store = DurableEncryptedRecordStore::open_with_initial_record(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore::default(),
        DurableStoreLimits::default(),
        TestDurabilityBarrier,
        RecordDomain::Identity,
        record_id,
        b"identity-recovery-blob",
    )
    .unwrap();
    assert_eq!(store.generation(), 1);
    assert_eq!(store.record_count(), 1);
    let anchor = store.anchor();
    drop(store);

    let mut reopened = open_test(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore {
            anchor: Some(anchor),
            unavailable: false,
        },
    )
    .unwrap();
    assert_eq!(reopened.generation(), 1);
    assert_eq!(
        &*reopened.get(RecordDomain::Identity, &record_id).unwrap(),
        b"identity-recovery-blob"
    );
}

#[test]
fn wrong_root_key_and_missing_anchor_fail_closed() {
    let directory = TempDirectory::new();
    let mut store = open_test(&directory.0, key(), MemoryRollbackAnchorStore::default()).unwrap();
    store.put(RecordDomain::Inbox, [2; 16], b"secret").unwrap();
    let trusted = store.anchor();
    drop(store);
    assert!(matches!(
        open_test(
            &directory.0,
            StorageRootKey::from_bytes([8; 32]).unwrap(),
            MemoryRollbackAnchorStore {
                anchor: Some(trusted),
                unavailable: false,
            },
        ),
        Err(SecureCommunicationError::AuthenticationFailed)
            | Err(SecureCommunicationError::StorageCorrupt)
    ));
    assert_eq!(
        open_test(&directory.0, key(), MemoryRollbackAnchorStore::default())
            .unwrap_err()
            .to_string(),
        "rollback detected"
    );
}

#[test]
fn external_anchor_conflict_does_not_publish_candidate() {
    let directory = TempDirectory::new();
    let anchor = MemoryRollbackAnchorStore::default();
    let mut store = open_test(&directory.0, key(), anchor).unwrap();
    let before = store.anchor();
    store.anchor_store.set_unavailable(true);
    assert_eq!(
        store.put(RecordDomain::Outbox, [3; 16], b"queued"),
        Err(SecureCommunicationError::Unavailable)
    );
    assert_eq!(store.generation(), before.generation);
    assert_eq!(store.record_count(), 0);
}

#[test]
fn put_or_replace_capacity_failure_keeps_the_durable_old_value() {
    let directory = TempDirectory::new();
    let limits = DurableStoreLimits {
        max_records: 1,
        max_bytes: 32,
    };
    let anchor = MemoryRollbackAnchorStore::default();
    let mut store = open_test_with_limits(&directory.0, key(), anchor, limits).unwrap();
    let record_id = [13; OBJECT_ID_BYTES];
    store
        .put_or_replace(RecordDomain::Contact, record_id, b"old")
        .unwrap();
    let generation = store.generation();
    let anchor = store.anchor();
    assert_eq!(
        store.put_or_replace(RecordDomain::Contact, record_id, &[0x42; 32]),
        Err(SecureCommunicationError::CapacityExceeded)
    );
    assert_eq!(store.generation(), generation);
    assert_eq!(store.anchor(), anchor);
    assert_eq!(
        &*store.get(RecordDomain::Contact, &record_id).unwrap(),
        b"old"
    );
    drop(store);

    let trusted_anchor = MemoryRollbackAnchorStore {
        anchor: Some(anchor),
        unavailable: false,
    };
    let mut reopened = open_test_with_limits(&directory.0, key(), trusted_anchor, limits).unwrap();
    assert_eq!(reopened.generation(), generation);
    assert_eq!(
        &*reopened.get(RecordDomain::Contact, &record_id).unwrap(),
        b"old"
    );
}

#[test]
fn a_valid_pending_slot_is_recovered_only_when_anchor_matches() {
    let directory = TempDirectory::new();
    let first = open_test(&directory.0, key(), MemoryRollbackAnchorStore::default()).unwrap();
    let mut candidate = first.store.transaction_copy();
    candidate
        .put(RecordDomain::Contact, [4; 16], b"pending")
        .unwrap();
    let snapshot = candidate.encode_encrypted_snapshot().unwrap();
    // Simulate a crash after the pending file was synced and before the
    // external CAS. The old trusted anchor must win on restart.
    write_slot(
        &slot_path(&directory.0, DurableSlot::B),
        &snapshot,
        &TestDurabilityBarrier,
    )
    .unwrap();
    let old_anchor = first.anchor();
    let anchor = MemoryRollbackAnchorStore {
        anchor: Some(old_anchor),
        unavailable: false,
    };
    drop(first);
    let reopened = open_test(&directory.0, key(), anchor).unwrap();
    assert_eq!(reopened.generation(), 0);
    assert_eq!(reopened.record_count(), 0);
}

#[test]
fn file_sync_failure_keeps_the_previous_generation_reopenable() {
    let directory = TempDirectory::new();
    let barrier = FaultDurabilityBarrier::default();
    let mut store = DurableEncryptedRecordStore::open_with_barrier(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore::default(),
        DurableStoreLimits::default(),
        barrier.clone(),
    )
    .unwrap();
    let before = store.anchor();
    barrier.fail_next_file();
    assert_eq!(
        store.put(RecordDomain::Outbox, [21; 16], b"uncommitted"),
        Err(SecureCommunicationError::Unavailable)
    );
    assert_eq!(store.anchor(), before);
    drop(store);

    let mut reopened = DurableEncryptedRecordStore::open_with_barrier(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore {
            anchor: Some(before),
            unavailable: false,
        },
        DurableStoreLimits::default(),
        TestDurabilityBarrier,
    )
    .unwrap();
    assert_eq!(reopened.generation(), before.generation);
    assert_eq!(reopened.record_count(), 0);
    assert_eq!(
        reopened.get(RecordDomain::Outbox, &[21; 16]),
        Err(SecureCommunicationError::NotFound)
    );
}

#[test]
fn directory_barrier_failure_before_or_after_rename_keeps_old_anchor_authoritative() {
    for fail_after in [1_u64, 2_u64] {
        let directory = TempDirectory::new();
        let barrier = FaultDurabilityBarrier::default();
        let mut store = DurableEncryptedRecordStore::open_with_barrier(
            &directory.0,
            key(),
            MemoryRollbackAnchorStore::default(),
            DurableStoreLimits::default(),
            barrier.clone(),
        )
        .unwrap();
        let before = store.anchor();
        // Initial publication consumes two directory barriers.  The next
        // mutation uses the first barrier before rename and the second
        // barrier after rename.
        barrier.fail_directory_call.store(
            barrier.directory_calls.load(Ordering::Relaxed) + fail_after,
            Ordering::Relaxed,
        );
        assert_eq!(
            store.put(RecordDomain::Outbox, [22; 16], b"uncommitted"),
            Err(SecureCommunicationError::Unavailable)
        );
        drop(store);
        let reopened = DurableEncryptedRecordStore::open_with_barrier(
            &directory.0,
            key(),
            MemoryRollbackAnchorStore {
                anchor: Some(before),
                unavailable: false,
            },
            DurableStoreLimits::default(),
            TestDurabilityBarrier,
        )
        .unwrap();
        assert_eq!(reopened.generation(), before.generation);
        assert_eq!(reopened.record_count(), 0);
    }
}

#[test]
fn anchor_compare_failure_does_not_replace_the_recovery_copy() {
    let directory = TempDirectory::new();
    let anchor = CasFailureAnchor::default();
    let mut store = DurableEncryptedRecordStore::open_with_barrier(
        &directory.0,
        key(),
        anchor.clone(),
        DurableStoreLimits::default(),
        TestDurabilityBarrier,
    )
    .unwrap();
    let before = store.anchor();
    anchor.fail_next_compare_and_write();
    assert_eq!(
        store.put(RecordDomain::Outbox, [23; 16], b"uncommitted"),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(store.anchor(), before);
    drop(store);

    let mut reopened = DurableEncryptedRecordStore::open_with_barrier(
        &directory.0,
        key(),
        anchor,
        DurableStoreLimits::default(),
        TestDurabilityBarrier,
    )
    .unwrap();
    assert_eq!(reopened.generation(), before.generation);
    assert_eq!(
        reopened.get(RecordDomain::Outbox, &[23; 16]),
        Err(SecureCommunicationError::NotFound)
    );
}

#[test]
fn corrupt_pending_residue_is_ignored_when_a_committed_slot_matches() {
    let directory = TempDirectory::new();
    let mut store = open_test(&directory.0, key(), MemoryRollbackAnchorStore::default()).unwrap();
    store
        .put(RecordDomain::Outbox, [24; 16], b"committed")
        .unwrap();
    let trusted = store.anchor();
    // A torn pending leaf is an expected crash residue.  It must not
    // displace the committed slot selected by the external anchor.
    fs::write(pending_path(&directory.0, DurableSlot::A), [0x01_u8]).unwrap();
    drop(store);

    let mut reopened = open_test(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore {
            anchor: Some(trusted),
            unavailable: false,
        },
    )
    .unwrap();
    assert_eq!(reopened.generation(), trusted.generation);
    assert_eq!(
        &*reopened.get(RecordDomain::Outbox, &[24; 16]).unwrap(),
        b"committed"
    );
}

#[test]
fn corrupt_committed_slot_fails_closed_even_when_the_other_slot_matches() {
    let directory = TempDirectory::new();
    let mut store = open_test(&directory.0, key(), MemoryRollbackAnchorStore::default()).unwrap();
    store
        .put(RecordDomain::Outbox, [25; 16], b"committed")
        .unwrap();
    let trusted = store.anchor();
    // The opposite final slot is still a committed record boundary.  A
    // malformed leaf there is not treated like a harmless pending tear.
    fs::write(slot_path(&directory.0, DurableSlot::A), [0x02_u8]).unwrap();
    drop(store);

    assert_eq!(
        open_test(
            &directory.0,
            key(),
            MemoryRollbackAnchorStore {
                anchor: Some(trusted),
                unavailable: false,
            },
        )
        .unwrap_err()
        .to_string(),
        "storage integrity failure"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn same_directory_cannot_be_opened_by_two_live_store_handles() {
    let directory = TempDirectory::new();
    let first = open_test(&directory.0, key(), MemoryRollbackAnchorStore::default()).unwrap();
    let trusted = first.anchor();

    // The lock is held for the complete lifetime of `first`, including
    // the period in which its caller may perform a read/modify/publish
    // operation. A second process/handle must fail before it can observe
    // or mutate an anchor/slot pair.
    let second = open_test(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore {
            anchor: Some(trusted),
            unavailable: false,
        },
    );
    assert!(matches!(
        second,
        Err(SecureCommunicationError::Conflict) | Err(SecureCommunicationError::Unavailable)
    ));

    drop(first);
    let reopened = open_test(
        &directory.0,
        key(),
        MemoryRollbackAnchorStore {
            anchor: Some(trusted),
            unavailable: false,
        },
    )
    .unwrap();
    assert_eq!(reopened.anchor(), trusted);
}

#[test]
fn missing_replace_source_never_removes_an_existing_target() {
    let directory = TempDirectory::new();
    let source = directory.0.join("missing.pending");
    let target = directory.0.join("records.a.cvs2");
    fs::write(&target, b"committed").unwrap();

    assert!(matches!(
        atomic_replace(&source, &target),
        Err(SecureCommunicationError::Unavailable) | Err(SecureCommunicationError::StorageCorrupt)
    ));
    assert_eq!(fs::read(&target).unwrap(), b"committed");
}

#[test]
fn pending_directory_is_storage_corruption_and_is_not_removed() {
    let directory = TempDirectory::new();
    let final_path = slot_path(&directory.0, DurableSlot::A);
    let pending = pending_path(&directory.0, DurableSlot::A);
    fs::create_dir(&pending).unwrap();

    assert_eq!(
        write_slot(&final_path, b"candidate", &TestDurabilityBarrier),
        Err(SecureCommunicationError::StorageCorrupt)
    );
    assert!(fs::symlink_metadata(&pending).unwrap().is_dir());
    assert!(!final_path.exists());
}
