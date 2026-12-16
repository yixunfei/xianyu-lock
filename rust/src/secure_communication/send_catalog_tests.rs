use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::secure_communication::checkpoint_host::tests as checkpoint;
use crate::secure_communication::device_key_host::test_support as device;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    directory: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("cvt-send-auth-{}-{sequence}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self {
            directory: root.join("send-records"),
            root,
        }
    }

    fn open(&self) -> NativeCiphertextCatalog {
        NativeSendCatalog::open(&self.directory).unwrap()
    }

    fn snapshots(&self) -> Vec<(PathBuf, Vec<u8>)> {
        ["records.a.cvs2", "records.b.cvs2"]
            .into_iter()
            .filter_map(|name| {
                let path = self.directory.join(name);
                path.exists()
                    .then(|| (path.clone(), fs::read(path).unwrap()))
            })
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn with_hosts(test: impl FnOnce(Fixture)) {
    let _checkpoint = checkpoint::lock_test_host();
    let _device = device::lock_state();
    checkpoint::reset_test_host();
    checkpoint::test_host_handle();
    checkpoint::enable_keyed_storage();
    device::configure(0);
    device::host_handle();
    device::select_storage_scope(0);
    test(Fixture::new());
}

#[path = "send_catalog_fault_tests.rs"]
mod fault_tests;
#[path = "send_catalog_ffi_tests.rs"]
mod ffi_tests;
#[path = "inbox_catalog_store_tests.rs"]
mod inbox_tests;
#[path = "send_catalog_policy_tests.rs"]
mod policy_tests;
#[path = "public_reception_catalog_store_tests.rs"]
mod public_reception_tests;

#[test]
fn authenticated_catalog_reopens_exact_bytes_and_hides_record_metadata_on_disk() {
    with_hosts(|fixture| {
        let payload = b"opaque-ciphertext-catalog-and-transport-metadata";
        let mut store = fixture.open();
        assert_eq!(store.read().unwrap().0, 0);
        let generation = store.compare_and_write(0, payload).unwrap();
        drop(store);
        for (_, bytes) in fixture.snapshots() {
            assert!(!bytes.windows(payload.len()).any(|window| window == payload));
        }
        let (restored, bytes) = fixture.open().read().unwrap();
        assert_eq!(restored, generation);
        assert_eq!(&**bytes, payload);
    });
}

#[test]
fn catalog_chunks_publish_together_and_shrink_without_stale_fragments() {
    with_hosts(|fixture| {
        let mut store = fixture.open();
        let payload = vec![0x31; CHUNK_BYTES + 19];
        let generation = store.compare_and_write(0, &payload).unwrap();
        assert_eq!(&**store.read().unwrap().1, payload);
        assert_eq!(store.store.record_count(), 3);
        let next = store.compare_and_write(generation, b"small").unwrap();
        drop(store);
        let mut reopened = fixture.open();
        assert_eq!(reopened.store.record_count(), 2);
        assert_eq!(reopened.read().unwrap().0, next);
        assert_eq!(&**reopened.read().unwrap().1, b"small");
    });
}

#[test]
fn stale_generation_and_concurrent_native_open_cannot_overwrite_catalog() {
    with_hosts(|fixture| {
        let mut store = fixture.open();
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::Conflict)
        ));
        let generation = store.compare_and_write(0, b"pending").unwrap();
        assert_eq!(
            store.compare_and_write(0, b"stale"),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(store.read().unwrap().0, generation);
        assert_eq!(&**store.read().unwrap().1, b"pending");
    });
}

#[test]
fn retained_anchor_rejects_deleted_catalog_directory() {
    with_hosts(|fixture| {
        fixture.open().compare_and_write(0, b"accepted").unwrap();
        fs::remove_dir_all(&fixture.directory).unwrap();
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    });
}

#[test]
fn retained_anchor_rejects_older_valid_slots() {
    with_hosts(|fixture| {
        let mut store = fixture.open();
        let first = store.compare_and_write(0, b"pending").unwrap();
        let snapshots = fixture.snapshots();
        store.compare_and_write(first, b"accepted").unwrap();
        drop(store);
        for (path, bytes) in snapshots {
            fs::write(path, bytes).unwrap();
        }
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    });
}

#[test]
fn modified_ciphertext_and_missing_anchor_are_rejected() {
    with_hosts(|fixture| {
        fixture.open().compare_and_write(0, b"accepted").unwrap();
        let (path, mut bytes) = fixture.snapshots().pop().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(path, bytes).unwrap();
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::StorageCorrupt)
        ));
        checkpoint::reset_test_host();
        checkpoint::enable_keyed_storage();
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    });
}

#[test]
fn wrong_device_or_location_cannot_adopt_copied_catalog() {
    with_hosts(|fixture| {
        fixture.open().compare_and_write(0, b"accepted").unwrap();
        device::select_storage_scope(1);
        assert!(NativeSendCatalog::open(&fixture.directory).is_err());
        device::select_storage_scope(0);
        let copied = fixture.root.join("copied-records");
        fs::create_dir(&copied).unwrap();
        for (path, bytes) in fixture.snapshots() {
            fs::write(copied.join(path.file_name().unwrap()), bytes).unwrap();
        }
        assert!(NativeSendCatalog::open(&copied).is_err());
        assert_eq!(&**fixture.open().read().unwrap().1, b"accepted");
    });
}

#[test]
fn modified_platform_journal_authentication_is_rejected() {
    with_hosts(|fixture| {
        fixture.open().compare_and_write(0, b"pending").unwrap();
        let mut anchors = checkpoint::snapshot_keyed_storage();
        for bytes in anchors.values_mut() {
            bytes[12] ^= 1;
        }
        checkpoint::restore_keyed_storage(anchors);
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::StorageCorrupt)
        ));
    });
}

#[test]
fn failed_anchor_commit_retains_previous_generation_and_allows_reconciliation() {
    with_hosts(|fixture| {
        let mut store = fixture.open();
        let generation = store.compare_and_write(0, b"pending").unwrap();
        checkpoint::script_writes(&[checkpoint::TEST_WRITE_UNAVAILABLE]);
        assert_eq!(
            store.compare_and_write(generation, b"accepted"),
            Err(SecureCommunicationError::Unavailable)
        );
        drop(store);
        let mut reopened = fixture.open();
        assert_eq!(&**reopened.read().unwrap().1, b"pending");
        assert_eq!(reopened.read().unwrap().0, generation);
        reopened
            .compare_and_write(generation, b"indeterminate")
            .unwrap();
    });
}

#[test]
fn legacy_json_and_oversized_write_do_not_create_replacement_barriers() {
    with_hosts(|fixture| {
        let legacy = fixture.root.join("sends.json");
        fs::write(&legacy, b"legacy send records").unwrap();
        assert!(matches!(
            NativeSendCatalog::open(&fixture.directory),
            Err(SecureCommunicationError::UnsupportedVersion)
        ));
        assert!(!fixture.directory.exists());
        assert_eq!(fs::read(&legacy).unwrap(), b"legacy send records");
        fs::remove_file(legacy).unwrap();
        let mut store = fixture.open();
        assert_eq!(
            store.compare_and_write(0, &vec![0; MAX_CATALOG_BYTES + 1]),
            Err(SecureCommunicationError::InvalidLength)
        );
        assert_eq!(store.read().unwrap().0, 0);
    });
}
