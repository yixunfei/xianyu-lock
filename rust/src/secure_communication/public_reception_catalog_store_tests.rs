use super::*;

fn open(fixture: &Fixture) -> Result<NativeCiphertextCatalog, SecureCommunicationError> {
    NativeCiphertextCatalog::open(&fixture.directory, CatalogKeyDomain::PublicReception)
}

#[test]
fn public_reception_catalog_reopens_exact_ciphertext_and_separates_send_keys() {
    with_hosts(|fixture| {
        let payload = b"pending-inbox-ciphertext";
        let mut store = open(&fixture).unwrap();
        let generation = store.compare_and_write(0, payload).unwrap();
        drop(store);
        assert_eq!(open(&fixture).unwrap().read().unwrap().0, generation);
        assert_eq!(&**open(&fixture).unwrap().read().unwrap().1, payload);
        for (_, bytes) in fixture.snapshots() {
            assert!(!bytes.windows(payload.len()).any(|w| w == payload));
        }
        assert!(NativeSendCatalog::open(&fixture.directory).is_err());
        assert!(
            NativeCiphertextCatalog::open(&fixture.directory, CatalogKeyDomain::Inbox).is_err()
        );
        assert_eq!(&**open(&fixture).unwrap().read().unwrap().1, payload);
    });
}

#[test]
fn public_reception_catalog_processing_survives_reopen_and_retained_anchor_rejects_old_slots() {
    with_hosts(|fixture| {
        let mut store = open(&fixture).unwrap();
        let generation = store.compare_and_write(0, b"pending").unwrap();
        let old = fixture.snapshots();
        store.compare_and_write(generation, b"processing").unwrap();
        drop(store);
        assert_eq!(&**open(&fixture).unwrap().read().unwrap().1, b"processing");
        for (path, bytes) in old {
            fs::write(path, bytes).unwrap();
        }
        assert!(matches!(
            open(&fixture),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    });
}

#[test]
fn public_reception_catalog_native_lock_stale_cas_and_directory_deletion_fail_closed() {
    with_hosts(|fixture| {
        let mut store = open(&fixture).unwrap();
        assert!(matches!(
            open(&fixture),
            Err(SecureCommunicationError::Conflict)
        ));
        store.compare_and_write(0, b"pending").unwrap();
        assert_eq!(
            store.compare_and_write(0, b"stale"),
            Err(SecureCommunicationError::Conflict)
        );
        drop(store);
        fs::remove_dir_all(&fixture.directory).unwrap();
        assert!(matches!(
            open(&fixture),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    });
}

#[test]
fn public_reception_catalog_rejects_modified_ciphertext() {
    with_hosts(|fixture| {
        let mut store = open(&fixture).unwrap();
        let generation = store.compare_and_write(0, b"pending").unwrap();
        store.compare_and_write(generation, b"processing").unwrap();
        drop(store);
        for (path, mut bytes) in fixture.snapshots() {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            fs::write(path, bytes).unwrap();
        }
        assert!(open(&fixture).is_err());
    });
}
