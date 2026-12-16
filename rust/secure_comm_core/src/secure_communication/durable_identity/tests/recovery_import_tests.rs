use super::*;

fn portable_key() -> IdentityRecoveryKey {
    IdentityRecoveryKey::from_bytes([0x57; 32]).unwrap()
}

fn portable_blob() -> Vec<u8> {
    create_initial_blob(&portable_key(), 1, 100).unwrap()
}

#[test]
fn durable_export_uses_a_separate_key_without_mutating_local_state() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let mut source = DurableIdentityRegistry::create_with_barrier(
        &directory.0,
        key(),
        anchor.clone(),
        &recovery_key(),
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    let before = source.anchor();
    let local = source.export_recovery_blob().unwrap();
    let exported = source.export_portable_recovery(&portable_key()).unwrap();
    let blob = IdentityRecoveryBlobV1::decode(&exported).unwrap();
    assert!(blob.restore(&recovery_key()).is_err());
    let (_, _, device) = blob.restore(&portable_key()).unwrap();
    assert_eq!(device.root_public_key(), source.root_public_key());
    assert_eq!(
        device.certificate().canonical_hash().unwrap(),
        source.certificate().canonical_hash().unwrap()
    );
    assert_eq!(source.export_recovery_blob().unwrap(), local);
    assert_eq!(source.anchor(), before);

    let target = TempDirectory::new();
    let imported = import(
        &target.0,
        SharedAnchor::default(),
        &exported,
        &portable_key(),
    )
    .unwrap();
    assert_eq!(imported.root_public_key(), source.root_public_key());

    // Losing the retained checkpoint must reject exporting a cached identity.
    *anchor.0.lock().unwrap() = None;
    assert!(source.export_portable_recovery(&portable_key()).is_err());
}

fn import(
    directory: &Path,
    anchor: SharedAnchor,
    blob: &[u8],
    source_key: &IdentityRecoveryKey,
) -> SecureResult<DurableIdentityRegistry<SharedAnchor, TestDurability>> {
    DurableIdentityRegistry::import_portable_with_barrier(
        directory,
        key(),
        anchor,
        source_key,
        blob,
        &recovery_key(),
        DurableStoreLimits::default(),
        TestDurability,
    )
}

#[test]
fn portable_import_rewraps_for_local_recovery_and_survives_reopening() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let portable = portable_blob();
    let (_, _, original) = IdentityRecoveryBlobV1::decode(&portable)
        .unwrap()
        .restore(&portable_key())
        .unwrap();
    let mut imported = import(&directory.0, anchor.clone(), &portable, &portable_key()).unwrap();
    assert_eq!(imported.root_public_key(), original.root_public_key());
    assert_eq!(
        imported.certificate().encode().unwrap(),
        original.certificate().encode().unwrap()
    );
    let stored = imported.export_recovery_blob().unwrap();
    let wrapped = IdentityRecoveryBlobV1::decode(&stored).unwrap();
    assert!(wrapped.restore(&portable_key()).is_err());
    assert!(wrapped.restore(&recovery_key()).is_ok());
    let committed = imported.anchor();
    drop(imported);

    let recovered = DurableIdentityRegistry::recover_with_barrier(
        &directory.0,
        key(),
        anchor,
        &recovery_key(),
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    assert_eq!(recovered.root_public_key(), original.root_public_key());
    assert_eq!(recovered.anchor(), committed);
}

#[test]
fn portable_import_rejects_wrong_key_and_corruption_before_publication() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let mut blob = portable_blob();
    assert!(import(&directory.0, anchor.clone(), &blob, &recovery_key()).is_err());
    let last = blob.len() - 1;
    blob[last] ^= 1;
    assert!(import(&directory.0, anchor.clone(), &blob, &portable_key()).is_err());
    assert!(anchor.0.lock().unwrap().is_none());
    assert!(fs::read_dir(&directory.0).unwrap().next().is_none());
}

#[test]
fn portable_import_cannot_replace_an_existing_identity_or_checkpoint() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let existing = DurableIdentityRegistry::create_with_barrier(
        &directory.0,
        key(),
        anchor.clone(),
        &recovery_key(),
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    let root = existing.root_public_key();
    let committed = existing.anchor();
    drop(existing);

    assert!(matches!(
        import(
            &directory.0,
            anchor.clone(),
            &portable_blob(),
            &portable_key()
        ),
        Err(SecureCommunicationError::Conflict)
    ));
    assert_eq!(*anchor.0.lock().unwrap(), Some(committed));
    let recovered = DurableIdentityRegistry::recover_with_barrier(
        &directory.0,
        key(),
        anchor,
        &recovery_key(),
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    assert_eq!(recovered.root_public_key(), root);
    assert_eq!(recovered.anchor(), committed);
}
