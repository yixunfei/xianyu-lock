use super::*;
use crate::protected_secret::{self, ProtectedSecretKind};

static VAULT_TEST_LOCK: Mutex<()> = Mutex::new(());

fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    VAULT_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn credential(text: &str) -> u64 {
    credential_with_capacity(text, 1024)
}

fn credential_with_capacity(text: &str, capacity: usize) -> u64 {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut handle = 0_u64;
    let mut protection = 0_u8;
    protected_secret::create_credential_utf16(
        units.as_ptr(),
        units.len(),
        capacity,
        &mut handle,
        &mut protection,
    )
    .unwrap();
    handle
}

fn upsert_text(
    session_handle: u64,
    id: Option<[u8; RECORD_ID_BYTES]>,
    details: [&str; 5],
    password_handle: u64,
) -> NativeResult<[u8; RECORD_ID_BYTES]> {
    let handles = details.map(credential);
    let result = upsert(
        session_handle,
        UpsertRecord {
            id,
            title_handle: handles[0],
            username_handle: handles[1],
            url_handle: handles[2],
            hint_handle: handles[3],
            notes_handle: handles[4],
            password_handle,
        },
    );
    for handle in handles {
        protected_secret::destroy(handle).unwrap();
    }
    result
}

fn reveal_secret(
    session_handle: u64,
    id: &[u8; RECORD_ID_BYTES],
) -> NativeResult<(u64, MemoryProtection)> {
    reveal_field(session_handle, id, RecordField::Secret)
}

fn fast_params() -> KdfParams {
    KdfParams {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    }
}

fn default_suite() -> CryptoSuite {
    CryptoSuite::from_native_ids(&[2]).unwrap()
}

fn assert_credential(handle: u64, expected: &[u8]) {
    protected_secret::with_bytes(handle, ProtectedSecretKind::CredentialText, |bytes| {
        assert_eq!(bytes, expected);
        Ok(())
    })
    .unwrap();
    protected_secret::destroy(handle).unwrap();
}

fn lineage_counter(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

#[test]
fn non_v1_containers_are_rejected() {
    let _guard = test_guard();
    let master = credential("synthetic test");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();
    let mut encoded = serialize(created.session_handle).unwrap();
    destroy(created.session_handle).unwrap();
    assert_eq!(&encoded[..10], b"CVTVLT1\x01\x03\x01");
    for (offset, old) in [(6, b'6'), (7, 6), (9, 4)] {
        let original = encoded[offset];
        encoded[offset] = old;
        assert!(matches!(
            unlock(&encoded, master),
            Err(NativeError::InvalidParameter)
        ));
        encoded[offset] = original;
    }
    protected_secret::destroy(master).unwrap();
}

#[test]
fn current_revision_authenticates_password_normalization_marker() {
    let _guard = test_guard();
    let master = credential("ascii master credential");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();
    let mut encoded = serialize(created.session_handle).unwrap();
    destroy(created.session_handle).unwrap();

    encoded[19] = 0;
    assert!(matches!(
        unlock(&encoded, master),
        Err(NativeError::InvalidParameter)
    ));
    protected_secret::destroy(master).unwrap();
}

#[test]
fn authenticated_lineage_links_data_and_credential_commits() {
    let _guard = test_guard();
    let master = credential("initial master credential");
    let replacement = credential("replacement master credential");
    let record_secret = credential("record secret");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();

    let origin = lineage(created.session_handle).unwrap();
    assert_eq!(&origin[..8], format::LINEAGE_MAGIC);
    assert_eq!(lineage_counter(&origin, 40), 1);
    assert_eq!(lineage_counter(&origin, 48), 1);
    assert!(origin[88..120].iter().all(|byte| *byte == 0));

    upsert_text(
        created.session_handle,
        None,
        ["Lineage", "owner", "", "", ""],
        record_secret,
    )
    .unwrap();
    serialize(created.session_handle).unwrap();
    let data_commit = lineage(created.session_handle).unwrap();
    assert_eq!(lineage_counter(&data_commit, 40), 2);
    assert_eq!(lineage_counter(&data_commit, 48), 1);
    assert_eq!(&data_commit[88..120], &origin[56..88]);
    assert_ne!(&data_commit[56..88], &origin[56..88]);

    rewrap(created.session_handle, replacement).unwrap();
    serialize(created.session_handle).unwrap();
    let credential_commit = lineage(created.session_handle).unwrap();
    assert_eq!(lineage_counter(&credential_commit, 40), 3);
    assert_eq!(lineage_counter(&credential_commit, 48), 2);
    assert_eq!(&credential_commit[88..120], &data_commit[56..88]);
    assert_ne!(&credential_commit[120..152], &data_commit[120..152]);
    assert_eq!(credential_commit.len(), 160);

    destroy(created.session_handle).unwrap();
    protected_secret::destroy(record_secret).unwrap();
    protected_secret::destroy(master).unwrap();
    protected_secret::destroy(replacement).unwrap();
}

#[test]
fn create_mutate_serialize_and_unlock_never_exposes_password_bytes() {
    let _guard = test_guard();
    let master = credential("correct horse battery staple");
    let password = credential("record-secret");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();
    let record_id = upsert_text(
        created.session_handle,
        None,
        [
            "Example",
            "alice",
            "https://example.invalid",
            "example hint",
            "metadata",
        ],
        password,
    )
    .unwrap();
    let created_at = {
        let session = get_session(created.session_handle).unwrap();
        let state = session.state.lock().unwrap();
        let record = state.records.first().unwrap();
        assert_eq!(record.hint.as_str(), "example hint");
        assert_eq!(record.created_at_unix_ms, record.updated_at_unix_ms);
        record.created_at_unix_ms
    };
    upsert_text(
        created.session_handle,
        Some(record_id),
        [
            "Example",
            "alice",
            "https://example.invalid",
            "updated hint",
            "metadata",
        ],
        password,
    )
    .unwrap();
    {
        let session = get_session(created.session_handle).unwrap();
        let state = session.state.lock().unwrap();
        let record = state.records.first().unwrap();
        assert_eq!(record.revision, 2);
        assert_eq!(record.hint.as_str(), "updated hint");
        assert_eq!(record.created_at_unix_ms, created_at);
        assert!(record.updated_at_unix_ms > created_at);
    }
    let index_bytes = index(created.session_handle).unwrap();
    assert!(
        index_bytes
            .windows(b"Example".len())
            .any(|window| window == b"Example")
    );
    assert!(
        !index_bytes
            .windows(b"record-secret".len())
            .any(|window| window == b"record-secret")
    );

    let (revealed, _) = reveal_secret(created.session_handle, &record_id).unwrap();
    protected_secret::with_bytes(revealed, ProtectedSecretKind::CredentialText, |bytes| {
        assert_eq!(bytes, b"record-secret");
        Ok(())
    })
    .unwrap();
    protected_secret::destroy(revealed).unwrap();

    let encoded = serialize(created.session_handle).unwrap();
    assert!(encoded.starts_with(format::CONTAINER_MAGIC));
    assert!(
        !encoded
            .windows(b"record-secret".len())
            .any(|window| window == b"record-secret")
    );
    destroy(created.session_handle).unwrap();

    let reopened = unlock(&encoded, master).unwrap();
    let (reopened_secret, _) = reveal_secret(reopened.session_handle, &record_id).unwrap();
    protected_secret::with_bytes(
        reopened_secret,
        ProtectedSecretKind::CredentialText,
        |bytes| {
            assert_eq!(bytes, b"record-secret");
            Ok(())
        },
    )
    .unwrap();
    protected_secret::destroy(reopened_secret).unwrap();
    destroy(reopened.session_handle).unwrap();
    protected_secret::destroy(password).unwrap();
    protected_secret::destroy(master).unwrap();
}

#[test]
fn dual_views_remain_isolated_across_mutations() {
    let _guard = test_guard();
    let primary = credential("primary credential");
    let decoy = credential("decoy credential");
    let primary_secret = credential("primary record secret");
    let decoy_secret = credential("decoy record secret");
    let created = create(primary, decoy, fast_params(), default_suite()).unwrap();
    let primary_id = upsert_text(
        created.session_handle,
        None,
        ["Primary", "owner", "", "", ""],
        primary_secret,
    )
    .unwrap();
    let primary_container = serialize(created.session_handle).unwrap();
    let primary_lineage = lineage(created.session_handle).unwrap();
    destroy(created.session_handle).unwrap();

    let decoy_session = unlock(&primary_container, decoy).unwrap();
    assert_eq!(decoy_session.view_index, 1);
    assert!(index(decoy_session.session_handle).unwrap().len() < 32);
    let decoy_id = upsert_text(
        decoy_session.session_handle,
        None,
        ["Decoy", "guest", "", "", ""],
        decoy_secret,
    )
    .unwrap();
    let both_views = serialize(decoy_session.session_handle).unwrap();
    destroy(decoy_session.session_handle).unwrap();

    let reopened_primary = unlock(&both_views, primary).unwrap();
    assert_eq!(reopened_primary.view_index, 0);
    assert_eq!(
        lineage(reopened_primary.session_handle).unwrap(),
        primary_lineage
    );
    let (revealed_primary, _) =
        reveal_secret(reopened_primary.session_handle, &primary_id).unwrap();
    assert_credential(revealed_primary, b"primary record secret");
    assert!(matches!(
        reveal_secret(reopened_primary.session_handle, &decoy_id),
        Err(NativeError::InvalidParameter)
    ));
    destroy(reopened_primary.session_handle).unwrap();

    let reopened_decoy = unlock(&both_views, decoy).unwrap();
    assert_eq!(reopened_decoy.view_index, 1);
    let (revealed_decoy, _) = reveal_secret(reopened_decoy.session_handle, &decoy_id).unwrap();
    assert_credential(revealed_decoy, b"decoy record secret");
    destroy(reopened_decoy.session_handle).unwrap();
    protected_secret::destroy(primary_secret).unwrap();
    protected_secret::destroy(decoy_secret).unwrap();
    protected_secret::destroy(primary).unwrap();
    protected_secret::destroy(decoy).unwrap();
}

#[test]
fn equivalent_credentials_cannot_merge_views_or_change_committed_bytes() {
    let _guard = test_guard();
    let primary = credential("primary");
    let shadow = credential("caf\u{e9}");
    let equivalent = credential("cafe\u{301}");
    assert!(matches!(
        create(shadow, equivalent, fast_params(), default_suite()),
        Err(NativeError::InvalidParameter)
    ));
    let session = create(primary, shadow, fast_params(), default_suite())
        .unwrap()
        .session_handle;
    let before = serialize(session).unwrap();
    assert!(matches!(
        rewrap(session, equivalent),
        Err(NativeError::InvalidParameter)
    ));
    assert_eq!(serialize(session).unwrap(), before);
    destroy(session).unwrap();
    for (handle, view) in [(primary, 0), (equivalent, 1)] {
        let opened = unlock(&before, handle).unwrap();
        assert_eq!(opened.view_index, view);
        destroy(opened.session_handle).unwrap();
    }
    for handle in [primary, shadow, equivalent] {
        protected_secret::destroy(handle).unwrap();
    }
}

#[test]
fn ambiguous_legacy_envelope_is_rejected_and_earlier_backup_remains_readable() {
    let _guard = test_guard();
    let primary = credential("backup primary");
    let shadow = credential("backup shadow");
    let session = create(primary, shadow, fast_params(), default_suite())
        .unwrap()
        .session_handle;
    let backup = serialize(session).unwrap();
    {
        // Construct a historic on-disk state without exposing a recovery bypass.
        let vault = get_session(session).unwrap();
        let mut state = super::super::lock_unpoisoned(&vault.state);
        let (root, _) = crypto::derive_root(
            shadow,
            &state.container.salt,
            state.container.kdf,
            state.container.password_normalization,
        )
        .unwrap();
        rotation::rotate(&mut state, &root).unwrap();
    }
    let ambiguous = serialize(session).unwrap();
    destroy(session).unwrap();
    assert!(matches!(
        unlock(&ambiguous, shadow),
        Err(NativeError::AuthenticationFailed)
    ));
    for (credential, expected_view) in [(primary, 0), (shadow, 1)] {
        let opened = unlock(&backup, credential).unwrap();
        assert_eq!(opened.view_index, expected_view);
        destroy(opened.session_handle).unwrap();
        protected_secret::destroy(credential).unwrap();
    }
}

#[test]
fn rewrap_replaces_only_the_active_credential() {
    let _guard = test_guard();
    let old_credential = credential("old primary credential");
    let new_credential = credential("new primary credential");
    let created = create(old_credential, 0, fast_params(), default_suite()).unwrap();
    rewrap(created.session_handle, new_credential).unwrap();
    let encoded = serialize(created.session_handle).unwrap();
    destroy(created.session_handle).unwrap();

    assert!(matches!(
        unlock(&encoded, old_credential),
        Err(NativeError::AuthenticationFailed)
    ));
    let reopened = unlock(&encoded, new_credential).unwrap();
    assert_eq!(reopened.view_index, 0);
    destroy(reopened.session_handle).unwrap();
    protected_secret::destroy(old_credential).unwrap();
    protected_secret::destroy(new_credential).unwrap();
}

#[test]
fn every_supported_suite_persists_and_round_trips_records() {
    let _guard = test_guard();
    let suites = [
        vec![0],
        vec![2],
        vec![3],
        vec![4],
        vec![5],
        vec![6],
        vec![7],
        vec![0, 4, 3, 5, 6, 7, 2],
    ];
    for ids in suites {
        let master = credential("suite master credential");
        let secret = credential("suite record secret");
        let suite = CryptoSuite::from_native_ids(&ids).unwrap();
        let created = create(master, 0, fast_params(), suite.clone()).unwrap();
        let record_id = upsert_text(
            created.session_handle,
            None,
            ["Suite record", "owner", "", "", ""],
            secret,
        )
        .unwrap();
        let encoded = serialize(created.session_handle).unwrap();
        assert_eq!(
            super::super::envelope::inspect(&encoded).unwrap().suite,
            suite
        );
        destroy(created.session_handle).unwrap();

        let reopened = unlock(&encoded, master).unwrap();
        let (revealed, _) = reveal_secret(reopened.session_handle, &record_id).unwrap();
        assert_credential(revealed, b"suite record secret");
        destroy(reopened.session_handle).unwrap();
        protected_secret::destroy(secret).unwrap();
        protected_secret::destroy(master).unwrap();
    }
}

#[test]
fn rejected_upsert_leaves_the_session_unchanged() {
    let _guard = test_guard();
    let master = credential("master credential");
    let original_secret = credential("original secret");
    let replacement_secret = credential("replacement secret");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();
    let record_id = upsert_text(
        created.session_handle,
        None,
        ["Original", "alice", "", "", ""],
        original_secret,
    )
    .unwrap();
    let before_index = index(created.session_handle).unwrap();
    let before_container = serialize(created.session_handle).unwrap();
    let oversized_title = "x".repeat(4 * 1024 + 1);
    let oversized_title_handle = credential_with_capacity(&oversized_title, oversized_title.len());
    let username_handle = credential("alice");

    assert!(matches!(
        upsert(
            created.session_handle,
            UpsertRecord {
                id: Some(record_id),
                title_handle: oversized_title_handle,
                username_handle,
                url_handle: 0,
                hint_handle: 0,
                notes_handle: 0,
                password_handle: replacement_secret,
            },
        ),
        Err(NativeError::InvalidLength)
    ));
    protected_secret::destroy(oversized_title_handle).unwrap();
    protected_secret::destroy(username_handle).unwrap();
    assert_eq!(index(created.session_handle).unwrap(), before_index);
    assert_eq!(serialize(created.session_handle).unwrap(), before_container);
    let (revealed, _) = reveal_secret(created.session_handle, &record_id).unwrap();
    assert_credential(revealed, b"original secret");

    destroy(created.session_handle).unwrap();
    protected_secret::destroy(original_secret).unwrap();
    protected_secret::destroy(replacement_secret).unwrap();
    protected_secret::destroy(master).unwrap();
}

#[test]
fn tampering_wrong_credentials_and_stale_sessions_fail_closed() {
    let _guard = test_guard();
    let master = credential("master credential");
    let wrong = credential("wrong credential");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();
    let encoded = serialize(created.session_handle).unwrap();
    destroy(created.session_handle).unwrap();
    assert!(matches!(
        index(created.session_handle),
        Err(NativeError::InvalidHandle)
    ));
    assert!(matches!(
        unlock(&encoded, wrong),
        Err(NativeError::AuthenticationFailed)
    ));

    let (mut tampered, envelope, _, _) = super::super::envelope::open(&encoded, master).unwrap();
    tampered.slots[0].ciphertext[0] ^= 0x80;
    let tampered = envelope.seal(&tampered).unwrap();
    assert!(matches!(
        unlock(&tampered, master),
        Err(NativeError::AuthenticationFailed)
    ));
    protected_secret::destroy(master).unwrap();
    protected_secret::destroy(wrong).unwrap();
}

#[test]
fn slot_failures_preserve_non_authentication_errors() {
    let _guard = test_guard();
    assert_eq!(
        preferred_slot_failure(
            NativeError::AuthenticationFailed,
            NativeError::MemoryLockUnavailable,
        ),
        NativeError::MemoryLockUnavailable
    );
    assert_eq!(
        preferred_slot_failure(
            NativeError::InvalidLength,
            NativeError::AuthenticationFailed,
        ),
        NativeError::InvalidLength
    );
    assert_eq!(
        preferred_slot_failure(
            NativeError::AuthenticationFailed,
            NativeError::AuthenticationFailed,
        ),
        NativeError::AuthenticationFailed
    );
}

#[test]
fn native_import_is_atomic_and_skips_duplicate_account_urls() {
    use std::io::Write;

    let _guard = test_guard();
    let master = credential("master credential");
    let existing_secret = credential("existing password");
    let created = create(master, 0, fast_params(), default_suite()).unwrap();
    upsert_text(
        created.session_handle,
        None,
        ["Existing", "alice", "https://example.com/login", "", ""],
        existing_secret,
    )
    .unwrap();
    let before = serialize(created.session_handle).unwrap();
    let path = std::env::temp_dir().join(format!(
        "cvt-session-import-{}-{}.csv",
        std::process::id(),
        current_unix_millis().unwrap(),
    ));
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(
            b"name,url,username,password,note\nDuplicate,https://EXAMPLE.com/login,ALICE,new-secret,skip\nNew,https://new.example,bob,bob-secret,hello\n",
        )
        .unwrap();
    drop(file);
    let plan = crate::vault_v1::import::create_from_path(&path).unwrap();
    let mapping = crate::vault_v1::import::ImportMapping {
        title: 0,
        username: 2,
        url: 1,
        hint: -1,
        notes: 4,
        password: 3,
    };
    let stats = apply_import_plan(created.session_handle, plan, mapping).unwrap();
    assert_eq!(stats.imported, 1);
    assert_eq!(stats.duplicates, 1);
    assert_eq!(stats.invalid, 0);
    assert_eq!(
        index(created.session_handle).unwrap()[8..12],
        2_u32.to_le_bytes()
    );

    let invalid_mapping = crate::vault_v1::import::ImportMapping {
        password: 99,
        ..mapping
    };
    let after_success = serialize(created.session_handle).unwrap();
    assert_eq!(
        apply_import_plan(created.session_handle, plan, invalid_mapping).unwrap_err(),
        NativeError::InvalidParameter,
    );
    assert_eq!(serialize(created.session_handle).unwrap(), after_success);
    assert_ne!(before, after_success);

    crate::vault_v1::import::destroy(plan).unwrap();
    std::fs::remove_file(path).unwrap();
    destroy(created.session_handle).unwrap();
    protected_secret::destroy(existing_secret).unwrap();
    protected_secret::destroy(master).unwrap();
}

#[test]
fn import_duplicate_key_ignores_blank_identity_and_scheme_case() {
    let records = vec![format::Record {
        id: [1_u8; format::RECORD_ID_BYTES],
        revision: 1,
        created_at_unix_ms: 1,
        updated_at_unix_ms: 1,
        title: Zeroizing::new("Existing".to_owned()),
        username: Zeroizing::new("alice".to_owned()),
        url: Zeroizing::new("https://example.com/login".to_owned()),
        hint: Zeroizing::new(String::new()),
        notes: Zeroizing::new(String::new()),
        password_nonce: [0_u8; format::NONCE_BYTES],
        password_ciphertext: vec![0_u8; format::TAG_BYTES],
    }];

    assert!(is_duplicate_import(
        &records,
        "ALICE",
        "HTTPS://EXAMPLE.COM/login",
    ));
    for url in [
        "https://example.com/Login",
        "https://example.com/login?tenant=1",
        "https://example.com/login#tenant",
        "https://example.com/login/",
        "http://example.com/login",
    ] {
        assert!(!is_duplicate_import(&records, "alice", url));
    }
    assert!(!is_duplicate_import(
        &[format::Record {
            url: Zeroizing::new(String::new()),
            ..records[0].clone()
        }],
        "alice",
        "",
    ));
    assert!(!is_duplicate_import(&records, "", ""));
    assert!(!is_duplicate_import(
        &[format::Record {
            username: Zeroizing::new(String::new()),
            url: Zeroizing::new(String::new()),
            ..records[0].clone()
        }],
        "",
        "",
    ));
}

#[test]
fn rewrap_rotates_view_and_record_keys_against_old_copy_attack() {
    let _guard = test_guard();
    let old = credential("leaked old credential");
    let new = credential("replacement credential");
    let decoy = credential("separate decoy credential");
    let secret = credential("secret survives rotation");
    let created = create(old, decoy, fast_params(), default_suite()).unwrap();
    let id = upsert_text(
        created.session_handle,
        None,
        ["Account", "", "", "", ""],
        secret,
    )
    .unwrap();
    let before = serialize(created.session_handle).unwrap();
    let (old_container, _, root, _) = super::super::envelope::open(&before, old).unwrap();
    let old_key = crypto::decrypt_slot(
        &old_container.suite,
        &root,
        &old_container.slots[0],
        &old_container.vault_id,
        &old_container.salt,
        old_container.kdf,
        0,
        old_container.format_revision,
        old_container.password_normalization,
    )
    .unwrap();
    rewrap(created.session_handle, new).unwrap();
    let after = serialize(created.session_handle).unwrap();
    let (current, _, _, _) = super::super::envelope::open(&after, new).unwrap();
    let view = &current.views[0];
    assert!(
        crypto::decrypt_view(
            &current.suite,
            &old_key,
            &current.vault_id,
            0,
            view.revision,
            &view.nonce,
            &view.ciphertext
        )
        .is_err()
    );
    let session = get_session(created.session_handle).unwrap();
    let state = session.state.lock().unwrap();
    let record = &state.records[0];
    assert!(
        crypto::decrypt_record_password(
            &current.suite,
            &old_key,
            &current.vault_id,
            &record.id,
            record.revision,
            &record.password_nonce,
            &record.password_ciphertext
        )
        .is_err()
    );
    assert_eq!(
        old_container.views[1].ciphertext,
        current.views[1].ciphertext
    );
    drop(state);
    let reopened = unlock(&after, new).unwrap();
    let (revealed, _) = reveal_secret(reopened.session_handle, &id).unwrap();
    assert_credential(revealed, b"secret survives rotation");
    let decoy_open = unlock(&after, decoy).unwrap();
    assert_eq!(decoy_open.view_index, 1);
    assert!(matches!(
        unlock(&after, old),
        Err(NativeError::AuthenticationFailed)
    ));
    for handle in [
        created.session_handle,
        reopened.session_handle,
        decoy_open.session_handle,
    ] {
        destroy(handle).unwrap();
    }
    for handle in [old, new, decoy, secret] {
        protected_secret::destroy(handle).unwrap();
    }
}

#[test]
fn file_shape_hides_decoy_presence_and_both_view_write_locations() {
    let _guard = test_guard();
    let master = credential("primary file privacy");
    let decoy = credential("decoy file privacy");
    let secret = credential("entry");
    let single = create(master, 0, fast_params(), default_suite()).unwrap();
    let dual = create(master, decoy, fast_params(), default_suite()).unwrap();
    let single_bytes = serialize(single.session_handle).unwrap();
    let first = serialize(dual.session_handle).unwrap();
    assert_eq!(single_bytes.len(), 16 * 1024 * 1024);
    assert_eq!(single_bytes.len(), first.len());
    assert_eq!(&single_bytes[..20], &first[..20]);
    upsert_text(
        dual.session_handle,
        None,
        ["Primary", "", "", "", ""],
        secret,
    )
    .unwrap();
    let second = serialize(dual.session_handle).unwrap();
    let decoy_session = unlock(&second, decoy).unwrap();
    upsert_text(
        decoy_session.session_handle,
        None,
        ["Decoy", "", "", "", ""],
        secret,
    )
    .unwrap();
    let third = serialize(decoy_session.session_handle).unwrap();
    assert_eq!(&first[..80], &second[..80]);
    assert_eq!(&second[..80], &third[..80]);
    for pair in [(&first, &second), (&second, &third)] {
        assert_eq!(pair.0.len(), pair.1.len());
        // No unchanged region corresponding to an inactive view survives.
        for offset in (512..pair.0.len() - 4096).step_by(4096) {
            assert_ne!(&pair.0[offset..offset + 32], &pair.1[offset..offset + 32]);
        }
    }
    for handle in [
        single.session_handle,
        dual.session_handle,
        decoy_session.session_handle,
    ] {
        destroy(handle).unwrap();
    }
    for handle in [master, decoy, secret] {
        protected_secret::destroy(handle).unwrap();
    }
}
