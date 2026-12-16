use super::*;
use std::time::{Duration, Instant};

#[test]
fn truncated_and_corrupted_database_never_replace_the_trusted_checkpoint() {
    for truncate in [true, false] {
        let database = TempDatabase::new();
        let (coordinator, store) = initialize_provider(&database);
        bootstrap_group(&coordinator);
        let checkpoint = store.journal().unwrap();
        drop(coordinator);
        checkpoint_database(&database);
        let mut bytes = fs::read(database.path()).unwrap();
        if truncate {
            bytes.truncate(bytes.len() / 2);
        } else {
            bytes[100] ^= 1;
        }
        fs::write(database.path(), &bytes).unwrap();
        assert!(
            TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store.clone(),)
                .is_err()
        );
        assert_eq!(store.journal().unwrap(), checkpoint);
        assert_eq!(fs::read(database.path()).unwrap(), bytes);
    }
}

#[test]
fn competing_writer_times_out_without_mutation_and_recovers_after_release() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let bootstrap = bootstrap_group(&coordinator);
    let before = store.journal().unwrap();
    let competitor = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    competitor
        .connection()
        .execute_batch("BEGIN IMMEDIATE;")
        .unwrap();
    let started = Instant::now();
    assert!(coordinator.begin_transaction().is_err());
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(store.journal().unwrap(), before);
    competitor.connection().execute_batch("ROLLBACK;").unwrap();
    drop(competitor);
    drop(coordinator);
    let recovered = recover_provider(&database, store);
    let read = recovered.begin_transaction().unwrap();
    assert_eq!(
        recovered
            .provider()
            .load_outbox_exact(&SESSION_ID, &bootstrap.welcome_id)
            .unwrap()
            .unwrap(),
        bootstrap.welcome
    );
    read.abort().unwrap();
}

#[test]
fn partial_runtime_sidecar_replacement_is_rejected_without_anchor_promotion() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let before = store.journal().unwrap();
    drop(coordinator);
    let connection = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    connection.connection().execute(
        "INSERT INTO cvt_session_runtime(session_id, metadata_digest, runtime_snapshot) VALUES (?1, ?2, ?3)",
        rusqlite::params![SESSION_ID, [0x91u8; 32], vec![0x92u8; 64]],
    ).unwrap();
    connection.checkpoint_and_truncate_wal().unwrap();
    drop(connection);
    assert!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store.clone())
            .is_err()
    );
    assert_eq!(store.journal().unwrap(), before);
}

#[test]
fn truncated_or_stale_wal_cannot_hide_a_committed_generation() {
    for stale in [true, false] {
        let database = TempDatabase::new();
        let (coordinator, store) = initialize_provider(&database);
        bootstrap_group(&coordinator);
        checkpoint_database(&database);
        commit_inbox_variant(&coordinator, b"first committed WAL transaction");
        let old_wal = fs::read(database.sidecar("-wal")).unwrap();
        let transaction = coordinator.begin_transaction().unwrap();
        transaction
            .record_inbox_exact(&SESSION_ID, 42, b"second committed WAL transaction")
            .unwrap();
        transaction.commit().unwrap();
        let before = store.journal().unwrap();
        let current_wal = fs::read(database.sidecar("-wal")).unwrap();
        assert!(current_wal.len() > old_wal.len());

        // Copy a crash image before closing the connection can checkpoint it.
        let crash_image = TempDatabase::copy_from(&database);
        let replacement = if stale {
            old_wal
        } else {
            current_wal[..current_wal.len() - 1].to_vec()
        };
        fs::write(crash_image.sidecar("-wal"), replacement).unwrap();
        assert!(
            TestCoordinator::recover(crash_image.path(), &DATABASE_KEY, ANCHOR_KEY, store.clone(),)
                .is_err()
        );
        assert_eq!(store.journal().unwrap(), before);
        assert_eq!(coordinator.provider().generation().unwrap(), 3);
    }
}
