use super::*;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);

#[test]
fn sqlite_full_rolls_back_without_changing_trusted_generation() {
    with_provider(|provider| {
        let page_count: i64 = provider
            .connection()
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        provider
            .connection()
            .pragma_update(None, "max_page_count", page_count)
            .unwrap();
        let transaction = provider.begin_transaction().unwrap();
        let state = cipher_vault_secure_comm_core::secure_communication::MlsSessionState::new(
            [1; 16], [2; 32], [3; 32], 1, 1,
        )
        .unwrap();
        transaction
            .stage_session_snapshot(&state.snapshot())
            .unwrap();
        let DurableProviderError::Database(failure) = transaction
            .enqueue_outbox_exact(&[1; 16], 1, &vec![3u8; 512 * 1024])
            .unwrap_err()
        else {
            panic!("Expected a database storage failure");
        };
        assert_eq!(
            failure.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        drop(transaction);
        let rows: i64 = provider
            .connection()
            .query_row("SELECT count(*) FROM cvt_outbox", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        assert_eq!(
            AnchorRecord::load(provider.connection())
                .unwrap()
                .generation,
            0
        );
    });
}

#[test]
fn read_only_connection_refuses_transaction_before_publication() {
    with_provider(|provider| {
        provider
            .connection()
            .pragma_update(None, "query_only", true)
            .unwrap();
        assert!(provider.begin_transaction().is_err());
        assert_eq!(
            AnchorRecord::load(provider.connection())
                .unwrap()
                .generation,
            0
        );
        provider
            .connection()
            .pragma_update(None, "query_only", false)
            .unwrap();
        provider.begin_transaction().unwrap().abort().unwrap();
    });
}

fn with_provider(test: impl FnOnce(&DurableOpenMlsProvider)) {
    let directory = std::env::temp_dir().join(format!(
        "cvt-storage-fault-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("session.db");
    let prepared =
        DurableOpenMlsProvider::initialize_empty(&path, &[0x51; 32], [0x72; 32]).unwrap();
    let checkpoint = prepared.checkpoint();
    let provider = prepared
        .finalize_after_checkpoint_creation(checkpoint)
        .unwrap();
    test(&provider);
    drop(provider);
    let recovered = DurableOpenMlsProvider::recover_with_settled_checkpoint(
        &path,
        &[0x51; 32],
        [0x72; 32],
        checkpoint,
    )
    .unwrap();
    assert_eq!(recovered.generation().unwrap(), 0);
    drop(recovered);
    fs::remove_dir_all(directory).unwrap();
}
