use super::*;
use secure_communication_durable_provider_probe::{MAX_COMMAND_RESULT_BYTES, StoredCommandResult};

fn result() -> StoredCommandResult {
    StoredCommandResult {
        request_digest: [9; 32],
        sealed_result: vec![8; 40],
    }
}

fn command_id(sequence: u64) -> [u8; 16] {
    let mut id = [0x44; 16];
    id[..8].copy_from_slice(&sequence.to_be_bytes());
    id
}

fn result_for(sequence: u64) -> StoredCommandResult {
    let mut value = result();
    value.request_digest[..8].copy_from_slice(&sequence.to_be_bytes());
    value.sealed_result[..8].copy_from_slice(&sequence.to_be_bytes());
    value
}

fn assert_latest(coordinator: &TestCoordinator, sequence: u64) {
    let transaction = coordinator.begin_transaction().unwrap();
    assert_eq!(
        transaction.provider().command_ids(&SESSION_ID).unwrap(),
        vec![command_id(sequence)]
    );
    let stored = transaction
        .provider()
        .load_command_result(&SESSION_ID, &command_id(sequence))
        .unwrap()
        .unwrap();
    let expected = result_for(sequence);
    assert_eq!(stored.request_digest, expected.request_digest);
    assert_eq!(stored.sealed_result, expected.sealed_result);
    if sequence > 1 {
        assert!(
            transaction
                .provider()
                .load_command_result(&SESSION_ID, &command_id(sequence - 1))
                .unwrap()
                .is_none()
        );
    }
    transaction.abort().unwrap();
}

#[test]
fn command_result_is_authenticated_and_cannot_survive_an_aborted_transaction() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .stage_command_result(&SESSION_ID, &command_id(1), &result())
        .unwrap();
    transaction.abort().unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    assert!(
        transaction
            .provider()
            .load_command_result(&SESSION_ID, &command_id(1))
            .unwrap()
            .is_none()
    );
    transaction
        .stage_command_result(&SESSION_ID, &command_id(1), &result())
        .unwrap();
    assert!(matches!(
        transaction.stage_command_result(&SESSION_ID, &command_id(1), &result()),
        Err(DurableProviderError::Conflict)
    ));
    transaction.commit().unwrap();
    drop(coordinator);
    let recovered = recover_provider(&database, store.clone());
    let transaction = recovered.begin_transaction().unwrap();
    assert_eq!(
        transaction
            .provider()
            .load_command_result(&SESSION_ID, &command_id(1))
            .unwrap()
            .unwrap()
            .sealed_result,
        result().sealed_result
    );
    transaction.abort().unwrap();
    drop(recovered);
    let database_connection = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    database_connection
        .connection()
        .execute(
            "UPDATE cvt_command_results SET sealed_result=zeroblob(40);",
            [],
        )
        .unwrap();
    database_connection.checkpoint_and_truncate_wal().unwrap();
    drop(database_connection);
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store),
        Err(DurableProviderError::Integrity)
    ));
}

#[test]
fn successor_commands_remain_bounded_across_more_than_257_commits_and_restarts() {
    let database = TempDatabase::new();
    let (mut coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    for sequence in 1..=300 {
        let transaction = coordinator.begin_transaction().unwrap();
        transaction
            .stage_command_result(&SESSION_ID, &command_id(sequence), &result_for(sequence))
            .unwrap();
        let receipt = transaction.commit().unwrap();
        assert_eq!(receipt.generation(), sequence + 1);
        assert_eq!(coordinator.checkpoint().committed(), receipt);
        assert_eq!(store.journal().unwrap(), coordinator.checkpoint());
        assert_latest(&coordinator, sequence);
        if [128, 256, 300].contains(&sequence) {
            let checkpoint = coordinator.checkpoint();
            drop(coordinator);
            coordinator = recover_provider(&database, store.clone());
            assert_eq!(coordinator.checkpoint(), checkpoint);
            assert_eq!(store.journal().unwrap(), checkpoint);
            assert_latest(&coordinator, sequence);
        }
    }
    let transaction = coordinator.begin_transaction().unwrap();
    for sequence in [1, 128, 256, 299, 300] {
        assert!(matches!(
            transaction.stage_command_result(
                &SESSION_ID,
                &command_id(sequence),
                &result_for(sequence)
            ),
            Err(DurableProviderError::Conflict)
        ));
    }
    let mut competing_id = command_id(300);
    competing_id[15] ^= 1;
    assert!(matches!(
        transaction.stage_command_result(&SESSION_ID, &competing_id, &result_for(300)),
        Err(DurableProviderError::Conflict)
    ));
    transaction.abort().unwrap();
    assert_latest(&coordinator, 300);
    assert_eq!(store.journal().unwrap(), coordinator.checkpoint());
}

#[test]
fn aborted_successor_preserves_the_previous_result_and_checkpoint() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .stage_command_result(&SESSION_ID, &command_id(1), &result_for(1))
        .unwrap();
    transaction.commit().unwrap();
    let before = coordinator.checkpoint();
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .stage_command_result(&SESSION_ID, &command_id(2), &result_for(2))
        .unwrap();
    assert!(
        transaction
            .provider()
            .load_command_result(&SESSION_ID, &command_id(1))
            .unwrap()
            .is_none()
    );
    transaction.abort().unwrap();
    assert_eq!(coordinator.checkpoint(), before);
    assert_eq!(store.journal().unwrap(), before);
    assert_latest(&coordinator, 1);
    drop(coordinator);
    let coordinator = recover_provider(&database, store.clone());
    assert_eq!(coordinator.checkpoint(), before);
    assert_latest(&coordinator, 1);
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .stage_command_result(&SESSION_ID, &command_id(2), &result_for(2))
        .unwrap();
    transaction.commit().unwrap();
    assert_latest(&coordinator, 2);
    assert_eq!(store.journal().unwrap(), coordinator.checkpoint());
}

#[test]
fn invalid_successors_cannot_remove_the_previous_result() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .stage_command_result(&SESSION_ID, &command_id(1), &result_for(1))
        .unwrap();
    transaction.commit().unwrap();
    let before = coordinator.checkpoint();
    let transaction = coordinator.begin_transaction().unwrap();
    let oversized = StoredCommandResult {
        request_digest: [9; 32],
        sealed_result: vec![8; MAX_COMMAND_RESULT_BYTES + 1],
    };
    assert!(matches!(
        transaction.stage_command_result(&SESSION_ID, &command_id(2), &oversized),
        Err(DurableProviderError::InvalidInput)
    ));
    for sequence in [0, i64::MAX as u64 + 1, u64::MAX] {
        assert!(matches!(
            transaction.stage_command_result(&SESSION_ID, &command_id(sequence), &result()),
            Err(DurableProviderError::InvalidInput)
        ));
    }
    transaction.abort().unwrap();
    assert_eq!(coordinator.checkpoint(), before);
    assert_eq!(store.journal().unwrap(), before);
    assert_latest(&coordinator, 1);
}
