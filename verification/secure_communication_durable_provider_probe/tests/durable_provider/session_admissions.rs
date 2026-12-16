use super::*;
use secure_communication_durable_provider_probe::StoredSessionAdmission;

fn admission() -> StoredSessionAdmission {
    StoredSessionAdmission {
        admission_id: [1; 16],
        invitation_id: [2; 16],
        key_package_ref: [3; 32],
        binding_digest: [4; 32],
        local_certificate_hash: LOCAL_CERTIFICATE_HASH,
        peer_certificate_hash: PEER_CERTIFICATE_HASH,
        identity_generation: 3,
    }
}

#[test]
fn admission_consumption_rolls_back_and_recovery_rejects_older_identity_generation() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .stage_session_admission(&SESSION_ID, &admission())
        .unwrap();
    transaction.abort().unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    assert!(
        transaction
            .provider()
            .load_session_admission(&SESSION_ID)
            .unwrap()
            .is_none()
    );
    transaction
        .stage_session_admission(&SESSION_ID, &admission())
        .unwrap();
    assert!(matches!(
        transaction.stage_session_admission(&SESSION_ID, &admission()),
        Err(DurableProviderError::Conflict)
    ));
    transaction.commit().unwrap();
    drop(coordinator);
    let coordinator = recover_provider(&database, store);
    let transaction = coordinator.begin_transaction().unwrap();
    let stored = transaction
        .provider()
        .load_session_admission(&SESSION_ID)
        .unwrap()
        .unwrap();
    assert!(stored.matches_recovered(&admission()));
    let mut changed = admission();
    changed.identity_generation = 2;
    assert!(!stored.matches_recovered(&changed));
    changed.identity_generation = 4;
    assert!(stored.matches_recovered(&changed));
    changed.binding_digest[0] ^= 1;
    assert!(!stored.matches_recovered(&changed));
    transaction.abort().unwrap();
}

#[test]
fn admission_cannot_bind_a_different_local_identity_and_is_covered_by_anchor() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    let mut different = admission();
    different.local_certificate_hash[0] ^= 1;
    assert!(matches!(
        transaction.stage_session_admission(&SESSION_ID, &different),
        Err(DurableProviderError::Conflict)
    ));
    transaction
        .stage_session_admission(&SESSION_ID, &admission())
        .unwrap();
    transaction.commit().unwrap();
    drop(coordinator);
    let sql = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    sql.connection()
        .execute(
            "UPDATE cvt_session_admissions SET identity_generation=1;",
            [],
        )
        .unwrap();
    sql.checkpoint_and_truncate_wal().unwrap();
    drop(sql);
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store),
        Err(DurableProviderError::Integrity)
    ));
}
