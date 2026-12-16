use std::{
    cell::RefCell,
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};

use cipher_vault_secure_comm_core::secure_communication::{
    DeliveryCapsule, DeliveryChain, DeliveryChainMode, MlsSessionState, ObjectKind,
    PublicCardEntryBinding, PublicCardReservation, PublicCardSessionAggregate, StorageRootKey,
};
use openmls::prelude::{
    BasicCredential, CredentialWithKey, GroupId, KeyPackage, MlsGroup, MlsGroupCreateConfig,
    PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
};
use openmls_traits::OpenMlsProvider;
use secure_communication_durable_provider_probe::{
    CommitFaultPoint, DURABLE_CHECKPOINT_JOURNAL_BYTES, DurableCheckpointJournal,
    DurableCheckpointRecoveryAction, DurableCheckpointStore, DurableCheckpointStoreRead,
    DurableCheckpointStoreWriteStatus, DurableCommitReceipt, DurableOpenMlsProvider,
    DurableProviderCoordinator, DurableProviderError, DurableStorageError,
};
use secure_communication_openmls_probe::{
    openmls_probe::REQUIRED_CIPHERSUITE,
    strict_provider::{StrictOpenMlsProvider, StrictSigner},
};
use secure_communication_sqlcipher_probe::SqlCipherDatabase;

const DATABASE_KEY: [u8; 32] = [0x51; 32];
const WRONG_DATABASE_KEY: [u8; 32] = [0xa1; 32];
const ANCHOR_KEY: [u8; 32] = [0x72; 32];
const WRONG_ANCHOR_KEY: [u8; 32] = [0xb2; 32];
const SESSION_ID: [u8; 16] = [0x13; 16];
const SIGNER_SEED: [u8; 32] = [0x24; 32];
const REMOTE_SIGNER_SEED: [u8; 32] = [0x25; 32];
const LOCAL_CERTIFICATE_HASH: [u8; 32] = [0x35; 32];
const PEER_CERTIFICATE_HASH: [u8; 32] = [0x46; 32];
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

type TestCoordinator = DurableProviderCoordinator<TestCheckpointStore>;
#[path = "durable_provider/checkpoint_authority.rs"]
mod checkpoint_authority;
#[path = "durable_provider/command_results.rs"]
mod command_results;
#[path = "durable_provider/session_admissions.rs"]
mod session_admissions;
#[path = "durable_provider/storage_faults.rs"]
mod storage_faults;
#[path = "durable_provider/public_cards.rs"]
mod public_cards;

#[test]
fn openmls_state_snapshot_and_exact_queues_commit_and_reopen_together() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let provider = coordinator.provider();
    let bootstrap = bootstrap_group(&coordinator);
    assert_eq!(provider.generation().unwrap(), 1);

    let transaction = coordinator.begin_transaction().unwrap();
    let signer =
        StrictSigner::read(transaction.provider().storage(), &bootstrap.signer_public).unwrap();
    let group_id = GroupId::from_slice(&SESSION_ID);
    let mut group = MlsGroup::load(transaction.provider().storage(), &group_id)
        .unwrap()
        .unwrap();
    let message = group
        .create_message(
            transaction.provider(),
            &signer,
            b"durable exact MLS payload",
        )
        .unwrap()
        .to_bytes()
        .unwrap();
    let mut state = MlsSessionState::from_snapshot(
        provider
            .load_session_snapshot(&SESSION_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    state.note_application_message().unwrap();
    transaction
        .stage_session_snapshot(&state.snapshot())
        .unwrap();
    let outbox_id = transaction
        .enqueue_outbox_exact(&SESSION_ID, 1, &message)
        .unwrap();
    assert_eq!(
        transaction
            .enqueue_outbox_exact(&SESSION_ID, 1, &message)
            .unwrap(),
        outbox_id
    );
    assert!(matches!(
        transaction.enqueue_outbox_exact(&SESSION_ID, 1, b"conflicting exact bytes"),
        Err(DurableProviderError::Conflict)
    ));
    let inbox_id = transaction
        .record_inbox_exact(&SESSION_ID, 7, b"authenticated inbound MLS bytes")
        .unwrap();
    let receipt = transaction.commit().unwrap();
    assert_eq!(receipt.generation(), 2);
    drop(coordinator);

    let reopened = recover_provider(&database, store);
    let recovery = reopened.begin_transaction().unwrap();
    let recovered_group = MlsGroup::load(recovery.provider().storage(), &group_id)
        .unwrap()
        .unwrap();
    assert_eq!(recovered_group.epoch().as_u64(), 1);
    assert_eq!(
        reopened
            .provider()
            .load_session_snapshot(&SESSION_ID)
            .unwrap()
            .unwrap()
            .application_count(),
        1
    );
    assert_eq!(
        reopened
            .provider()
            .load_outbox_exact(&SESSION_ID, &outbox_id)
            .unwrap()
            .unwrap(),
        message
    );
    assert_eq!(
        reopened
            .provider()
            .load_outbox_exact(&SESSION_ID, &bootstrap.welcome_id)
            .unwrap()
            .unwrap(),
        bootstrap.welcome
    );
    assert_eq!(
        reopened
            .provider()
            .load_inbox_exact(&SESSION_ID, &inbox_id)
            .unwrap()
            .unwrap(),
        b"authenticated inbound MLS bytes"
    );
    recovery.abort().unwrap();
}

#[test]
fn delivery_ratchet_openmls_state_and_exact_capsule_commit_and_reopen_together() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let bootstrap = bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    let signer =
        StrictSigner::read(transaction.provider().storage(), &bootstrap.signer_public).unwrap();
    let group_id = GroupId::from_slice(&SESSION_ID);
    let mut group = MlsGroup::load(transaction.provider().storage(), &group_id)
        .unwrap()
        .unwrap();
    let private_message = group
        .create_message(
            transaction.provider(),
            &signer,
            b"ratchet-bound MLS payload",
        )
        .unwrap()
        .to_bytes()
        .unwrap();
    let mut state = MlsSessionState::from_snapshot(
        transaction
            .provider()
            .load_session_snapshot(&SESSION_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    state.note_application_message().unwrap();
    transaction
        .stage_session_snapshot(&state.snapshot())
        .unwrap();

    let chain_secret = [0x81; 32];
    let mut sender = DeliveryChain::for_sending(
        chain_secret,
        SESSION_ID,
        LOCAL_CERTIFICATE_HASH,
        PEER_CERTIFICATE_HASH,
    )
    .unwrap();
    transaction
        .stage_delivery_chain_snapshot(&sender.snapshot().unwrap())
        .unwrap();
    let staged = sender
        .stage_seal(ObjectKind::MlsMessage, [0x82; 16], 2, 100, &private_message)
        .unwrap();
    let exact_capsule = staged.capsule().bytes().to_vec();
    let outbox_id = transaction.stage_outbound_delivery(&staged).unwrap();
    let receipt = transaction.commit().unwrap();
    let committed_capsule = sender.commit_seal(staged).unwrap();
    assert_eq!(receipt.generation(), 2);
    assert_eq!(committed_capsule.bytes(), exact_capsule);
    assert_eq!(sender.counter(), 1);
    drop(coordinator);

    let reopened = recover_provider(&database, store);
    let recovery = reopened.begin_transaction().unwrap();
    let snapshot = recovery
        .provider()
        .load_delivery_chain_snapshot(&SESSION_ID, DeliveryChainMode::Sending)
        .unwrap()
        .unwrap();
    let restored = DeliveryChain::from_snapshot(snapshot).unwrap();
    assert_eq!(restored.counter(), 1);
    assert_eq!(
        recovery
            .provider()
            .load_outbox_exact(&SESSION_ID, &outbox_id)
            .unwrap()
            .unwrap(),
        exact_capsule
    );
    let receiver = DeliveryChain::for_receiving(
        chain_secret,
        SESSION_ID,
        PEER_CERTIFICATE_HASH,
        LOCAL_CERTIFICATE_HASH,
    )
    .unwrap();
    let opened = receiver
        .stage_open(&DeliveryCapsule::parse(&exact_capsule).unwrap())
        .unwrap();
    assert_eq!(
        opened.receipt().opened().payload.as_slice(),
        private_message
    );
    recovery.abort().unwrap();
}

#[test]
fn inbound_delivery_savepoint_cannot_commit_a_ratchet_without_exact_ciphertext() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let chain_secret = [0x91; 32];
    let mut receiver = DeliveryChain::for_receiving(
        chain_secret,
        SESSION_ID,
        LOCAL_CERTIFICATE_HASH,
        PEER_CERTIFICATE_HASH,
    )
    .unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    let initial = receiver.snapshot().unwrap();
    transaction.stage_delivery_chain_snapshot(&initial).unwrap();
    transaction.commit().unwrap();

    let mut sender = DeliveryChain::for_sending(
        chain_secret,
        SESSION_ID,
        PEER_CERTIFICATE_HASH,
        LOCAL_CERTIFICATE_HASH,
    )
    .unwrap();
    let capsule = sender
        .seal(ObjectKind::MlsMessage, [0x92; 16], 3, 100, b"inbound")
        .unwrap();
    let exact_capsule = capsule.bytes().to_vec();
    let staged = receiver
        .stage_open(&DeliveryCapsule::parse(&exact_capsule).unwrap())
        .unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    assert!(matches!(
        transaction.stage_inbound_delivery(&staged, b"substituted"),
        Err(DurableProviderError::Conflict)
    ));
    let after_failure = transaction
        .provider()
        .load_delivery_chain_snapshot(&SESSION_ID, DeliveryChainMode::Receiving)
        .unwrap()
        .unwrap();
    assert_eq!(after_failure.as_bytes(), initial.as_bytes());
    let inbox_id = transaction
        .stage_inbound_delivery(&staged, &exact_capsule)
        .unwrap();
    transaction.commit().unwrap();
    receiver.commit_open(staged).unwrap();
    assert_eq!(receiver.counter(), 1);
    drop(coordinator);

    let reopened = recover_provider(&database, store);
    let recovery = reopened.begin_transaction().unwrap();
    let recovered = recovery
        .provider()
        .load_delivery_chain_snapshot(&SESSION_ID, DeliveryChainMode::Receiving)
        .unwrap()
        .unwrap();
    assert_eq!(
        DeliveryChain::from_snapshot(recovered).unwrap().counter(),
        1
    );
    assert_eq!(
        recovery
            .provider()
            .load_inbox_exact(&SESSION_ID, &inbox_id)
            .unwrap()
            .unwrap(),
        exact_capsule
    );
    recovery.abort().unwrap();
}

#[test]
fn public_card_lifecycle_is_monotonic_and_reopens_with_the_checkpoint() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let mut aggregate = PublicCardSessionAggregate::new(
        StorageRootKey::from_bytes([0x61; 32]).unwrap(),
        initial_session_state(),
        [0x62; 16],
        [0x63; 32],
        1,
        100,
        &[
            PublicCardEntryBinding::new([0x64; 16], [0x65; 32]).unwrap(),
            PublicCardEntryBinding::new([0x66; 16], [0x67; 32]).unwrap(),
        ],
    )
    .unwrap();
    let initial = aggregate.card().clone();

    let transaction = coordinator.begin_transaction().unwrap();
    transaction.stage_public_card_state(&initial).unwrap();
    transaction.commit().unwrap();

    let conflicting = PublicCardSessionAggregate::new(
        StorageRootKey::from_bytes([0x71; 32]).unwrap(),
        initial_session_state(),
        [0x72; 16],
        [0x73; 32],
        1,
        100,
        &[PublicCardEntryBinding::new([0x74; 16], [0x75; 32]).unwrap()],
    )
    .unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    assert!(matches!(
        transaction.stage_public_card_state(conflicting.card()),
        Err(DurableProviderError::Conflict)
    ));
    transaction.abort().unwrap();

    let (reservation, _) = aggregate
        .transact_with_result(|transaction| transaction.reserve_entry_at([0x64; 16], 2))
        .unwrap();
    assert_eq!(reservation, PublicCardReservation::Reserved);
    let reserved = aggregate.card().clone();
    let transaction = coordinator.begin_transaction().unwrap();
    transaction.stage_public_card_state(&reserved).unwrap();
    let receipt = transaction.commit().unwrap();
    assert_eq!(receipt.generation(), 2);
    drop(coordinator);

    let reopened = recover_provider(&database, store);
    let recovery = reopened.begin_transaction().unwrap();
    let recovered = recovery
        .provider()
        .load_public_card_state()
        .unwrap()
        .unwrap();
    assert_eq!(recovered.encode().unwrap(), reserved.encode().unwrap());
    recovery.abort().unwrap();
}

#[test]
fn faults_before_and_after_anchor_update_roll_back_the_whole_transaction() {
    for fault in [
        CommitFaultPoint::BeforeAnchor,
        CommitFaultPoint::AfterAnchorBeforePrepare,
    ] {
        assert_commit_fault_rolls_back(fault);
    }
}

#[test]
fn dropping_an_uncommitted_coordinated_transaction_leaves_the_checkpoint_current() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let transaction = coordinator.begin_transaction().unwrap();
    assert_eq!(transaction.base_generation(), 0);

    drop(transaction);
    assert!(!coordinator.provider().is_frozen());
    drop(coordinator);

    let recovered = recover_provider(&database, store);
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::Current
    );
    assert_eq!(recovered.provider().generation().unwrap(), 0);
}

#[test]
fn pre_start_checkpoint_unavailability_aborts_cleanly_and_allows_retry() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    store.script_write(CheckpointWriteBehavior::Unavailable);

    assert!(matches!(
        coordinator.begin_transaction().unwrap().commit(),
        Err(DurableProviderError::CheckpointStoreUnavailable)
    ));
    assert!(!coordinator.provider().is_frozen());
    assert_eq!(coordinator.provider().generation().unwrap(), 0);
    assert_eq!(store.journal().unwrap(), coordinator.checkpoint());

    let receipt = coordinator.begin_transaction().unwrap().commit().unwrap();
    assert_eq!(receipt.generation(), 1);
    assert_eq!(store.journal().unwrap(), coordinator.checkpoint());
}

#[test]
fn checkpoint_conflict_prevents_database_commit_and_freezes_the_provider() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    store.script_write(CheckpointWriteBehavior::Conflict);

    assert!(matches!(
        coordinator.begin_transaction().unwrap().commit(),
        Err(DurableProviderError::CheckpointTransitionConflict)
    ));
    assert!(coordinator.provider().is_frozen());
    drop(coordinator);

    let recovered = recover_provider(&database, store);
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::Current
    );
    assert_eq!(recovered.provider().generation().unwrap(), 0);
}

#[test]
fn pending_write_with_indeterminate_result_recovers_by_clearing_pending() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let committed = coordinator.checkpoint();
    store.script_write(CheckpointWriteBehavior::WriteThenIndeterminate);

    assert!(matches!(
        coordinator.begin_transaction().unwrap().commit(),
        Err(DurableProviderError::CheckpointStoreIndeterminate)
    ));
    assert!(coordinator.provider().is_frozen());
    let observed = store.journal().unwrap();
    assert_eq!(observed.committed(), committed.committed());
    assert_eq!(observed.pending().unwrap().generation(), 1);
    drop(coordinator);

    store.script_write(CheckpointWriteBehavior::IndeterminateWithoutWrite);
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store.clone(),),
        Err(DurableProviderError::CheckpointStoreIndeterminate)
    ));
    assert_eq!(store.journal().unwrap(), observed);

    let recovered = recover_provider(&database, store.clone());
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::ClearUncommittedPending
    );
    assert_eq!(recovered.checkpoint(), committed);
    assert_eq!(store.journal().unwrap(), committed);
    assert_eq!(recovered.provider().generation().unwrap(), 0);
}

#[test]
fn recovery_promotion_is_idempotent_when_its_write_result_is_indeterminate() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    store.script_write(CheckpointWriteBehavior::Normal);
    store.script_write(CheckpointWriteBehavior::IndeterminateWithoutWrite);

    assert!(matches!(
        coordinator.begin_transaction().unwrap().commit(),
        Err(DurableProviderError::CheckpointFinalizationRequired)
    ));
    assert!(coordinator.provider().is_frozen());
    let pending = store.journal().unwrap().pending().unwrap();
    assert_eq!(pending.generation(), 1);
    drop(coordinator);

    store.script_write(CheckpointWriteBehavior::WriteThenIndeterminate);
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store.clone(),),
        Err(DurableProviderError::CheckpointStoreIndeterminate)
    ));
    assert_eq!(
        store.journal().unwrap(),
        DurableCheckpointJournal::new(pending)
    );

    let recovered = recover_provider(&database, store.clone());
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::Current
    );
    assert_eq!(
        recovered.checkpoint(),
        DurableCheckpointJournal::new(pending)
    );
    assert_eq!(store.journal().unwrap(), recovered.checkpoint());
    assert_eq!(recovered.provider().generation().unwrap(), 1);
}

#[test]
fn recovery_rejects_missing_corrupt_and_unavailable_checkpoint_reads() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    drop(coordinator);

    assert!(matches!(
        TestCoordinator::recover(
            database.path(),
            &DATABASE_KEY,
            ANCHOR_KEY,
            TestCheckpointStore::empty(),
        ),
        Err(DurableProviderError::CheckpointJournalMissing)
    ));

    let corrupt = store.detached_copy();
    corrupt.script_read(CheckpointReadBehavior::Corrupt);
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, corrupt),
        Err(DurableProviderError::CheckpointJournalCorrupt)
    ));

    let unavailable = store.detached_copy();
    unavailable.script_read(CheckpointReadBehavior::Unavailable);
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, unavailable),
        Err(DurableProviderError::CheckpointStoreUnavailable)
    ));
}

#[test]
fn initialization_write_with_indeterminate_result_is_recoverable() {
    let database = TempDatabase::new();
    let store = TestCheckpointStore::empty();
    store.script_write(CheckpointWriteBehavior::WriteThenIndeterminate);

    assert!(matches!(
        TestCoordinator::initialize_empty(
            database.path(),
            &DATABASE_KEY,
            ANCHOR_KEY,
            store.clone(),
        ),
        Err(DurableProviderError::CheckpointStoreIndeterminate)
    ));
    let checkpoint = store.journal().unwrap();
    assert_eq!(checkpoint.committed().generation(), 0);
    assert!(checkpoint.pending().is_none());

    let recovered = recover_provider(&database, store);
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::Current
    );
    assert_eq!(recovered.provider().generation().unwrap(), 0);
}

#[test]
fn initialization_unavailability_leaves_an_untrusted_orphan_fail_closed() {
    let database = TempDatabase::new();
    let store = TestCheckpointStore::empty();
    store.script_write(CheckpointWriteBehavior::Unavailable);

    assert!(matches!(
        TestCoordinator::initialize_empty(
            database.path(),
            &DATABASE_KEY,
            ANCHOR_KEY,
            store.clone(),
        ),
        Err(DurableProviderError::CheckpointStoreUnavailable)
    ));
    assert!(store.journal().is_none());
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store.clone(),),
        Err(DurableProviderError::CheckpointJournalMissing)
    ));
    assert!(matches!(
        TestCoordinator::initialize_empty(database.path(), &DATABASE_KEY, ANCHOR_KEY, store,),
        Err(DurableProviderError::Integrity)
    ));
}

#[test]
fn promotion_write_with_indeterminate_result_recovers_as_current() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    store.script_write(CheckpointWriteBehavior::Normal);
    store.script_write(CheckpointWriteBehavior::WriteThenIndeterminate);

    assert!(matches!(
        coordinator.begin_transaction().unwrap().commit(),
        Err(DurableProviderError::CheckpointFinalizationRequired)
    ));
    assert!(coordinator.provider().is_frozen());
    let promoted = store.journal().unwrap();
    assert!(promoted.pending().is_none());
    assert_eq!(promoted.committed().generation(), 1);
    drop(coordinator);

    let recovered = recover_provider(&database, store);
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::Current
    );
    assert_eq!(recovered.checkpoint(), promoted);
    assert_eq!(recovered.provider().generation().unwrap(), 1);
}

fn assert_commit_fault_rolls_back(fault: CommitFaultPoint) {
    let database = TempDatabase::new();
    let (coordinator, _store) = initialize_provider(&database);
    let provider = coordinator.provider();
    let transaction = coordinator.begin_transaction().unwrap();
    let signer = StrictSigner::from_seed(SIGNER_SEED);
    signer.store(transaction.provider().storage()).unwrap();
    let _ = create_group(transaction.provider(), &signer);
    let state = initial_session_state();
    transaction
        .stage_session_snapshot(&state.snapshot())
        .unwrap();
    let object_id = transaction
        .enqueue_outbox_exact(&SESSION_ID, 0, b"must roll back")
        .unwrap();
    assert!(matches!(
        transaction.commit_with_fault(fault),
        Err(DurableProviderError::InjectedFault)
    ));

    provider.verify().unwrap();
    assert_eq!(provider.generation().unwrap(), 0);
    let recovery = coordinator.begin_transaction().unwrap();
    assert!(
        provider
            .load_session_snapshot(&SESSION_ID)
            .unwrap()
            .is_none()
    );
    assert!(
        provider
            .load_outbox_exact(&SESSION_ID, &object_id)
            .unwrap()
            .is_none()
    );
    assert!(
        MlsGroup::load(provider.storage(), &GroupId::from_slice(&SESSION_ID))
            .unwrap()
            .is_none()
    );
    assert!(StrictSigner::read(provider.storage(), signer.public()).is_none());
    recovery.abort().unwrap();
}

#[test]
fn unbound_openmls_state_freezes_the_provider_before_publication() {
    let database = TempDatabase::new();
    let (coordinator, _store) = initialize_provider(&database);
    let provider = coordinator.provider();
    let transaction = coordinator.begin_transaction().unwrap();
    let signer = StrictSigner::from_seed(SIGNER_SEED);
    signer.store(transaction.provider().storage()).unwrap();
    let _ = create_group(transaction.provider(), &signer);

    assert!(matches!(
        transaction.commit(),
        Err(DurableProviderError::Integrity)
    ));
    assert!(provider.is_frozen());
    assert!(matches!(
        provider.verify(),
        Err(DurableProviderError::Frozen)
    ));
}

#[test]
fn durable_state_access_outside_the_aggregate_transaction_is_rejected() {
    let database = TempDatabase::new();
    let (coordinator, _store) = initialize_provider(&database);
    let provider = coordinator.provider();
    let signer = StrictSigner::from_seed(SIGNER_SEED);
    assert!(matches!(
        signer.store(provider.storage()),
        Err(DurableStorageError::AccessOutsideTransaction)
    ));
    assert!(matches!(
        provider.load_session_snapshot(&SESSION_ID),
        Err(DurableProviderError::Storage(
            DurableStorageError::AccessOutsideTransaction
        ))
    ));
    assert!(MlsGroup::load(provider.storage(), &GroupId::from_slice(&SESSION_ID)).is_err());
    assert_eq!(provider.generation().unwrap(), 0);
}

#[test]
fn wrong_anchor_key_and_generation_rollback_fail_closed() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let initial_store = store.detached_copy();
    let receipt = bootstrap_group(&coordinator).receipt;
    drop(coordinator);

    assert!(matches!(
        TestCoordinator::recover(
            database.path(),
            &DATABASE_KEY,
            WRONG_ANCHOR_KEY,
            store.detached_copy(),
        ),
        Err(DurableProviderError::Integrity)
    ));
    let future_checkpoint =
        DurableCommitReceipt::from_trusted_parts(receipt.generation() + 1, receipt.anchor_digest())
            .unwrap();
    assert!(matches!(
        TestCoordinator::recover(
            database.path(),
            &DATABASE_KEY,
            ANCHOR_KEY,
            TestCheckpointStore::from_journal(DurableCheckpointJournal::new(future_checkpoint)),
        ),
        Err(DurableProviderError::RollbackDetected)
    ));
    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, initial_store,),
        Err(DurableProviderError::TrustedCheckpointMismatch)
    ));
    assert!(matches!(
        TestCoordinator::recover(database.path(), &WRONG_DATABASE_KEY, ANCHOR_KEY, store,),
        Err(DurableProviderError::SqlCipher(_))
    ));
}

#[test]
fn authenticated_anchor_detects_provider_row_tampering() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    drop(coordinator);

    let connection = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    let changed = connection
        .connection()
        .execute(
            "UPDATE openmls_group_data SET group_data=zeroblob(length(group_data)) \
             WHERE rowid=(SELECT rowid FROM openmls_group_data ORDER BY rowid LIMIT 1);",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    connection.checkpoint_and_truncate_wal().unwrap();
    drop(connection);

    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store,),
        Err(DurableProviderError::Integrity)
    ));
}

#[test]
fn authenticated_anchor_detects_delivery_ratchet_tampering() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    let transaction = coordinator.begin_transaction().unwrap();
    let chain = DeliveryChain::for_sending(
        [0xa1; 32],
        SESSION_ID,
        LOCAL_CERTIFICATE_HASH,
        PEER_CERTIFICATE_HASH,
    )
    .unwrap();
    transaction
        .stage_delivery_chain_snapshot(&chain.snapshot().unwrap())
        .unwrap();
    transaction.commit().unwrap();
    drop(coordinator);

    let connection = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    let changed = connection
        .connection()
        .execute(
            "UPDATE cvt_delivery_chains SET snapshot=zeroblob(length(snapshot));",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    connection.checkpoint_and_truncate_wal().unwrap();
    drop(connection);

    assert!(matches!(
        TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store),
        Err(DurableProviderError::Integrity)
    ));
}

#[test]
fn exact_checkpoint_rejects_a_different_valid_fork_at_the_same_generation() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    bootstrap_group(&coordinator);
    drop(coordinator);
    checkpoint_database(&database);
    let fork = TempDatabase::copy_from(&database);

    let primary_store = store.detached_copy();
    let primary = recover_provider(&database, primary_store.clone());
    let primary_receipt = commit_inbox_variant(&primary, b"primary authenticated object");
    drop(primary);
    let alternate_store = store.detached_copy();
    let alternate = recover_provider(&fork, alternate_store);
    let alternate_receipt = commit_inbox_variant(&alternate, b"alternate authenticated object");
    assert_eq!(primary_receipt.generation(), alternate_receipt.generation());
    assert_ne!(
        primary_receipt.anchor_digest(),
        alternate_receipt.anchor_digest()
    );
    drop(alternate);

    assert!(matches!(
        TestCoordinator::recover(fork.path(), &DATABASE_KEY, ANCHOR_KEY, primary_store,),
        Err(DurableProviderError::ForkDetected)
    ));
}

#[test]
fn commit_receipt_has_a_strict_persistence_encoding() {
    let database = TempDatabase::new();
    let (coordinator, _store) = initialize_provider(&database);
    let receipt = bootstrap_group(&coordinator).receipt;
    let encoded = receipt.encode();
    assert_eq!(&encoded[..8], b"CVTDPA01");
    assert_eq!(DurableCommitReceipt::decode(&encoded).unwrap(), receipt);

    let mut trailing = encoded.to_vec();
    trailing.push(0);
    assert!(matches!(
        DurableCommitReceipt::decode(&trailing),
        Err(DurableProviderError::InvalidInput)
    ));
}

#[test]
fn nonempty_uninitialized_database_is_not_signed_into_a_new_anchor() {
    let database = TempDatabase::new();
    let sqlcipher = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    sqlcipher
        .connection()
        .execute_batch("CREATE TABLE untrusted_existing_state(value BLOB NOT NULL);")
        .unwrap();
    drop(sqlcipher);

    assert!(matches!(
        TestCoordinator::initialize_empty(
            database.path(),
            &DATABASE_KEY,
            ANCHOR_KEY,
            TestCheckpointStore::empty(),
        ),
        Err(DurableProviderError::Integrity)
    ));
}

fn initialize_provider(database: &TempDatabase) -> (TestCoordinator, TestCheckpointStore) {
    let store = TestCheckpointStore::empty();
    let coordinator = TestCoordinator::initialize_empty(
        database.path(),
        &DATABASE_KEY,
        ANCHOR_KEY,
        store.clone(),
    )
    .unwrap();
    assert_eq!(coordinator.checkpoint().committed().generation(), 0);
    assert_eq!(store.journal().unwrap(), coordinator.checkpoint());
    (coordinator, store)
}

fn recover_provider(database: &TempDatabase, store: TestCheckpointStore) -> TestCoordinator {
    TestCoordinator::recover(database.path(), &DATABASE_KEY, ANCHOR_KEY, store).unwrap()
}

fn bootstrap_group(coordinator: &TestCoordinator) -> BootstrapCommit {
    let transaction = coordinator.begin_transaction().unwrap();
    let signer = StrictSigner::from_seed(SIGNER_SEED);
    signer.store(transaction.provider().storage()).unwrap();
    let (_, welcome) = create_group(transaction.provider(), &signer);
    transaction
        .stage_session_snapshot(&initial_session_state().snapshot())
        .unwrap();
    let welcome_id = transaction
        .enqueue_outbox_exact(&SESSION_ID, 0, &welcome)
        .unwrap();
    let receipt = transaction.commit().unwrap();
    BootstrapCommit {
        signer_public: signer.to_public_vec(),
        welcome,
        welcome_id,
        receipt,
    }
}

fn commit_inbox_variant(coordinator: &TestCoordinator, exact_bytes: &[u8]) -> DurableCommitReceipt {
    let transaction = coordinator.begin_transaction().unwrap();
    transaction
        .record_inbox_exact(&SESSION_ID, 41, exact_bytes)
        .unwrap();
    transaction.commit().unwrap()
}

fn checkpoint_database(database: &TempDatabase) {
    let sqlcipher = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    sqlcipher.checkpoint_and_truncate_wal().unwrap();
}

fn create_group(provider: &DurableOpenMlsProvider, signer: &StrictSigner) -> (MlsGroup, Vec<u8>) {
    let credential = CredentialWithKey {
        credential: BasicCredential::new(b"durable-device".to_vec()).into(),
        signature_key: signer.public().into(),
    };
    let mut group = MlsGroup::new_with_group_id(
        provider,
        signer,
        &group_config(),
        GroupId::from_slice(&SESSION_ID),
        credential,
    )
    .unwrap();

    let remote_provider = StrictOpenMlsProvider::default();
    let remote_signer = StrictSigner::from_seed(REMOTE_SIGNER_SEED);
    remote_signer.store(remote_provider.storage()).unwrap();
    let remote_credential = CredentialWithKey {
        credential: BasicCredential::new(b"remote-device".to_vec()).into(),
        signature_key: remote_signer.public().into(),
    };
    let remote_key_package = KeyPackage::builder()
        .build(
            REQUIRED_CIPHERSUITE,
            &remote_provider,
            &remote_signer,
            remote_credential,
        )
        .unwrap();
    let (_, welcome, _) = group
        .add_members(
            provider,
            signer,
            &[remote_key_package.key_package().clone()],
        )
        .unwrap();
    group.merge_pending_commit(provider).unwrap();
    (group, welcome.to_bytes().unwrap())
}

fn group_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(REQUIRED_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build()
}

fn initial_session_state() -> MlsSessionState {
    let mut state = MlsSessionState::new(
        SESSION_ID,
        LOCAL_CERTIFICATE_HASH,
        PEER_CERTIFICATE_HASH,
        1,
        1,
    )
    .unwrap();
    let bundle_digest = [0x57; 32];
    let transcript_hash = [0x68; 32];
    state
        .mark_bootstrap_prepared_with_transcript(bundle_digest, transcript_hash)
        .unwrap();
    state
        .acknowledge_bootstrap(bundle_digest, transcript_hash)
        .unwrap();
    state
}

#[derive(Clone)]
struct TestCheckpointStore {
    state: Rc<RefCell<CheckpointStoreState>>,
}

impl TestCheckpointStore {
    fn empty() -> Self {
        Self {
            state: Rc::new(RefCell::new(CheckpointStoreState::default())),
        }
    }

    fn from_journal(journal: DurableCheckpointJournal) -> Self {
        let store = Self::empty();
        store.state.borrow_mut().value = Some(journal.encode());
        store
    }

    fn detached_copy(&self) -> Self {
        let store = Self::empty();
        store.state.borrow_mut().value = self.state.borrow().value;
        store
    }

    fn journal(&self) -> Option<DurableCheckpointJournal> {
        self.state
            .borrow()
            .value
            .map(|encoded| DurableCheckpointJournal::decode(&encoded).unwrap())
    }

    fn script_write(&self, behavior: CheckpointWriteBehavior) {
        self.state.borrow_mut().writes.push_back(behavior);
    }

    fn script_read(&self, behavior: CheckpointReadBehavior) {
        self.state.borrow_mut().reads.push_back(behavior);
    }
}

impl DurableCheckpointStore for TestCheckpointStore {
    fn read(&mut self) -> DurableCheckpointStoreRead {
        let mut state = self.state.borrow_mut();
        match state
            .reads
            .pop_front()
            .unwrap_or(CheckpointReadBehavior::Normal)
        {
            CheckpointReadBehavior::Normal => match state.value {
                Some(encoded) => DurableCheckpointStoreRead::Found(encoded),
                None => DurableCheckpointStoreRead::Missing,
            },
            CheckpointReadBehavior::Corrupt => DurableCheckpointStoreRead::Corrupt,
            CheckpointReadBehavior::Unavailable => DurableCheckpointStoreRead::Unavailable,
        }
    }

    fn compare_and_write(
        &mut self,
        expected: Option<&[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]>,
        replacement: &[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES],
    ) -> DurableCheckpointStoreWriteStatus {
        let mut state = self.state.borrow_mut();
        let behavior = state
            .writes
            .pop_front()
            .unwrap_or(CheckpointWriteBehavior::Normal);
        match behavior {
            CheckpointWriteBehavior::Conflict => DurableCheckpointStoreWriteStatus::Conflict,
            CheckpointWriteBehavior::Unavailable => DurableCheckpointStoreWriteStatus::Unavailable,
            CheckpointWriteBehavior::IndeterminateWithoutWrite => {
                DurableCheckpointStoreWriteStatus::Indeterminate
            }
            CheckpointWriteBehavior::Normal | CheckpointWriteBehavior::WriteThenIndeterminate => {
                if !checkpoint_matches(state.value.as_ref(), expected) {
                    return DurableCheckpointStoreWriteStatus::Conflict;
                }
                state.value = Some(*replacement);
                if behavior == CheckpointWriteBehavior::Normal {
                    DurableCheckpointStoreWriteStatus::Written
                } else {
                    DurableCheckpointStoreWriteStatus::Indeterminate
                }
            }
        }
    }
}

fn checkpoint_matches(
    current: Option<&[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]>,
    expected: Option<&[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]>,
) -> bool {
    current == expected
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckpointWriteBehavior {
    Normal,
    Conflict,
    Unavailable,
    WriteThenIndeterminate,
    IndeterminateWithoutWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckpointReadBehavior {
    Normal,
    Corrupt,
    Unavailable,
}

#[derive(Default)]
struct CheckpointStoreState {
    value: Option<[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]>,
    writes: VecDeque<CheckpointWriteBehavior>,
    reads: VecDeque<CheckpointReadBehavior>,
}

struct TempDatabase {
    path: PathBuf,
}

impl TempDatabase {
    fn new() -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cvt-durable-provider-{}-{id}.db",
            std::process::id()
        ));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn copy_from(source: &Self) -> Self {
        let destination = Self::new();
        fs::copy(source.path(), destination.path()).unwrap();
        destination
    }

    fn sidecar(&self, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}{suffix}", self.path.display()))
    }
}

struct BootstrapCommit {
    signer_public: Vec<u8>,
    welcome: Vec<u8>,
    welcome_id: [u8; 32],
    receipt: DurableCommitReceipt,
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = fs::remove_file(self.sidecar(suffix));
        }
    }
}
