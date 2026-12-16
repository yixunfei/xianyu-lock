use super::*;
use crate::secure_communication::crypto::compute_key_package_ref;
use crate::secure_communication::identity::provision_fixed_first_device;
use crate::secure_communication::mls_boundary::{
    MlsBootstrapJoinOutput, MlsBootstrapOutput, MlsProvider,
};
use crate::secure_communication::store::OutboxStatus;

#[derive(Clone, Debug, Default)]
struct FakeProvider {
    key: u8,
    epoch: u64,
    pending_commit: Option<MlsHandshakeMessage>,
    fail_bootstrap: bool,
    fail_join: bool,
    fail_encrypt: bool,
    fail_decrypt: bool,
    replay_decrypt: bool,
    fail_prepare: bool,
    fail_process: bool,
    fail_merge: bool,
    fail_export: bool,
    wrong_export_length: bool,
    process_calls: usize,
}

impl FakeProvider {
    fn with_key(key: u8) -> Self {
        Self {
            key,
            ..Self::default()
        }
    }

    fn transcript(&self, bytes: &[u8]) -> [u8; 32] {
        sha256(bytes)
    }
}

impl MlsProvider for FakeProvider {
    type Error = SecureCommunicationError;

    fn is_replay_error(error: &Self::Error) -> bool {
        matches!(error, SecureCommunicationError::ReplayDetected)
    }

    fn encrypt_application(&mut self, plaintext: &[u8]) -> Result<MlsWireMessage, Self::Error> {
        if self.fail_encrypt {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        let ciphertext: Vec<u8> = plaintext.iter().map(|byte| *byte ^ self.key).collect();
        MlsWireMessage::new(&ciphertext)
    }

    fn decrypt_application(
        &mut self,
        message: &MlsWireMessage,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        if self.fail_decrypt {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        if self.replay_decrypt {
            return Err(SecureCommunicationError::ReplayDetected);
        }
        Ok(zeroize::Zeroizing::new(
            message
                .as_bytes()
                .iter()
                .map(|byte| *byte ^ self.key)
                .collect(),
        ))
    }
}

impl MlsSessionProvider for FakeProvider {
    fn create_two_member_bootstrap(
        &mut self,
        _local: &MlsCredentialBinding,
        _peer_key_package: &[u8],
    ) -> SecureResult<MlsBootstrapOutput> {
        if self.fail_bootstrap {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        MlsBootstrapOutput::new(
            MlsHandshakeMessage::new(&[0xa1, self.key])?,
            self.epoch,
            [0x11; 32],
        )
    }

    fn join_two_member_bootstrap(
        &mut self,
        _local: &MlsCredentialBinding,
        _welcome: &MlsHandshakeMessage,
    ) -> SecureResult<MlsBootstrapJoinOutput> {
        if self.fail_join {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        MlsBootstrapJoinOutput::new(self.epoch, [0x11; 32])
    }

    fn prepare_self_update(&mut self) -> SecureResult<MlsHandshakeMessage> {
        if self.fail_prepare {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        let commit = MlsHandshakeMessage::new(&[0xd0, self.epoch as u8])?;
        self.pending_commit = Some(commit.clone());
        Ok(commit)
    }

    fn process_remote_commit(
        &mut self,
        commit: &MlsHandshakeMessage,
    ) -> SecureResult<MlsCommitOutput> {
        self.process_calls += 1;
        if self.fail_process {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        self.epoch = next_epoch;
        MlsCommitOutput::new(next_epoch, self.transcript(commit.as_bytes()))
    }

    fn merge_local_commit(&mut self) -> SecureResult<MlsCommitOutput> {
        if self.fail_merge {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        let commit = self
            .pending_commit
            .take()
            .ok_or(SecureCommunicationError::CryptoFailure)?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        self.epoch = next_epoch;
        MlsCommitOutput::new(next_epoch, self.transcript(commit.as_bytes()))
    }

    fn export_epoch_secret(
        &mut self,
        _label: &[u8],
        _context: &[u8],
        length: usize,
    ) -> SecureResult<zeroize::Zeroizing<Vec<u8>>> {
        if self.fail_export {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        let output_length = if self.wrong_export_length {
            length.saturating_sub(1)
        } else {
            length
        };
        Ok(zeroize::Zeroizing::new(vec![self.key; output_length]))
    }
}

fn local_credential() -> MlsCredentialBinding {
    let (_, _, device) =
        provision_fixed_first_device([81; 32], [82; 32], [83; 32], [84; 16], 1, 100).unwrap();
    MlsCredentialBinding::from_local_certificate(
        device.certificate(),
        &device.mls_leaf_public_key(),
        10,
    )
    .unwrap()
}

fn active_orchestrator_with_hashes(
    key: u8,
    local: [u8; 32],
    peer: [u8; 32],
) -> MlsTwoMemberOrchestrator<FakeProvider> {
    let mut state = MlsSessionState::new([1; 16], local, peer, 0, 10).unwrap();
    let digest = sha256(b"bootstrap");
    state
        .mark_bootstrap_prepared_with_transcript(digest, [7; 32])
        .unwrap();
    state.acknowledge_bootstrap(digest, [7; 32]).unwrap();
    MlsTwoMemberOrchestrator::new(FakeProvider::with_key(key), state)
}

fn active_orchestrator(key: u8) -> MlsTwoMemberOrchestrator<FakeProvider> {
    let (local, peer) = hashes();
    active_orchestrator_with_hashes(key, local, peer)
}

fn hashes() -> ([u8; 32], [u8; 32]) {
    (sha256(b"local-certificate"), sha256(b"peer-certificate"))
}

fn handshake(byte: u8) -> MlsHandshakeMessage {
    MlsHandshakeMessage::new(&[byte; 8]).unwrap()
}

fn active_state() -> MlsSessionState {
    let (local, peer) = hashes();
    let mut state = MlsSessionState::new([1; 16], local, peer, 0, 10).unwrap();
    let digest = sha256(b"bootstrap");
    state
        .mark_bootstrap_prepared_with_transcript(digest, [7; 32])
        .unwrap();
    state.acknowledge_bootstrap(digest, [7; 32]).unwrap();
    state
}

#[test]
fn bootstrap_bundle_has_stable_canonical_encoding() {
    let bundle = BootstrapBundleV1::new(
        [1; 16],
        [2; 32],
        handshake(3),
        Some(MlsWireMessage::new(b"first").unwrap()),
    )
    .unwrap();
    let encoded = bundle.encode().unwrap();
    assert_eq!(BootstrapBundleV1::decode(&encoded).unwrap(), bundle);
    assert_eq!(bundle.digest().unwrap(), sha256(&encoded));
    let mut trailing = encoded;
    trailing.push(0);
    assert_eq!(
        BootstrapBundleV1::decode(&trailing),
        Err(SecureCommunicationError::NonCanonical)
    );
}

#[test]
fn bundle_and_active_snapshot_match_frozen_kat_bytes() {
    let bundle = BootstrapBundleV1::new(
        [1; 16],
        [2; 32],
        handshake(3),
        Some(MlsWireMessage::new(b"first").unwrap()),
    )
    .unwrap();
    let bundle_bytes = bundle.encode().unwrap();
    assert_eq!(
        bundle_bytes,
        hex_literal::hex!(
            "000101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020200000008030303030303030301000000056669727374"
        )
    );
    assert_eq!(
        bundle.digest().unwrap(),
        hex_literal::hex!("d401a46b8369035c96409ab1ea887ec8c14f728d9f1a0e45383dcce4151e3680")
    );

    let snapshot = active_state().snapshot();
    let snapshot_bytes = snapshot.encode().unwrap();
    assert_eq!(
        snapshot_bytes,
        hex_literal::hex!(
            "0001010101010101010101010101010101010000000000000000c802166a63b41bd294927f901c46a8abbebf8fab203b49ed2edfa90389bc76cf1d8b110d83036425e41b591c9c9fee6fce18abfc0fdced83371528344a45b046070707070707070707070707070707070707070707070707070707070707070700000000000000000000000a0300000000"
        )
    );
    assert_eq!(
        sha256(&snapshot_bytes),
        hex_literal::hex!("87f38f7d465674c6b09b7da6496635667ce4a0b60c1b3d5746a30341c0d9b435")
    );
}

#[test]
fn fully_populated_commit_ack_snapshot_fits_the_fixed_bound() {
    let snapshot = MlsSessionSnapshot {
        conversation_generation: [0x11; 16],
        epoch: 3,
        local_certificate_hash: [0x21; 32],
        peer_certificate_hash: [0x22; 32],
        transcript_hash: [0x31; 32],
        application_count: 0,
        last_update_slot: 12,
        phase: MlsSessionPhase::CommitAwaitingAck,
        bootstrap_digest: None,
        bootstrap_ack_ciphertext_digest: Some([0x41; 32]),
        pending_commit: Some(PendingCommit {
            owner: PendingCommitOwner::Peer,
            base_epoch: 2,
            digest: [0x51; 32],
            ack_ciphertext_digest: Some([0x61; 32]),
        }),
        last_commit_digest: Some([0x71; 32]),
    };

    let encoded = snapshot.encode().unwrap();
    assert_eq!(encoded.len(), 277);
    assert!(encoded.len() <= MAX_SESSION_SNAPSHOT_BYTES);
    assert_eq!(MlsSessionSnapshot::decode(&encoded).unwrap(), snapshot);
}

#[test]
fn bootstrap_prepare_consumes_once_and_preserves_exact_retry_bytes() {
    let (_, _, device) =
        provision_fixed_first_device([11; 32], [12; 32], [13; 32], [14; 16], 1, 100).unwrap();
    let key_package = b"opaque-key-package";
    let key_package_ref = compute_key_package_ref(key_package).unwrap();
    let invitation =
        PairingInvitationV1::create(&device, key_package_ref, key_package, 10, 50, 0, b"offer")
            .unwrap();
    let anchor = RootTrustAnchor::new(device.root_public_key()).unwrap();
    let admission = ValidatedInvitation::admit(&invitation, 20, &anchor, None).unwrap();
    let bundle = BootstrapBundleV1::new(
        admission.invitation_id(),
        key_package_ref,
        handshake(21),
        None,
    )
    .unwrap();
    let object_id = [23; 16];
    let mut store = MemoryDeliveryStore::with_default_limits();
    store.register_key_package(key_package_ref).unwrap();
    let transaction =
        BootstrapTransaction::prepare(&mut store, admission, bundle, object_id, 20, 40).unwrap();
    let retry = store.outbox_bytes(&object_id).unwrap();
    assert_eq!(transaction.phase(), BootstrapPhase::Prepared);
    assert_eq!(sha256(&retry), transaction.capsule_digest());
    assert!(store.key_package_is_consumed(&key_package_ref).unwrap());
    let admission_again = ValidatedInvitation::admit(&invitation, 20, &anchor, None).unwrap();
    assert!(matches!(
        BootstrapTransaction::prepare(
            &mut store,
            admission_again,
            BootstrapBundleV1::new(
                invitation.invitation_id(),
                key_package_ref,
                handshake(21),
                None,
            )
            .unwrap(),
            [24; 16],
            20,
            40,
        ),
        Err(SecureCommunicationError::AlreadyConsumed)
    ));
}

#[test]
fn bootstrap_receipt_lifecycle_is_monotonic_and_exact() {
    let (_, _, device) =
        provision_fixed_first_device([31; 32], [32; 32], [33; 32], [34; 16], 1, 100).unwrap();
    let package = b"package";
    let package_ref = compute_key_package_ref(package).unwrap();
    let invitation =
        PairingInvitationV1::create(&device, package_ref, package, 1, 90, 0, b"offer").unwrap();
    let anchor = RootTrustAnchor::new(device.root_public_key()).unwrap();
    let admission = ValidatedInvitation::admit(&invitation, 2, &anchor, None).unwrap();
    let object_id = [35; 16];
    let bundle =
        BootstrapBundleV1::new(admission.invitation_id(), package_ref, handshake(36), None)
            .unwrap();
    let mut store = MemoryDeliveryStore::with_default_limits();
    store.register_key_package(package_ref).unwrap();
    let mut tx =
        BootstrapTransaction::prepare(&mut store, admission, bundle, object_id, 2, 80).unwrap();
    let receipt = OutboxReceipt::new(object_id, tx.capsule_digest()).unwrap();
    assert_eq!(
        tx.mark_peer_accepted(receipt),
        Err(SecureCommunicationError::Conflict)
    );
    tx.mark_transport_accepted(receipt).unwrap();
    tx.mark_transport_accepted(receipt).unwrap();
    tx.mark_peer_accepted(receipt).unwrap();
    tx.commit().unwrap();
    assert_eq!(tx.phase(), BootstrapPhase::Committed);
    assert_eq!(
        tx.abort_queued(&mut store),
        Err(SecureCommunicationError::Conflict)
    );
}

#[test]
fn session_model_enforces_coordinator_ack_barrier_and_fork_freeze() {
    let mut state = active_state();
    assert!(!state.update_due(10));
    for _ in 0..100 {
        state.note_application_message().unwrap();
    }
    assert!(state.update_due(10));
    if !state.local_is_coordinator() {
        let (local, peer) = hashes();
        state = MlsSessionState::new([1; 16], peer, local, 0, 10).unwrap();
        let digest = sha256(b"bootstrap");
        state
            .mark_bootstrap_prepared_with_transcript(digest, [7; 32])
            .unwrap();
        state.acknowledge_bootstrap(digest, [7; 32]).unwrap();
    }
    let ticket = state.prepare_local_commit(handshake(41)).unwrap();
    let commit_digest = ticket.digest();
    assert!(matches!(
        state.prepare_local_commit(handshake(42)),
        Err(SecureCommunicationError::Conflict)
    ));
    assert_eq!(
        state.merge_local_commit_after_enqueue(
            &ticket,
            MlsCommitOutput::new(2, [43; 32]).unwrap(),
            11,
        ),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(state.phase(), MlsSessionPhase::CommitPending);
    state
        .merge_local_commit_after_enqueue(&ticket, MlsCommitOutput::new(1, [44; 32]).unwrap(), 11)
        .unwrap();
    assert_eq!(state.phase(), MlsSessionPhase::CommitAwaitingAck);
    assert_eq!(
        state.note_application_message(),
        Err(SecureCommunicationError::Conflict)
    );
    state
        .accept_commit_ack(&CommitAckV1 {
            epoch: 1,
            commit_digest,
            transcript_hash: [44; 32],
        })
        .unwrap();
    assert_eq!(state.phase(), MlsSessionPhase::Active);
}

#[test]
fn remote_commit_duplicate_is_idempotent_and_conflicting_branch_freezes() {
    let (first, second) = hashes();
    let (local, peer) =
        if MlsSessionState::coordinator_for_epoch(0, &first, &second) == Ok(MlsMemberRole::Local) {
            (second, first)
        } else {
            (first, second)
        };
    let mut state = MlsSessionState::new([51; 16], local, peer, 0, 1).unwrap();
    let bootstrap = sha256(b"bootstrap");
    state
        .mark_bootstrap_prepared_with_transcript(bootstrap, [52; 32])
        .unwrap();
    state.acknowledge_bootstrap(bootstrap, [52; 32]).unwrap();
    let commit = handshake(53);
    let output = MlsCommitOutput::new(1, [54; 32]).unwrap();
    assert_eq!(
        state.accept_remote_commit(&commit, output).unwrap(),
        MlsCommitDisposition::Applied
    );
    assert_eq!(
        state.accept_remote_commit(&commit, output).unwrap(),
        MlsCommitDisposition::Duplicate
    );
    assert_eq!(
        state.accept_remote_commit(&handshake(55), output),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(state.phase(), MlsSessionPhase::Frozen);
}

#[test]
fn snapshot_round_trip_rejects_rollback_and_transcript_fork() {
    let mut state = active_state();
    let snapshot = state.snapshot();
    let encoded = snapshot.encode().unwrap();
    assert_eq!(MlsSessionSnapshot::decode(&encoded).unwrap(), snapshot);
    let mut rollback = snapshot.clone();
    rollback.epoch = 0;
    assert_eq!(state.reconcile_snapshot(&rollback), Ok(()));
    let mut fork = snapshot;
    fork.transcript_hash = [99; 32];
    assert_eq!(
        state.reconcile_snapshot(&fork),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(state.phase(), MlsSessionPhase::Frozen);
}

#[test]
fn bootstrap_transcript_is_immutable_while_waiting_for_ack() {
    let mut state = MlsSessionState::new([131; 16], [132; 32], [133; 32], 0, 1).unwrap();
    let bundle = sha256(b"bundle-transcript");
    state
        .mark_bootstrap_prepared_with_transcript(bundle, [134; 32])
        .unwrap();
    assert_eq!(
        state.acknowledge_bootstrap(bundle, [135; 32]),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(state.phase(), MlsSessionPhase::BootstrapAwaitingAck);
    state.acknowledge_bootstrap(bundle, [134; 32]).unwrap();
    assert_eq!(state.phase(), MlsSessionPhase::Active);
    assert_eq!(
        state.acknowledge_bootstrap(bundle, [134; 32]),
        Err(SecureCommunicationError::Conflict)
    );
}

#[test]
fn malformed_durable_snapshot_freezes_the_live_session() {
    let mut state = active_state();
    let mut malformed = state.snapshot();
    malformed.transcript_hash = [0; 32];
    assert_eq!(
        state.reconcile_snapshot(&malformed),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(state.phase(), MlsSessionPhase::Frozen);
}

#[test]
fn orchestrator_bootstrap_binds_provider_transcript_and_join_output() {
    let credential = local_credential();
    let mut initiator = MlsTwoMemberOrchestrator::new(
        FakeProvider::with_key(61),
        MlsSessionState::new([61; 16], [62; 32], [63; 32], 0, 10).unwrap(),
    );
    let bundle = initiator
        .prepare_bootstrap(&credential, b"peer-key-package", [64; 16], [65; 32])
        .unwrap();
    assert_eq!(
        initiator.state().bootstrap_transcript_hash(),
        Some([0x11; 32])
    );
    initiator
        .acknowledge_bootstrap(bundle.digest().unwrap(), [0x11; 32])
        .unwrap();
    assert_eq!(initiator.state().phase(), MlsSessionPhase::Active);

    let mut recipient = MlsTwoMemberOrchestrator::new(
        FakeProvider::with_key(62),
        MlsSessionState::new([61; 16], [63; 32], [62; 32], 0, 10).unwrap(),
    );
    recipient.join_bootstrap(&credential, &bundle).unwrap();
    recipient
        .acknowledge_bootstrap(bundle.digest().unwrap(), [0x11; 32])
        .unwrap();
    assert_eq!(recipient.state().phase(), MlsSessionPhase::Active);
}

#[test]
fn orchestrator_provider_failures_and_invalid_outputs_freeze() {
    let credential = local_credential();
    let state = MlsSessionState::new([71; 16], [72; 32], [73; 32], 0, 1).unwrap();
    let mut failing = MlsTwoMemberOrchestrator::new(
        FakeProvider {
            fail_bootstrap: true,
            ..FakeProvider::with_key(74)
        },
        state,
    );
    assert_eq!(
        failing.prepare_bootstrap(&credential, b"kp", [75; 16], [76; 32]),
        Err(SecureCommunicationError::CryptoFailure)
    );
    assert_eq!(failing.state().phase(), MlsSessionPhase::Frozen);

    let mut wrong_epoch = MlsTwoMemberOrchestrator::new(
        FakeProvider {
            epoch: 1,
            ..FakeProvider::with_key(77)
        },
        MlsSessionState::new([78; 16], [79; 32], [80; 32], 0, 1).unwrap(),
    );
    assert_eq!(
        wrong_epoch.prepare_bootstrap(&credential, b"kp", [81; 16], [82; 32]),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(wrong_epoch.state().phase(), MlsSessionPhase::Frozen);
}

#[test]
fn orchestrator_replay_detection_keeps_the_active_session_usable() {
    let mut receiver = active_orchestrator(90);
    receiver.provider_mut().replay_decrypt = true;
    let wire = MlsWireMessage::new(&[1]).unwrap();

    assert_eq!(
        receiver.receive_application(&wire),
        Err(SecureCommunicationError::ReplayDetected)
    );
    assert_eq!(receiver.state().phase(), MlsSessionPhase::Active);
}

#[test]
fn orchestrator_application_and_commit_paths_are_provider_ordered() {
    let (first, second) = hashes();
    let (sender_hash, receiver_hash) =
        if MlsSessionState::coordinator_for_epoch(0, &first, &second) == Ok(MlsMemberRole::Local) {
            (first, second)
        } else {
            (second, first)
        };
    let mut sender = active_orchestrator_with_hashes(91, sender_hash, receiver_hash);
    let mut receiver = active_orchestrator_with_hashes(91, receiver_hash, sender_hash);
    let wire = sender.send_application(b"secret").unwrap();
    assert!(sender.provider_mut().pending_commit.is_none());
    assert_eq!(&*receiver.receive_application(&wire).unwrap(), b"secret");

    let ticket = sender.prepare_update().unwrap();
    let retry_ticket = sender.prepare_update().unwrap();
    assert_eq!(retry_ticket.digest(), ticket.digest());
    assert_eq!(
        retry_ticket.bytes().as_bytes(),
        ticket.bytes().as_bytes(),
        "retry must return the exact Commit bytes"
    );
    let commit = MlsHandshakeMessage::new(ticket.bytes().as_bytes()).unwrap();
    assert_eq!(sender.state().phase(), MlsSessionPhase::CommitPending);
    let mut wrong_digest = ticket.digest();
    wrong_digest[0] ^= 1;
    assert_eq!(
        sender.confirm_local_commit_enqueued(wrong_digest, 20),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(sender.state().phase(), MlsSessionPhase::CommitPending);
    assert_eq!(sender.provider_mut().epoch, 0);
    sender
        .confirm_local_commit_enqueued(ticket.digest(), 20)
        .unwrap();
    assert_eq!(sender.state().epoch(), 1);
    assert_eq!(sender.state().phase(), MlsSessionPhase::CommitAwaitingAck);
    assert_eq!(
        sender.send_application(b"blocked"),
        Err(SecureCommunicationError::Conflict)
    );

    assert_eq!(
        receiver.process_remote_commit(&commit).unwrap(),
        MlsCommitDisposition::Applied
    );
    let ack_ticket = receiver.prepare_commit_ack().unwrap();
    let retry_ticket = receiver.prepare_commit_ack().unwrap();
    assert_eq!(
        retry_ticket.wire().as_bytes(),
        ack_ticket.wire().as_bytes(),
        "retry must return the exact ciphertext"
    );
    assert_eq!(retry_ticket.wire_digest(), ack_ticket.wire_digest());
    assert_eq!(
        receiver.send_application(b"blocked"),
        Err(SecureCommunicationError::Conflict)
    );
    receiver
        .confirm_commit_ack_enqueued(&ack_ticket, 21)
        .unwrap();
    assert_eq!(receiver.state().phase(), MlsSessionPhase::Active);

    sender.receive_commit_ack(ack_ticket.wire()).unwrap();
    assert_eq!(sender.state().phase(), MlsSessionPhase::Active);
    assert_eq!(
        &*receiver
            .receive_application(&sender.send_application(b"next").unwrap())
            .unwrap(),
        b"next"
    );
}

#[test]
fn duplicate_remote_commit_is_filtered_before_provider_processing() {
    let (first, second) = hashes();
    let (local, peer) =
        if MlsSessionState::coordinator_for_epoch(0, &first, &second) == Ok(MlsMemberRole::Local) {
            (second, first)
        } else {
            (first, second)
        };
    let mut receiver = MlsTwoMemberOrchestrator::new(FakeProvider::with_key(101), {
        let mut state = MlsSessionState::new([102; 16], local, peer, 0, 1).unwrap();
        let digest = sha256(b"bootstrap");
        state
            .mark_bootstrap_prepared_with_transcript(digest, [103; 32])
            .unwrap();
        state.acknowledge_bootstrap(digest, [103; 32]).unwrap();
        state
    });
    let commit = handshake(104);
    assert_eq!(
        receiver.process_remote_commit(&commit).unwrap(),
        MlsCommitDisposition::Applied
    );
    assert_eq!(receiver.provider_mut().process_calls, 1);
    assert_eq!(
        receiver.process_remote_commit(&commit).unwrap(),
        MlsCommitDisposition::Duplicate
    );
    assert_eq!(receiver.provider_mut().process_calls, 1);
    let ack_ticket = receiver.prepare_commit_ack().unwrap();
    receiver
        .confirm_commit_ack_enqueued(&ack_ticket, 2)
        .unwrap();
    assert!(receiver.state().local_is_coordinator());
    assert_eq!(
        receiver.process_remote_commit(&commit).unwrap(),
        MlsCommitDisposition::Duplicate
    );
    assert_eq!(receiver.provider_mut().process_calls, 1);
}

#[test]
fn exporter_output_is_bounded_and_must_match_requested_length() {
    let mut orchestrator = active_orchestrator(111);
    assert_eq!(
        orchestrator.export_epoch_secret(&[], b"ctx", 32),
        Err(SecureCommunicationError::InvalidLength)
    );
    assert_eq!(
        orchestrator.export_epoch_secret(b"label", b"ctx", 0),
        Err(SecureCommunicationError::InvalidLength)
    );
    orchestrator.provider_mut().wrong_export_length = true;
    assert_eq!(
        orchestrator.export_epoch_secret(b"label", b"ctx", 32),
        Err(SecureCommunicationError::InvalidLength)
    );
    assert_eq!(orchestrator.state().phase(), MlsSessionPhase::Frozen);
}

#[test]
fn bootstrap_store_lifecycle_uses_the_exact_transaction_receipt() {
    let (_, _, device) =
        provision_fixed_first_device([121; 32], [122; 32], [123; 32], [124; 16], 1, 100).unwrap();
    let package = b"transaction-key-package";
    let package_ref = compute_key_package_ref(package).unwrap();
    let invitation =
        PairingInvitationV1::create(&device, package_ref, package, 10, 50, 0, b"offer").unwrap();
    let anchor = RootTrustAnchor::new(device.root_public_key()).unwrap();
    let admission = ValidatedInvitation::admit(&invitation, 20, &anchor, None).unwrap();
    let bundle =
        BootstrapBundleV1::new(admission.invitation_id(), package_ref, handshake(125), None)
            .unwrap();
    let mut store = MemoryDeliveryStore::with_default_limits();
    store.register_key_package(package_ref).unwrap();
    let mut tx =
        BootstrapTransaction::prepare(&mut store, admission, bundle, [127; 16], 20, 40).unwrap();
    let receipt = tx.receipt().unwrap();
    tx.accept_transport(&mut store, receipt).unwrap();
    assert_eq!(
        store.outbox_status(&receipt.object_id()).unwrap(),
        OutboxStatus::TransportAccepted
    );
    assert_eq!(
        tx.commit_with_store(&store, receipt),
        Err(SecureCommunicationError::Conflict)
    );
    tx.acknowledge_peer(&mut store, receipt).unwrap();
    tx.commit_with_store(&store, receipt).unwrap();
    assert_eq!(tx.phase(), BootstrapPhase::Committed);
    assert!(store.is_acknowledged(receipt).unwrap());
    assert_eq!(store.acknowledge_idempotent(receipt), Ok(()));
}

#[test]
fn bootstrap_transaction_cannot_touch_a_reused_object_id() {
    let (_, _, device) =
        provision_fixed_first_device([141; 32], [142; 32], [143; 32], [144; 16], 1, 100).unwrap();
    let package = b"reused-object-package";
    let package_ref = compute_key_package_ref(package).unwrap();
    let invitation =
        PairingInvitationV1::create(&device, package_ref, package, 1, 90, 0, b"offer").unwrap();
    let anchor = RootTrustAnchor::new(device.root_public_key()).unwrap();
    let admission = ValidatedInvitation::admit(&invitation, 2, &anchor, None).unwrap();
    let object_id = [145; 16];
    let bundle =
        BootstrapBundleV1::new(admission.invitation_id(), package_ref, handshake(146), None)
            .unwrap();
    let mut store = MemoryDeliveryStore::with_default_limits();
    store.register_key_package(package_ref).unwrap();
    let mut transaction =
        BootstrapTransaction::prepare(&mut store, admission, bundle, object_id, 2, 80).unwrap();
    let original_receipt = transaction.receipt().unwrap();
    store.discard_queued(&object_id).unwrap();

    let mut replacement_sender = crate::secure_communication::DeliveryChain::for_sending(
        [148; 32], [149; 16], [150; 32], [151; 32],
    )
    .unwrap();
    let replacement = replacement_sender
        .seal(ObjectKind::Invitation, object_id, 3, 90, b"replacement")
        .unwrap();
    let replacement_receipt = OutboxReceipt::from_capsule(&replacement).unwrap();
    store.enqueue_exact(object_id, &replacement).unwrap();
    store.mark_transport_accepted(replacement_receipt).unwrap();

    assert_eq!(
        transaction.accept_transport(&mut store, original_receipt),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(
        transaction.abort_queued(&mut store),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(
        store.outbox_status(&object_id).unwrap(),
        OutboxStatus::TransportAccepted
    );
}
