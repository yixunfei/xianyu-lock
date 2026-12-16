use super::*;
use sha2::{Digest, Sha256};

fn recover(pair: &NativePair, id: [u8; 16], kind: u32, digest: [u8; 32]) -> TakenJob {
    recover_as(pair, true, id, kind, digest)
}

fn recover_as(
    pair: &NativePair,
    recipient: bool,
    id: [u8; 16],
    kind: u32,
    digest: [u8; 32],
) -> TakenJob {
    let mut input = kind.to_be_bytes().to_vec();
    input.extend_from_slice(&digest);
    let mut request = spec(pair, recipient, OP_INBOX_RESULT_READ, id);
    request.input = Some(&input);
    run(request)
}

#[test]
fn inbox_exact_recovery_checks_input_and_keeps_unrelated_workflow() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("inbox-exact", [0xb1; 16]);
    let first = send(&pair, [51; 16], b"first protected input");
    let digest: [u8; 32] = Sha256::digest(&first.output).into();
    let mut incoming = spec(&pair, true, OP_APPLICATION_RECEIVE, [52; 16]);
    incoming.input = Some(&first.output);
    let handle = start_job(incoming);
    assert_eq!(wait_for_terminal(handle).status, STATUS_SUCCEEDED);
    destroy_successful_job(handle);
    for (kind, hash, error) in [
        (OP_APPLICATION_RECEIVE, [1; 32], NativeError::Conflict),
        (OP_COMMIT_RECEIVE, digest, NativeError::Conflict),
    ] {
        let result = recover(&pair, [52; 16], kind, hash);
        assert_eq!(result.code, error.code());
        assert_eq!(result.result.protected_message_handle, 0);
        assert!(result.output.is_empty());
    }
    let restored = recover(&pair, [52; 16], OP_APPLICATION_RECEIVE, digest);
    assert_eq!(restored.code, 0);
    protected_secret::with_credential_bytes(restored.result.protected_message_handle, |bytes| {
        assert_eq!(bytes, b"first protected input");
        Ok(())
    })
    .unwrap();
    protected_secret::destroy(restored.result.protected_message_handle).unwrap();
    // A later receive remains uncertain at workflow publication. Its committed
    // result is the successor that acknowledges the first, so [52] is retired.
    let second = send(&pair, [53; 16], b"second protected input");
    script_writes(&[0, 0, 0, TEST_WRITE_UNAVAILABLE]);
    let mut incoming = spec(&pair, true, OP_APPLICATION_RECEIVE, [54; 16]);
    incoming.input = Some(&second.output);
    assert_eq!(run(incoming).code, NativeError::RecoveryRequired.code());
    recovery_tests::reopen_admission(&mut pair.recipient);
    let before = workflow_tests::catalog(&pair.recipient);
    assert_eq!(before.command_id, [54; 16]);
    assert_eq!(before.completed, 0);
    let retired = recover(&pair, [52; 16], OP_APPLICATION_RECEIVE, digest);
    assert_eq!(retired.code, NativeError::NotFound.code());
    assert!(retired.output.is_empty());
    let wrong = recover(&pair, [54; 16], OP_APPLICATION_RECEIVE, [1; 32]);
    assert_eq!(wrong.code, NativeError::Conflict.code());
    let second_digest: [u8; 32] = Sha256::digest(&second.output).into();
    let restored = recover(&pair, [54; 16], OP_APPLICATION_RECEIVE, second_digest);
    assert_eq!(restored.code, 0);
    protected_secret::destroy(restored.result.protected_message_handle).unwrap();
    assert_eq!(workflow_tests::catalog(&pair.recipient).completed, 1);
}

#[test]
fn inbox_missing_result_keeps_precommit_intent_and_never_reexecutes() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("inbox-missing", [0xb2; 16]);
    let sent = send(&pair, [56; 16], b"not committed");
    script_writes(&[0, TEST_WRITE_UNAVAILABLE, TEST_WRITE_UNAVAILABLE]);
    let mut incoming = spec(&pair, true, OP_APPLICATION_RECEIVE, [57; 16]);
    incoming.input = Some(&sent.output);
    assert_ne!(run(incoming).code, 0);
    recovery_tests::reopen_admission(&mut pair.recipient);
    let before = workflow_tests::catalog(&pair.recipient);
    assert_eq!(before.completed, 0);
    assert_eq!(before.aborted, 0);
    for _ in 0..2 {
        let result = recover(
            &pair,
            [57; 16],
            OP_APPLICATION_RECEIVE,
            Sha256::digest(&sent.output).into(),
        );
        assert_eq!(result.code, NativeError::NotFound.code());
    }
    let after = workflow_tests::catalog(&pair.recipient);
    assert_eq!(after.command_id, before.command_id);
    assert_eq!(after.completed, 0);
    assert_eq!(after.aborted, 0);
}

#[test]
fn inbox_commit_recovery_returns_original_ack_and_origin() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("inbox-ack", [0xb3; 16]);
    let commit = run(spec(&pair, false, OP_COMMIT_PREPARE, [58; 16]));
    let mut incoming = spec(&pair, true, OP_COMMIT_RECEIVE, [59; 16]);
    incoming.input = Some(&commit.output);
    let ack = run(incoming);
    assert_eq!(ack.code, 0);
    let restored = recover(
        &pair,
        [59; 16],
        OP_COMMIT_RECEIVE,
        Sha256::digest(&commit.output).into(),
    );
    assert_eq!(restored.code, 0);
    assert_eq!(restored.output, ack.output);
    assert_eq!(restored.origin, ack.origin);
    assert_eq!(restored.result.receipt, ack.result.receipt);
    let mut accepted = spec(&pair, false, OP_COMMIT_ACK, [60; 16]);
    accepted.input = Some(&ack.output);
    assert_eq!(run(accepted).code, 0);
    let restored = recover_as(
        &pair,
        false,
        [60; 16],
        OP_COMMIT_ACK,
        Sha256::digest(&ack.output).into(),
    );
    assert_eq!(restored.code, 0);
    assert!(restored.output.is_empty());
    assert_eq!(restored.result.protected_message_handle, 0);
}

#[test]
fn inbox_bootstrap_and_ack_recover_exact_original_inputs() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("inbox-bootstrap", [0xb4; 16]);
    let sequence = 0u64.to_be_bytes();
    let mut outbox = spec(&pair, false, OP_OUTBOX_READ, [0; 16]);
    outbox.input = Some(&sequence);
    let bootstrap = run(outbox);
    assert_eq!(bootstrap.code, 0);
    let recipient = workflow_tests::catalog(&pair.recipient);
    let ack = recover(
        &pair,
        recipient.command_id,
        OP_RECIPIENT_JOIN,
        Sha256::digest(&bootstrap.output).into(),
    );
    assert_eq!(ack.code, 0);
    assert!(!ack.output.is_empty());
    assert!(ack.origin.is_some());
    let initiator = workflow_tests::catalog(&pair.initiator);
    let accepted = recover_as(
        &pair,
        false,
        initiator.command_id,
        OP_INITIATOR_BOOTSTRAP_ACK,
        Sha256::digest(&ack.output).into(),
    );
    assert_eq!(accepted.code, 0);
    assert!(accepted.output.is_empty());
    assert_eq!(accepted.result.protected_message_handle, 0);
}
