use super::*;
mod history_tests;
mod inbox_tests;
mod origin_tests;
mod workflow_tests;

#[test]
fn stable_send_id_recovers_exact_ciphertext_and_rejects_changed_input() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("command-send", [0xc1; 16]);
    let first = send(&pair, [1; 16], b"exact command payload");
    assert_eq!(first.code, 0);
    let original_origin = first.origin.unwrap();
    recovery_tests::reopen_admission(&mut pair.initiator);
    let repeated = send(&pair, [1; 16], b"exact command payload");
    assert_eq!(repeated.output, first.output);
    assert_eq!(repeated.origin, Some(original_origin));
    assert_eq!(repeated.result.receipt, first.result.receipt);
    let recovered = read(&pair, false, [1; 16], OP_APPLICATION_SEND);
    assert_eq!(recovered.output, first.output);
    assert_eq!(recovered.origin, Some(original_origin));
    assert_eq!(recovered.result.receipt, first.result.receipt);
    assert_eq!(
        send(&pair, [1; 16], b"different payload").code,
        NativeError::Conflict.code()
    );
    assert_eq!(
        read(&pair, false, [1; 16], OP_COMMIT_ACK).code,
        NativeError::Conflict.code()
    );
    assert_eq!(
        read(&pair, false, [2; 16], OP_APPLICATION_SEND).code,
        NativeError::NotFound.code()
    );
    assert_eq!(
        read(&pair, false, [1; 16], OP_APPLICATION_SEND)
            .result
            .receipt,
        first.result.receipt
    );
}

#[test]
fn lost_receive_result_restores_only_a_protected_handle_after_identity_reopen() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("command-receive", [0xc2; 16]);
    let sent = send(&pair, [3; 16], b"protected recovered message");
    let mut receive = spec(&pair, true, OP_APPLICATION_RECEIVE, [4; 16]);
    receive.input = Some(&sent.output);
    let handle = start_job(receive);
    assert_eq!(wait_for_terminal(handle).status, STATUS_SUCCEEDED);
    destroy_successful_job(handle);
    recovery_tests::reopen_admission(&mut pair.recipient);
    let recovered = read(&pair, true, [4; 16], OP_APPLICATION_RECEIVE);
    assert_eq!(recovered.code, 0);
    assert!(recovered.output.is_empty());
    assert!(recovered.origin.is_none());
    let protected = recovered.result.protected_message_handle;
    assert_ne!(protected, 0);
    protected_secret::with_credential_bytes(protected, |bytes| {
        assert_eq!(bytes, b"protected recovered message");
        Ok(())
    })
    .unwrap();
    protected_secret::destroy(protected).unwrap();
    let mut duplicate = spec(&pair, true, OP_APPLICATION_RECEIVE, [4; 16]);
    duplicate.input = Some(&sent.output);
    let repeated = run(duplicate);
    assert_eq!(repeated.code, 0);
    assert_eq!(repeated.result.receipt, recovered.result.receipt);
    protected_secret::destroy(repeated.result.protected_message_handle).unwrap();
    let mut replay = spec(&pair, true, OP_APPLICATION_RECEIVE, [5; 16]);
    replay.input = Some(&sent.output);
    assert_eq!(run(replay).code, NativeError::CommunicationReplay.code());
}

#[test]
fn command_journal_survives_promotion_uncertainty_and_excludes_rolled_back_work() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("command-failure", [0xc3; 16]);
    script_writes(&[0, 0, TEST_WRITE_UNAVAILABLE]);
    assert_eq!(
        send(&pair, [6; 16], b"uncertain").code,
        NativeError::RecoveryRequired.code()
    );
    let recovered = read(&pair, false, [6; 16], OP_APPLICATION_SEND);
    assert_eq!(recovered.code, 0);
    assert_eq!(send(&pair, [6; 16], b"uncertain").output, recovered.output);
    script_writes(&[TEST_WRITE_UNAVAILABLE]);
    assert_ne!(send(&pair, [7; 16], b"rolled back").code, 0);
    assert_eq!(
        read(&pair, false, [7; 16], OP_APPLICATION_SEND).code,
        NativeError::NotFound.code()
    );
    assert_eq!(
        read(&pair, false, [6; 16], OP_APPLICATION_SEND)
            .result
            .receipt,
        recovered.result.receipt
    );
}

#[test]
fn repeated_commit_command_returns_original_epoch_transition() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("command-commit", [0xc4; 16]);
    let first = run(spec(&pair, false, OP_COMMIT_PREPARE, [8; 16]));
    assert_eq!(first.code, 0);
    assert_eq!(
        crate::secure_communication::send_origin::verify(&first.origin.unwrap())
            .unwrap()
            .operation,
        OP_COMMIT_PREPARE
    );
    let repeated = run(spec(&pair, false, OP_COMMIT_PREPARE, [8; 16]));
    assert_eq!(first.output, repeated.output);
    assert_eq!(first.result.receipt, repeated.result.receipt);
    let mut incoming = spec(&pair, true, OP_COMMIT_RECEIVE, [9; 16]);
    incoming.input = Some(&first.output);
    let ack = run(incoming);
    assert_eq!(ack.code, 0);
    assert_eq!(
        crate::secure_communication::send_origin::verify(&ack.origin.unwrap())
            .unwrap()
            .operation,
        OP_COMMIT_RECEIVE
    );
    let mut repeated_incoming = spec(&pair, true, OP_COMMIT_RECEIVE, [9; 16]);
    repeated_incoming.input = Some(&first.output);
    let repeated_ack = run(repeated_incoming);
    assert_eq!(ack.output, repeated_ack.output);
    assert_eq!(ack.result.receipt, repeated_ack.result.receipt);
    let recovered = read(&pair, false, [8; 16], OP_COMMIT_PREPARE);
    assert_eq!(recovered.code, 0);
    assert_eq!(recovered.output, first.output);
    let mut accepted = spec(&pair, false, OP_COMMIT_ACK, [10; 16]);
    accepted.input = Some(&ack.output);
    assert_eq!(run(accepted).code, 0);
    // The commit ack is the successor that acknowledges the prepare result.
    let retired = read(&pair, false, [8; 16], OP_COMMIT_PREPARE);
    assert_eq!(retired.code, NativeError::NotFound.code());
    assert!(retired.output.is_empty());
}

fn spec(pair: &NativePair, recipient: bool, kind: u32, id: [u8; 16]) -> StartSpec<'_> {
    let (endpoint, path, role) = if recipient {
        (
            &pair.recipient,
            &pair.recipient_database.path,
            ROLE_RECIPIENT,
        )
    } else {
        (
            &pair.initiator,
            &pair.initiator_database.path,
            ROLE_INITIATOR,
        )
    };
    let mut spec = StartSpec::new(kind, role, endpoint, path, &pair.generation);
    spec.command_id = id;
    spec.current_slot = 12;
    if matches!(kind, OP_COMMIT_PREPARE | OP_COMMIT_RECEIVE) {
        spec.update_slot = 12;
    }
    spec
}

#[test]
fn consumed_admission_cannot_bootstrap_another_session_and_keeps_original_usable() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("admission-consumption", [0xc5; 16]);
    let before = send(&pair, [11; 16], b"before duplicate admission");
    assert_eq!(before.code, 0);
    let other_generation = [0xc6; 16];
    let mut reused = StartSpec::new(
        OP_INITIATOR_BOOTSTRAP,
        ROLE_INITIATOR,
        &pair.initiator,
        &pair.initiator_database.path,
        &other_generation,
    );
    reused.initial_epoch = 1;
    reused.current_slot = 12;
    let rejected = run(reused);
    assert_ne!(rejected.code, 0);
    assert!(rejected.output.is_empty());
    let recovered = read(&pair, false, [11; 16], OP_APPLICATION_SEND);
    assert_eq!(recovered.result.receipt, before.result.receipt);
    assert_eq!(recovered.output, before.output);
    assert_eq!(
        send(&pair, [12; 16], b"original session remains usable").code,
        0
    );
}

fn run(spec: StartSpec<'_>) -> TakenJob {
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    let mut result = take_job(handle, completed.result_bytes as usize);
    if completed.status == STATUS_FAILED {
        result.code = completed.error_code;
        assert!(result.origin.is_none());
    }
    assert_ne!(read_origin(handle).0, 0);
    destroy_successful_job(handle);
    result
}

fn send(pair: &NativePair, id: [u8; 16], plaintext: &[u8]) -> TakenJob {
    let mut handle = 0;
    let mut protection = 0;
    protected_secret::create_credential_utf8(
        plaintext.as_ptr(),
        plaintext.len(),
        plaintext.len(),
        &mut handle,
        &mut protection,
    )
    .unwrap();
    let mut spec = spec(pair, false, OP_APPLICATION_SEND, id);
    spec.plaintext_handle = handle;
    let result = run(spec);
    protected_secret::destroy(handle).unwrap();
    result
}

fn read(pair: &NativePair, recipient: bool, id: [u8; 16], kind: u32) -> TakenJob {
    let expected = kind.to_be_bytes();
    let mut spec = spec(pair, recipient, OP_COMMAND_RESULT_READ, id);
    spec.input = Some(&expected);
    run(spec)
}

// Fault scripts below target workflow/SQL publications, not the independent
// identity clock-floor transaction. Publish the test's operation time first.
fn command_pair(label: &str, generation: [u8; 16]) -> NativePair {
    let pair = NativePair::bootstrap(label, generation);
    for endpoint in [&pair.initiator, &pair.recipient] {
        device_key_test_support::select_storage_scope(endpoint.storage_scope);
        durable_identity_ffi::acquire_durable_identity(endpoint.handle)
            .unwrap()
            .with_verified_registry(|registry, _| {
                registry
                    .observe_time_slot(12)
                    .map_err(durable_identity_ffi::map_core_error)
            })
            .unwrap();
    }
    pair
}
