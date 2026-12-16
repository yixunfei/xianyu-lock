use super::*;
use crate::secure_communication::durable_workflow_ffi::{
    ABI_VERSION, WorkflowReadRequestV1, WorkflowReadResultV1, read as read_catalog,
};

pub(super) fn catalog(endpoint: &RegisteredEndpoint) -> WorkflowReadResultV1 {
    device_key_test_support::select_storage_scope(endpoint.storage_scope);
    let request = WorkflowReadRequestV1 {
        struct_size: size_of::<WorkflowReadRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        identity_handle: endpoint.handle,
        expected_generation: 0,
        index: 0,
        reserved_tail: 0,
    };
    let mut result: WorkflowReadResultV1 = unsafe { std::mem::zeroed() };
    result.struct_size = size_of::<WorkflowReadResultV1>() as u32;
    result.abi_version = ABI_VERSION;
    assert_eq!(unsafe { read_catalog(&request, &mut result) }, Ok(()));
    assert_eq!(result.found, 1);
    result
}

#[test]
fn workflow_recovers_committed_outcome_when_completion_publication_is_lost() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("workflow-completion", [0xd1; 16]);
    script_writes(&[0, 0, 0, TEST_WRITE_UNAVAILABLE]);
    assert_eq!(
        send(&pair, [21; 16], b"committed with pending workflow").code,
        NativeError::RecoveryRequired.code()
    );
    recovery_tests::reopen_admission(&mut pair.initiator);
    let pending = catalog(&pair.initiator);
    assert_eq!(pending.command_id, [21; 16]);
    assert_eq!(pending.completed, 0);
    assert_eq!(pending.aborted, 0);
    assert_eq!(
        send(&pair, [22; 16], b"must wait").code,
        NativeError::RecoveryRequired.code()
    );
    let recovered = read(&pair, false, [21; 16], OP_APPLICATION_SEND);
    assert_eq!(recovered.code, 0);
    assert_eq!(catalog(&pair.initiator).completed, 1);
    let repeated = read(&pair, false, [21; 16], OP_APPLICATION_SEND);
    assert_eq!(recovered.output, repeated.output);
    assert_eq!(recovered.result.receipt, repeated.result.receipt);
    assert_eq!(send(&pair, [22; 16], b"next command").code, 0);
}

#[test]
fn workflow_proves_precommit_failure_after_reopen_without_old_plaintext() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("workflow-abort", [0xd2; 16]);
    // Intent is durable, SQL staging never writes, then the abort marker fails.
    script_writes(&[0, TEST_WRITE_UNAVAILABLE, TEST_WRITE_UNAVAILABLE]);
    assert_ne!(send(&pair, [23; 16], b"uncommitted input").code, 0);
    recovery_tests::reopen_admission(&mut pair.initiator);
    assert_eq!(catalog(&pair.initiator).aborted, 0);
    assert_eq!(
        read(&pair, false, [23; 16], OP_COMMIT_PREPARE).code,
        NativeError::Conflict.code()
    );
    assert_eq!(catalog(&pair.initiator).aborted, 0);
    assert_eq!(
        read(&pair, false, [23; 16], OP_APPLICATION_SEND).code,
        NativeError::NotFound.code()
    );
    assert_eq!(catalog(&pair.initiator).aborted, 1);
    assert_eq!(catalog(&pair.initiator).completed, 0);
    assert_eq!(
        send(&pair, [24; 16], b"new input after proven abort").code,
        0
    );
}

#[test]
fn poll_distinguishes_proven_abort_from_uncertain_commit() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    for (index, writes, expected) in [
        (0, vec![0, TEST_WRITE_UNAVAILABLE], COMMIT_NOT_COMMITTED),
        (
            1,
            vec![0, 0, TEST_WRITE_UNAVAILABLE],
            COMMIT_RECOVERY_REQUIRED,
        ),
        (
            2,
            vec![0, 0, 0, TEST_WRITE_UNAVAILABLE],
            COMMIT_RECOVERY_REQUIRED,
        ),
    ] {
        recovery_tests::configure();
        let mut pair = command_pair("commit-outcome", [0xe0 + index; 16]);
        script_writes(&writes);
        let handle = start_job(spec(&pair, false, OP_COMMIT_PREPARE, [31; 16]));
        let polled = wait_for_terminal(handle);
        assert_eq!(polled.status, STATUS_FAILED);
        assert_eq!(polled.commit_outcome, expected);
        assert_eq!(polled.result_bytes, 0);
        destroy_successful_job(handle);
        recovery_tests::reopen_admission(&mut pair.initiator);
        let recovered = read(&pair, false, [31; 16], OP_COMMIT_PREPARE);
        assert_eq!(
            recovered.code,
            if index == 0 {
                NativeError::NotFound.code()
            } else {
                0
            }
        );
        if index != 0 {
            let repeated = read(&pair, false, [31; 16], OP_COMMIT_PREPARE);
            assert_eq!(repeated.output, recovered.output);
            assert_eq!(repeated.result.receipt, recovered.result.receipt);
        }
    }
}

#[test]
fn trusted_admission_cannot_be_reused_in_another_database() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("binding-database", [0xf1; 16]);
    let before = send(&pair, [41; 16], b"existing aggregate");
    let alternate = TempDatabase::new("binding-alternate");
    let other_generation = [0xf2; 16];
    let mut request = spec(&pair, false, OP_INITIATOR_BOOTSTRAP, [42; 16]);
    request.database_path = &alternate.path;
    request.generation = &other_generation;
    request.initial_epoch = 1;
    let rejected = run(request);
    assert_eq!(rejected.code, NativeError::Conflict.code());
    assert!(!alternate.path.exists());
    let restored = read(&pair, false, [41; 16], OP_APPLICATION_SEND);
    assert_eq!(restored.output, before.output);
    assert_eq!(restored.result.receipt, before.result.receipt);
}
