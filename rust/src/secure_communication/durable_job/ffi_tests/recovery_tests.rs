use super::*;

pub(super) fn configure() {
    reset_test_host();
    test_host_handle();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    enable_keyed_storage();
}

#[test]
fn local_publication_reopens_without_peer_and_retries_exactly() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    configure();
    let mut endpoint = RegisteredEndpoint::independently_provisioned(1);
    let database = TempDatabase::new("local-publication-restart");
    let generation = [0xb1; 16];
    let first = publish_key_package(&endpoint, &endpoint.facts, &database.path, &generation);
    let before = recover_native_durable_provider(&database.path)
        .unwrap()
        .provider()
        .current_receipt()
        .unwrap();
    reopen_identity(&mut endpoint);
    assert_eq!(endpoint.admission_handle, 0);
    let repeated = publish_key_package(&endpoint, &endpoint.facts, &database.path, &generation);
    assert_eq!(first, repeated);
    let after = recover_native_durable_provider(&database.path)
        .unwrap()
        .provider()
        .current_receipt()
        .unwrap();
    assert_eq!(before, after);
}

#[test]
fn lost_result_recovers_original_outbox_through_abi_after_identity_reopen() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    configure();
    let mut pair = NativePair::bootstrap("outbox-restart", [0xb2; 16]);
    let handle = start_native_application_send(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
        b"lost result still has one ciphertext",
    );
    assert_eq!(wait_for_terminal(handle).status, STATUS_SUCCEEDED);
    let original_origin = read_origin(handle).1.unwrap();
    destroy_successful_job(handle);
    reopen_admission(&mut pair.initiator);
    let recovered = read_outbox(&pair, 1);
    let repeated = read_outbox(&pair, 1);
    assert_eq!(recovered.code, NativeError::Ok.code());
    assert_eq!(recovered.output, repeated.output);
    assert_eq!(recovered.origin, Some(original_origin));
    assert_eq!(repeated.origin, recovered.origin);
    assert_eq!(recovered.result.receipt, repeated.result.receipt);
    assert_eq!(
        recovered.result.primary_object_id,
        repeated.result.primary_object_id
    );
    assert_eq!(read_outbox(&pair, 2).code, NativeError::NotFound.code());
    assert_protected_receive(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        12,
        &recovered.output,
        b"lost result still has one ciphertext",
    );
}

#[test]
fn established_session_recovers_after_invitation_expiry_but_new_bootstrap_is_rejected() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    configure();
    let mut pair = NativePair::bootstrap("expired-invitation", [0xb4; 16]);
    reopen_admission_at(&mut pair.initiator, 80);
    let sent = native_send_application(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        80,
        b"established trust survives invitation expiry",
    );
    assert_protected_receive(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        80,
        &sent.output,
        b"established trust survives invitation expiry",
    );
    let new_database = TempDatabase::new("expired-new-bootstrap");
    let generation = [0xb5; 16];
    let mut spec = StartSpec::new(
        OP_INITIATOR_BOOTSTRAP,
        ROLE_INITIATOR,
        &pair.initiator,
        &new_database.path,
        &generation,
    );
    spec.current_slot = 80;
    spec.initial_epoch = 1;
    let handle = start_job(spec);
    assert_eq!(wait_for_terminal(handle).status, STATUS_FAILED);
    destroy_successful_job(handle);
    assert!(!new_database.path.exists());
}

#[test]
fn promotion_failure_requires_recovery_and_keeps_committed_outbox_exact() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    configure();
    let pair = NativePair::bootstrap("promotion-uncertain", [0xb3; 16]);
    let old = read_outbox(&pair, 0);
    script_writes(&[0, 0, TEST_WRITE_UNAVAILABLE]);
    let handle = start_native_application_send(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
        b"committed before promotion failure",
    );
    let failed = wait_for_terminal(handle);
    assert_eq!(failed.status, STATUS_FAILED);
    assert_eq!(failed.error_code, NativeError::RecoveryRequired.code());
    assert_eq!(failed.result_flags, 0);
    assert_eq!(failed.result_bytes, 0);
    destroy_successful_job(handle);
    let recovered = read_outbox(&pair, 1);
    assert_eq!(recovered.code, NativeError::Ok.code());
    assert_eq!(read_outbox(&pair, 0).output, old.output);
    assert_eq!(read_outbox(&pair, 1).output, recovered.output);
    assert_eq!(read_outbox(&pair, 2).code, NativeError::NotFound.code());
    assert_protected_receive(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        12,
        &recovered.output,
        b"committed before promotion failure",
    );
}

fn read_outbox(pair: &NativePair, sequence: u64) -> TakenJob {
    let mut spec = StartSpec::new(
        OP_OUTBOX_READ,
        ROLE_INITIATOR,
        &pair.initiator,
        &pair.initiator_database.path,
        &pair.generation,
    );
    let cursor = sequence.to_be_bytes();
    spec.current_slot = 12;
    spec.input = Some(&cursor);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    let mut result = take_job(handle, completed.result_bytes as usize);
    if completed.status == STATUS_FAILED {
        result.code = completed.error_code;
    }
    destroy_successful_job(handle);
    result
}

fn reopen_identity(endpoint: &mut RegisteredEndpoint) {
    device_key_test_support::select_storage_scope(endpoint.storage_scope);
    let close = durable_identity_ffi::DurableIdentityRequestV1 {
        struct_size: size_of::<durable_identity_ffi::DurableIdentityRequestV1>() as u32,
        abi_version: durable_identity_ffi::ABI_VERSION,
        reserved: 0,
        identity_handle: endpoint.handle,
    };
    unsafe { durable_identity_ffi::close(&close) }.unwrap();
    let path = endpoint
        ._identity_directory
        .path
        .to_str()
        .unwrap()
        .as_bytes();
    let request = durable_identity_ffi::DurableIdentityRecoverRequestV1 {
        struct_size: size_of::<durable_identity_ffi::DurableIdentityRecoverRequestV1>() as u32,
        abi_version: durable_identity_ffi::ABI_VERSION,
        reserved: 0,
        directory_path: path.as_ptr(),
        directory_path_len: path.len(),
    };
    let mut result = durable_identity_ffi::DurableIdentityResultV1 {
        struct_size: size_of::<durable_identity_ffi::DurableIdentityResultV1>() as u32,
        abi_version: durable_identity_ffi::ABI_VERSION,
        reserved: 0,
        identity_handle: 0,
        recovery_generation: 0,
        certificate_serial: 0,
        root_public_key: [0; 32],
        mls_leaf_signature_public_key: [0; 32],
        certificate_hash: [0; 32],
    };
    unsafe { durable_identity_ffi::recover(&request, &mut result) }.unwrap();
    assert_ne!(result.identity_handle, endpoint.handle);
    assert_eq!(result.root_public_key, endpoint.facts.root);
    assert_eq!(result.certificate_hash, endpoint.facts.certificate_hash);
    endpoint.handle = result.identity_handle;
}

pub(super) fn reopen_admission(endpoint: &mut RegisteredEndpoint) {
    reopen_admission_at(endpoint, 12);
}

fn reopen_admission_at(endpoint: &mut RegisteredEndpoint, current_slot: u64) {
    let inspect = durable_pairing_ffi::DurablePairingInspectRequestV1 {
        struct_size: size_of::<durable_pairing_ffi::DurablePairingInspectRequestV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        pairing_handle: endpoint.admission_handle,
        current_slot,
    };
    let mut facts = dirty_pairing_result();
    unsafe { durable_pairing_ffi::inspect(&inspect, &mut facts) }.unwrap();
    let destroy = durable_pairing_ffi::DurablePairingDestroyRequestV1 {
        struct_size: size_of::<durable_pairing_ffi::DurablePairingDestroyRequestV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        pairing_handle: endpoint.admission_handle,
    };
    unsafe { durable_pairing_ffi::destroy(&destroy) }.unwrap();
    reopen_identity(endpoint);
    let recover = durable_pairing_ffi::DurableAdmissionRecoverRequestV1 {
        struct_size: size_of::<durable_pairing_ffi::DurableAdmissionRecoverRequestV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        identity_handle: endpoint.handle,
        current_slot,
        admission_id: facts.admission_id,
    };
    unsafe { durable_pairing_ffi::recover_admission(&recover, &mut facts) }.unwrap();
    endpoint.admission_handle = facts.pairing_handle;
}
