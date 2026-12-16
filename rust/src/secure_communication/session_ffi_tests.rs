use super::*;
#[cfg(feature = "secure-communication-openmls-provider")]
use crate::secure_communication::ffi;
#[cfg(feature = "secure-communication-openmls-provider")]
use crate::secure_communication::provider_snapshot_ffi;
#[cfg(feature = "secure-communication-openmls-provider")]
use crate::secure_communication::provider_snapshot_ffi::{
    MlsProviderSnapshotExportRequestV1, MlsProviderSnapshotExportResultV1,
    MlsProviderSnapshotRestoreRequestV1, MlsProviderSnapshotRestoreResultV1,
};
#[cfg(feature = "secure-communication-openmls-provider")]
use crate::secure_communication::{
    MemoryCommunicationStorage, MlsSessionSnapshot, MlsSessionState, StorageRootKey,
};

fn header<T>() -> (u32, u32, u64) {
    (size_of::<T>() as u32, SESSION_ABI_VERSION, 0)
}

#[cfg(not(feature = "secure-communication-openmls-provider"))]
#[test]
fn provider_is_unavailable_in_the_default_product_build() {
    assert!(!provider_available());
}

#[test]
fn create_clears_result_and_rejects_malformed_input_before_unavailable() {
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateRequestV1>();
    let request = MlsSessionCreateRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: 1,
        peer_certificate: std::ptr::null(),
        peer_certificate_len: MAX_DEVICE_CERTIFICATE_BYTES + 1,
        peer_leaf_signature_public_key: std::ptr::null(),
        trusted_root_public_key: std::ptr::null(),
        predecessor_certificate: std::ptr::null(),
        predecessor_certificate_len: 0,
        conversation_generation: std::ptr::null(),
        current_slot: 1,
        initial_epoch: 0,
        role: SESSION_ROLE_INITIATOR,
        reserved_bytes: [0; 7],
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateResultV1>();
    let mut result = MlsSessionCreateResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: u64::MAX,
        epoch: u64::MAX,
        phase: u8::MAX,
        reserved_bytes: [u8::MAX; 7],
    };
    assert_eq!(
        unsafe { session_create(&request, &mut result) },
        Err(NativeError::InvalidLength)
    );
    assert_eq!(result.handle, 0);
    assert_eq!(result.epoch, 0);
    assert_eq!(result.phase, 0);
    assert_eq!(result.reserved_bytes, [0; 7]);
}

#[test]
fn output_length_is_cleared_before_handle_or_provider_lookup() {
    let (struct_size, abi_version, reserved) = header::<MlsSessionSendRequestV1>();
    let payload = [7_u8];
    let mut length = usize::MAX;
    let request = MlsSessionSendRequestV1 {
        current_slot: 12,
        struct_size,
        abi_version,
        reserved,
        session_handle: 0,
        plaintext: payload.as_ptr(),
        plaintext_len: payload.len(),
        output: std::ptr::null_mut(),
        output_capacity: 0,
        output_length: &mut length,
    };
    assert_eq!(
        unsafe { session_send(&request) },
        Err(NativeError::InvalidHandle)
    );
    assert_eq!(length, 0);
}

#[test]
fn protected_send_clears_output_before_rejecting_a_zero_plaintext_handle() {
    let mut output = [0_u8; 1];
    let mut length = usize::MAX;
    let (struct_size, abi_version, reserved) = header::<MlsSessionSendProtectedRequestV1>();
    let request = MlsSessionSendProtectedRequestV1 {
        current_slot: 12,
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        plaintext_handle: 0,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut length,
    };
    assert_eq!(
        unsafe { session_send_protected(&request) },
        Err(NativeError::InvalidHandle)
    );
    assert_eq!(length, 0);
}

#[test]
fn protected_receive_clears_result_before_rejecting_an_invalid_session() {
    let wire = [1_u8];
    let (struct_size, abi_version, reserved) = header::<MlsSessionReceiveProtectedRequestV1>();
    let request = MlsSessionReceiveProtectedRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 0,
        wire: wire.as_ptr(),
        wire_len: wire.len(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionReceiveProtectedResultV1>();
    let mut result = MlsSessionReceiveProtectedResultV1 {
        struct_size,
        abi_version,
        reserved,
        plaintext_handle: u64::MAX,
        plaintext_len: usize::MAX,
        protection: u8::MAX,
        reserved_bytes: [u8::MAX; 7],
    };
    assert_eq!(
        unsafe { session_receive_protected(&request, &mut result) },
        Err(NativeError::InvalidHandle)
    );
    assert_eq!(result.plaintext_handle, 0);
    assert_eq!(result.plaintext_len, 0);
    assert_eq!(result.protection, 0);
    assert_eq!(result.reserved_bytes, [0; 7]);
}

#[test]
fn status_clears_result_before_handle_lookup() {
    let (struct_size, abi_version, reserved) = header::<MlsSessionStatusRequestV1>();
    let request = MlsSessionStatusRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 0,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionStatusResultV1>();
    let mut result = MlsSessionStatusResultV1 {
        struct_size,
        abi_version,
        reserved,
        epoch: u64::MAX,
        phase: u8::MAX,
        reserved_bytes: [u8::MAX; 7],
    };
    assert_eq!(
        unsafe { session_status(&request, &mut result) },
        Err(NativeError::InvalidHandle)
    );
    assert_eq!(result.epoch, 0);
    assert_eq!(result.phase, 0);
    assert_eq!(result.reserved_bytes, [0; 7]);
}

#[test]
fn key_package_export_clears_output_and_reference_before_handle_lookup() {
    let (struct_size, abi_version, reserved) = header::<MlsSessionKeyPackageExportRequestV1>();
    let mut length = usize::MAX;
    let request = MlsSessionKeyPackageExportRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 0,
        output: std::ptr::null_mut(),
        output_capacity: 0,
        output_length: &mut length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionKeyPackageExportResultV1>();
    let mut result = MlsSessionKeyPackageExportResultV1 {
        struct_size,
        abi_version,
        reserved,
        key_package_ref: [0xff; KEY_PACKAGE_REF_BYTES],
    };
    assert_eq!(
        unsafe { session_key_package_export(&request, &mut result) },
        Err(NativeError::InvalidHandle)
    );
    assert_eq!(length, 0);
    assert_eq!(result.key_package_ref, [0; KEY_PACKAGE_REF_BYTES]);
}

#[test]
fn commit_confirm_validates_digest_before_provider_gate() {
    let digest = [7_u8; 32];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitConfirmRequestV1>();
    let request = MlsSessionCommitConfirmRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        commit_digest: digest.as_ptr(),
        update_slot: 3,
    };
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    assert_eq!(
        unsafe { session_commit_confirm(&request) },
        Err(NativeError::Unavailable)
    );

    let zero_digest = [0_u8; 32];
    let zero_request = MlsSessionCommitConfirmRequestV1 {
        commit_digest: zero_digest.as_ptr(),
        ..request
    };
    assert_eq!(
        unsafe { session_commit_confirm(&zero_request) },
        Err(NativeError::InvalidParameter)
    );
}

#[test]
fn commit_ack_prepare_clears_output_and_result_before_provider_gate() {
    let output = [0_u8; 8];
    let mut length = usize::MAX;
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckPrepareRequestV1>();
    let request = MlsSessionCommitAckPrepareRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        output: output.as_ptr() as *mut u8,
        output_capacity: output.len(),
        output_length: &mut length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckPrepareResultV1>();
    let mut result = MlsSessionCommitAckPrepareResultV1 {
        struct_size,
        abi_version,
        reserved,
        epoch: u64::MAX,
        digest: [0xff; 32],
    };
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    assert_eq!(
        unsafe { session_commit_ack_prepare(&request, &mut result) },
        Err(NativeError::Unavailable)
    );
    #[cfg(feature = "secure-communication-openmls-provider")]
    assert_eq!(
        unsafe { session_commit_ack_prepare(&request, &mut result) },
        Err(NativeError::InvalidHandle)
    );
    assert_eq!(length, 0);
    assert_eq!(result.epoch, 0);
    assert_eq!(result.digest, [0; 32]);
}

#[test]
fn commit_ack_confirm_validates_digest_and_preserves_fail_closed_gate() {
    let digest = [9_u8; 32];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckConfirmRequestV1>();
    let request = MlsSessionCommitAckConfirmRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        wire_digest: digest.as_ptr(),
        update_slot: 4,
    };
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    assert_eq!(
        unsafe { session_commit_ack_confirm(&request) },
        Err(NativeError::Unavailable)
    );

    let zero_digest = [0_u8; 32];
    let zero_request = MlsSessionCommitAckConfirmRequestV1 {
        wire_digest: zero_digest.as_ptr(),
        ..request
    };
    assert_eq!(
        unsafe { session_commit_ack_confirm(&zero_request) },
        Err(NativeError::InvalidParameter)
    );
}

#[test]
fn commit_ack_validates_wire_before_provider_gate() {
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckRequestV1>();
    let request = MlsSessionCommitAckRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        wire: std::ptr::null(),
        wire_len: 1,
    };
    assert_eq!(
        unsafe { session_commit_ack(&request) },
        Err(NativeError::NullPointer)
    );

    let oversized = MlsSessionCommitAckRequestV1 {
        wire_len: MAX_MLS_WIRE_BYTES + 1,
        ..request
    };
    assert_eq!(
        unsafe { session_commit_ack(&oversized) },
        Err(NativeError::InvalidLength)
    );
}

#[test]
fn commit_ack_prepare_rejects_a_null_output_length_before_provider_lookup() {
    let output = [0_u8; 1];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckPrepareRequestV1>();
    let request = MlsSessionCommitAckPrepareRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        output: output.as_ptr() as *mut u8,
        output_capacity: output.len(),
        output_length: std::ptr::null_mut(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckPrepareResultV1>();
    let mut result = MlsSessionCommitAckPrepareResultV1 {
        struct_size,
        abi_version,
        reserved,
        epoch: 0,
        digest: [0; 32],
    };
    assert_eq!(
        unsafe { session_commit_ack_prepare(&request, &mut result) },
        Err(NativeError::NullPointer)
    );
}

#[cfg(feature = "secure-communication-openmls-provider")]
#[test]
fn provider_ffi_round_trips_bootstrap_messages_and_commit_ack() {
    let (mut initiator, mut recipient) = test_endpoint_pair();
    let initiator_session = create_provider_session(
        &initiator,
        &recipient,
        Some(&initiator.certificate),
        SESSION_ROLE_INITIATOR,
    );
    let recipient_session =
        create_provider_session(&recipient, &initiator, None, SESSION_ROLE_RECIPIENT);

    let (key_package, key_package_ref) = export_provider_key_package(recipient_session);
    let bundle =
        prepare_provider_bootstrap(initiator_session, &key_package, [0x31; 16], key_package_ref);
    join_provider_bootstrap(recipient_session, &bundle);

    let (bootstrap_ack, bootstrap_ack_digest) = prepare_provider_bootstrap_ack(recipient_session);
    confirm_provider_bootstrap_ack(recipient_session, bootstrap_ack_digest);
    receive_provider_bootstrap_ack(initiator_session, &bootstrap_ack);
    let wire = send_provider_message_with_payload(initiator_session, b"ffi hello");
    assert_eq!(
        receive_provider_message_bytes(recipient_session, &wire),
        b"ffi hello"
    );

    let (coordinator, follower, preparation) = match prepare_provider_commit(initiator_session) {
        Ok(preparation) => (initiator_session, recipient_session, preparation),
        Err(NativeError::Conflict) => {
            let preparation = prepare_provider_commit(recipient_session).unwrap();
            (recipient_session, initiator_session, preparation)
        }
        Err(error) => panic!("unexpected coordinator admission error: {error:?}"),
    };
    confirm_provider_commit(coordinator, preparation.1);
    receive_provider_commit(follower, &preparation.0);
    let (commit_ack, commit_ack_digest) = prepare_provider_commit_ack(follower);
    confirm_provider_commit_ack(follower, commit_ack_digest);
    acknowledge_provider_commit(coordinator, &commit_ack);

    let post_commit = send_provider_message_with_payload(coordinator, b"ffi post-commit");
    assert_eq!(
        receive_provider_message_bytes(follower, &post_commit),
        b"ffi post-commit"
    );

    destroy_provider_session(coordinator);
    destroy_provider_session(follower);
    initiator.dispose();
    recipient.dispose();
}

#[cfg(feature = "secure-communication-openmls-provider")]
#[test]
fn provider_ffi_round_trips_protected_message_handles() {
    let (mut initiator, mut recipient) = test_endpoint_pair();
    let initiator_session = create_provider_session(
        &initiator,
        &recipient,
        Some(&initiator.certificate),
        SESSION_ROLE_INITIATOR,
    );
    let recipient_session =
        create_provider_session(&recipient, &initiator, None, SESSION_ROLE_RECIPIENT);
    let (key_package, key_package_ref) = export_provider_key_package(recipient_session);
    let bundle =
        prepare_provider_bootstrap(initiator_session, &key_package, [0x41; 16], key_package_ref);
    join_provider_bootstrap(recipient_session, &bundle);
    let (bootstrap_ack, bootstrap_ack_digest) = prepare_provider_bootstrap_ack(recipient_session);
    confirm_provider_bootstrap_ack(recipient_session, bootstrap_ack_digest);
    receive_provider_bootstrap_ack(initiator_session, &bootstrap_ack);

    let payload = b"protected ffi hello";
    let plaintext_handle = create_protected_test_credential(payload);
    let empty_handle = create_protected_test_credential(b"");
    assert_eq!(
        send_provider_protected_message(initiator_session, empty_handle),
        Err(NativeError::InvalidLength)
    );
    protected_secret::destroy(empty_handle).unwrap();
    let wrong_kind_handle = protected_secret::insert_binary_key_for_test(&[7_u8; 32]).unwrap();
    assert_eq!(
        send_provider_protected_message(initiator_session, wrong_kind_handle),
        Err(NativeError::InvalidHandle)
    );
    protected_secret::destroy(wrong_kind_handle).unwrap();

    let destroyed_handle = create_protected_test_credential(b"destroyed");
    protected_secret::destroy(destroyed_handle).unwrap();
    assert_eq!(
        send_provider_protected_message(initiator_session, destroyed_handle),
        Err(NativeError::InvalidHandle)
    );

    let wire = send_provider_protected_message(initiator_session, plaintext_handle).unwrap();
    let (received_handle, received_len, protection) =
        receive_provider_protected_message(recipient_session, &wire);
    assert_eq!(received_len, payload.len());
    assert_ne!(protection, 0);
    protected_secret::with_credential_bytes(received_handle, |bytes| {
        assert_eq!(bytes, payload);
        Ok(())
    })
    .unwrap();

    protected_secret::destroy(plaintext_handle).unwrap();
    protected_secret::destroy(received_handle).unwrap();
    destroy_provider_session(initiator_session);
    destroy_provider_session(recipient_session);
    initiator.dispose();
    recipient.dispose();
}

/// Exercises the complete candidate snapshot ABI rather than only the
/// core provider helper.  The handle is destroyed before restore so the
/// test proves that the restored OpenMLS storage, ratchet and pending
/// metadata are sufficient to continue the exact conversation.
#[cfg(feature = "secure-communication-openmls-provider")]
#[test]
fn provider_snapshot_ffi_round_trips_after_handle_destroy() {
    let (mut initiator, mut recipient) = test_endpoint_pair();
    let initiator_session = create_provider_session(
        &initiator,
        &recipient,
        Some(&initiator.certificate),
        SESSION_ROLE_INITIATOR,
    );
    let recipient_session =
        create_provider_session(&recipient, &initiator, None, SESSION_ROLE_RECIPIENT);

    let (key_package, key_package_ref) = export_provider_key_package(recipient_session);
    let bundle =
        prepare_provider_bootstrap(initiator_session, &key_package, [0x61; 16], key_package_ref);
    join_provider_bootstrap(recipient_session, &bundle);
    let (bootstrap_ack, bootstrap_ack_digest) = prepare_provider_bootstrap_ack(recipient_session);
    confirm_provider_bootstrap_ack(recipient_session, bootstrap_ack_digest);
    receive_provider_bootstrap_ack(initiator_session, &bootstrap_ack);

    // Advance the sender ratchet once before exporting. This catches a
    // snapshot implementation that only restores the initial group
    // shell but loses sender-generation state.
    let first_wire = send_provider_message_with_payload(initiator_session, b"before-save");
    assert_eq!(
        receive_provider_message_bytes(recipient_session, &first_wire),
        b"before-save"
    );

    let metadata = export_provider_metadata(initiator_session);
    let receipt = trusted_receipt_for_metadata(&metadata, 0x71);
    let (snapshot, digest, epoch, phase) =
        export_provider_snapshot_ffi(initiator_session, &receipt);
    assert!(!snapshot.is_empty());
    assert!(digest.iter().any(|byte| *byte != 0));
    assert!(epoch > 0);
    assert!((1..=6).contains(&phase));

    destroy_provider_session(initiator_session);
    let restored = restore_provider_snapshot_ffi(ProviderSnapshotRestoreInput {
        local: &initiator,
        peer: &recipient,
        predecessor: Some(&initiator.certificate),
        role: SESSION_ROLE_INITIATOR,
        metadata: &metadata,
        receipt: &receipt,
        snapshot: &snapshot,
        current_slot: 20,
    });
    let second_wire = send_provider_message_with_payload(restored, b"after-restore");
    assert_eq!(
        receive_provider_message_bytes(recipient_session, &second_wire),
        b"after-restore"
    );

    destroy_provider_session(restored);
    destroy_provider_session(recipient_session);
    initiator.dispose();
    recipient.dispose();
}

/// Every restore input is an independent trust boundary.  A valid
/// snapshot paired with another session's receipt/metadata, a role swap,
/// or one changed ciphertext byte must fail before a new handle is
/// inserted. The source session remains usable after each rejection.
#[cfg(feature = "secure-communication-openmls-provider")]
#[test]
fn provider_snapshot_ffi_rejects_tamper_context_and_role_mismatch() {
    let (mut initiator, mut recipient) = test_endpoint_pair();
    let initiator_session = create_provider_session(
        &initiator,
        &recipient,
        Some(&initiator.certificate),
        SESSION_ROLE_INITIATOR,
    );
    let recipient_session =
        create_provider_session(&recipient, &initiator, None, SESSION_ROLE_RECIPIENT);
    let (key_package, key_package_ref) = export_provider_key_package(recipient_session);
    let bundle =
        prepare_provider_bootstrap(initiator_session, &key_package, [0x62; 16], key_package_ref);
    join_provider_bootstrap(recipient_session, &bundle);
    let (bootstrap_ack, bootstrap_ack_digest) = prepare_provider_bootstrap_ack(recipient_session);
    confirm_provider_bootstrap_ack(recipient_session, bootstrap_ack_digest);
    receive_provider_bootstrap_ack(initiator_session, &bootstrap_ack);

    let initiator_metadata = export_provider_metadata(initiator_session);
    let recipient_metadata = export_provider_metadata(recipient_session);
    let initiator_receipt = trusted_receipt_for_metadata(&initiator_metadata, 0x72);
    let recipient_receipt = trusted_receipt_for_metadata(&recipient_metadata, 0x73);
    let (snapshot, _, _, _) = export_provider_snapshot_ffi(initiator_session, &initiator_receipt);

    let mut tampered = snapshot.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    let restore_input = ProviderSnapshotRestoreInput {
        local: &initiator,
        peer: &recipient,
        predecessor: Some(&initiator.certificate),
        role: SESSION_ROLE_INITIATOR,
        metadata: &initiator_metadata,
        receipt: &initiator_receipt,
        snapshot: &snapshot,
        current_slot: 20,
    };
    assert!(
        restore_provider_snapshot_ffi_result(ProviderSnapshotRestoreInput {
            snapshot: &tampered,
            ..restore_input
        })
        .is_err()
    );
    assert!(
        restore_provider_snapshot_ffi_result(ProviderSnapshotRestoreInput {
            receipt: &recipient_receipt,
            ..restore_input
        })
        .is_err()
    );
    assert!(
        restore_provider_snapshot_ffi_result(ProviderSnapshotRestoreInput {
            role: SESSION_ROLE_RECIPIENT,
            ..restore_input
        })
        .is_err()
    );
    assert!(
        restore_provider_snapshot_ffi_result(ProviderSnapshotRestoreInput {
            metadata: &recipient_metadata,
            ..restore_input
        })
        .is_err()
    );

    let wire = send_provider_message_with_payload(initiator_session, b"still-live");
    assert_eq!(
        receive_provider_message_bytes(recipient_session, &wire),
        b"still-live"
    );
    destroy_provider_session(initiator_session);
    destroy_provider_session(recipient_session);
    initiator.dispose();
    recipient.dispose();
}

#[cfg(feature = "secure-communication-openmls-provider")]
struct TestEndpoint {
    handle: u64,
    certificate: Vec<u8>,
    leaf: [u8; PUBLIC_KEY_BYTES],
    root: [u8; PUBLIC_KEY_BYTES],
}

#[cfg(feature = "secure-communication-openmls-provider")]
impl TestEndpoint {
    fn dispose(&mut self) {
        if self.handle == 0 {
            return;
        }
        let (struct_size, abi_version, reserved) = header::<ffi::IdentityDestroyRequestV1>();
        let request = ffi::IdentityDestroyRequestV1 {
            struct_size,
            abi_version,
            reserved,
            handle: self.handle,
        };
        unsafe { ffi::identity_destroy(&request) }.unwrap();
        self.handle = 0;
    }
}

#[cfg(feature = "secure-communication-openmls-provider")]
impl Drop for TestEndpoint {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn test_endpoint_pair() -> (TestEndpoint, TestEndpoint) {
    let (vault_key, root_vault, initiator) = super::super::provision_first_device(1, 100).unwrap();
    let predecessor = initiator.certificate().canonical_hash().unwrap();
    let recipient = root_vault
        .issue_device(&vault_key, 2, predecessor, 1, 100)
        .unwrap();
    let initiator_endpoint = TestEndpoint {
        handle: ffi::insert_test_identity(vault_key.clone(), root_vault.clone(), initiator.clone())
            .unwrap(),
        certificate: initiator.certificate().encode().unwrap(),
        leaf: initiator.mls_leaf_public_key(),
        root: initiator.root_public_key(),
    };
    let recipient_endpoint = TestEndpoint {
        handle: ffi::insert_test_identity(vault_key, root_vault, recipient.clone()).unwrap(),
        certificate: recipient.certificate().encode().unwrap(),
        leaf: recipient.mls_leaf_public_key(),
        root: recipient.root_public_key(),
    };
    (initiator_endpoint, recipient_endpoint)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn create_provider_session(
    local: &TestEndpoint,
    peer: &TestEndpoint,
    predecessor: Option<&[u8]>,
    role: u8,
) -> u64 {
    let generation = [0x22; CONVERSATION_GENERATION_BYTES];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateRequestV1>();
    let request = MlsSessionCreateRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: local.handle,
        peer_certificate: peer.certificate.as_ptr(),
        peer_certificate_len: peer.certificate.len(),
        peer_leaf_signature_public_key: peer.leaf.as_ptr(),
        trusted_root_public_key: local.root.as_ptr(),
        predecessor_certificate: predecessor.map_or(std::ptr::null(), |value| value.as_ptr()),
        predecessor_certificate_len: predecessor.map_or(0, |value| value.len()),
        conversation_generation: generation.as_ptr(),
        current_slot: 10,
        initial_epoch: 1,
        role,
        reserved_bytes: [0; 7],
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateResultV1>();
    let mut result = MlsSessionCreateResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: 0,
        epoch: 0,
        phase: 0,
        reserved_bytes: [0; 7],
    };
    unsafe { session_create(&request, &mut result) }.unwrap();
    result.handle
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn create_ephemeral_provider_session(
    local: &TestEndpoint,
    peer: &TestEndpoint,
    predecessor: Option<&[u8]>,
    role: u8,
) -> u64 {
    let generation = [0x23; CONVERSATION_GENERATION_BYTES];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateRequestV1>();
    let request = MlsSessionCreateRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: local.handle,
        peer_certificate: peer.certificate.as_ptr(),
        peer_certificate_len: peer.certificate.len(),
        peer_leaf_signature_public_key: peer.leaf.as_ptr(),
        trusted_root_public_key: local.root.as_ptr(),
        predecessor_certificate: predecessor.map_or(std::ptr::null(), |value| value.as_ptr()),
        predecessor_certificate_len: predecessor.map_or(0, |value| value.len()),
        conversation_generation: generation.as_ptr(),
        current_slot: 10,
        initial_epoch: 1,
        role,
        reserved_bytes: [0; 7],
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateResultV1>();
    let mut result = MlsSessionCreateResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: 0,
        epoch: 0,
        phase: 0,
        reserved_bytes: [0; 7],
    };
    unsafe { session_create_ephemeral(&request, &mut result) }.unwrap();
    result.handle
}

#[cfg(feature = "secure-communication-openmls-provider")]
#[test]
fn ephemeral_session_boundary_accepts_transient_identity_and_round_trips() {
    let (mut initiator, mut recipient) = test_endpoint_pair();
    let initiator_session = create_ephemeral_provider_session(
        &initiator,
        &recipient,
        Some(&initiator.certificate),
        SESSION_ROLE_INITIATOR,
    );
    let recipient_session =
        create_ephemeral_provider_session(&recipient, &initiator, None, SESSION_ROLE_RECIPIENT);
    let (key_package, key_package_ref) = export_provider_key_package(recipient_session);
    let bundle =
        prepare_provider_bootstrap(initiator_session, &key_package, [0x71; 16], key_package_ref);
    join_provider_bootstrap(recipient_session, &bundle);
    let (bootstrap_ack, digest) = prepare_provider_bootstrap_ack(recipient_session);
    confirm_provider_bootstrap_ack(recipient_session, digest);
    receive_provider_bootstrap_ack(initiator_session, &bootstrap_ack);
    let wire = send_provider_message_with_payload(initiator_session, b"ephemeral");
    assert_eq!(
        receive_provider_message_bytes(recipient_session, &wire),
        b"ephemeral"
    );
    destroy_provider_session(initiator_session);
    destroy_provider_session(recipient_session);
    initiator.dispose();
    recipient.dispose();
}

#[cfg(feature = "secure-communication-openmls-provider")]
#[test]
fn ephemeral_session_boundary_rejects_persistent_identity_marker() {
    let (mut initiator, mut recipient) = test_endpoint_pair();
    let persistent_handle =
        crate::secure_communication::identity_handle_registry::reserve_persistent().unwrap();
    let generation = [0x24; CONVERSATION_GENERATION_BYTES];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateRequestV1>();
    let request = MlsSessionCreateRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: persistent_handle,
        peer_certificate: recipient.certificate.as_ptr(),
        peer_certificate_len: recipient.certificate.len(),
        peer_leaf_signature_public_key: recipient.leaf.as_ptr(),
        trusted_root_public_key: initiator.root.as_ptr(),
        predecessor_certificate: std::ptr::null(),
        predecessor_certificate_len: 0,
        conversation_generation: generation.as_ptr(),
        current_slot: 10,
        initial_epoch: 1,
        role: SESSION_ROLE_INITIATOR,
        reserved_bytes: [0; 7],
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateResultV1>();
    let mut result = MlsSessionCreateResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: u64::MAX,
        epoch: u64::MAX,
        phase: u8::MAX,
        reserved_bytes: [u8::MAX; 7],
    };
    assert_eq!(
        unsafe { session_create_ephemeral(&request, &mut result) },
        Err(NativeError::Unavailable)
    );
    assert_eq!(result.handle, u64::MAX);
    crate::secure_communication::identity_handle_registry::destroy(persistent_handle).unwrap();
    initiator.dispose();
    recipient.dispose();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn export_provider_key_package(session_handle: u64) -> (Vec<u8>, [u8; KEY_PACKAGE_REF_BYTES]) {
    let mut output = vec![0_u8; MAX_KEY_PACKAGE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionKeyPackageExportRequestV1>();
    let request = MlsSessionKeyPackageExportRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionKeyPackageExportResultV1>();
    let mut result = MlsSessionKeyPackageExportResultV1 {
        struct_size,
        abi_version,
        reserved,
        key_package_ref: [0; KEY_PACKAGE_REF_BYTES],
    };
    unsafe { session_key_package_export(&request, &mut result) }.unwrap();
    output.truncate(output_length);
    (output, result.key_package_ref)
}

/// Exports the metadata-only snapshot through the public session ABI.
/// The provider snapshot tests intentionally obtain this value through
/// the same boundary a Dart caller uses, rather than reaching into the
/// opaque OpenMLS handle directly.
#[cfg(feature = "secure-communication-openmls-provider")]
fn export_provider_metadata(session_handle: u64) -> Vec<u8> {
    let mut output = vec![0_u8; MAX_SESSION_SNAPSHOT_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionSnapshotExportRequestV1>();
    let request = MlsSessionSnapshotExportRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    unsafe { session_snapshot_export(&request) }.unwrap();
    output.truncate(output_length);
    output
}

/// Builds a canonical receipt for the supplied metadata snapshot.  The
/// candidate provider ABI deliberately accepts an independently durable
/// receipt, so this helper models that separate aggregate checkpoint
/// without exposing any provider internals to the FFI call itself.
#[cfg(feature = "secure-communication-openmls-provider")]
fn trusted_receipt_for_metadata(metadata_bytes: &[u8], root_byte: u8) -> Vec<u8> {
    let metadata = MlsSessionSnapshot::decode(metadata_bytes).unwrap();
    let state = MlsSessionState::from_snapshot(metadata).unwrap();
    let storage = MemoryCommunicationStorage::new(
        StorageRootKey::from_bytes([root_byte; 32]).unwrap(),
        state,
    )
    .unwrap();
    storage.current_receipt().unwrap().encode().unwrap()
}

/// Exercises the complete provider snapshot export ABI and returns only
/// the bounded bytes plus metadata fields that crossed that ABI.
#[cfg(feature = "secure-communication-openmls-provider")]
fn export_provider_snapshot_ffi(
    session_handle: u64,
    receipt: &[u8],
) -> (Vec<u8>, [u8; 32], u64, u8) {
    let mut output = vec![0_u8; provider_snapshot_ffi::maximum_snapshot_bytes()];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotExportRequestV1>();
    let request = MlsProviderSnapshotExportRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        trusted_receipt: receipt.as_ptr(),
        trusted_receipt_len: receipt.len(),
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotExportResultV1>();
    let mut result = MlsProviderSnapshotExportResultV1 {
        struct_size,
        abi_version,
        reserved,
        epoch: 0,
        phase: 0,
        reserved_bytes: [0; 7],
        snapshot_digest: [0; 32],
    };
    unsafe { provider_snapshot_ffi::export(&request, &mut result) }.unwrap();
    output.truncate(output_length);
    (output, result.snapshot_digest, result.epoch, result.phase)
}

/// Complete trust context for one provider snapshot restore attempt.
#[cfg(feature = "secure-communication-openmls-provider")]
#[derive(Clone, Copy)]
struct ProviderSnapshotRestoreInput<'a> {
    local: &'a TestEndpoint,
    peer: &'a TestEndpoint,
    predecessor: Option<&'a [u8]>,
    role: u8,
    metadata: &'a [u8],
    receipt: &'a [u8],
    snapshot: &'a [u8],
    current_slot: u64,
}

/// Calls the restore ABI while preserving the exact error. Keeping this as a
/// result-returning helper lets negative tests prove that malformed or
/// substituted trust context never inserts a session handle.
#[cfg(feature = "secure-communication-openmls-provider")]
fn restore_provider_snapshot_ffi_result(
    input: ProviderSnapshotRestoreInput<'_>,
) -> Result<u64, NativeError> {
    let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotRestoreRequestV1>();
    let request = MlsProviderSnapshotRestoreRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: input.local.handle,
        peer_certificate: input.peer.certificate.as_ptr(),
        peer_certificate_len: input.peer.certificate.len(),
        peer_leaf_signature_public_key: input.peer.leaf.as_ptr(),
        trusted_root_public_key: input.local.root.as_ptr(),
        predecessor_certificate: input
            .predecessor
            .map_or(std::ptr::null(), |value| value.as_ptr()),
        predecessor_certificate_len: input.predecessor.map_or(0, |value| value.len()),
        current_slot: input.current_slot,
        role: input.role,
        reserved_bytes: [0; 7],
        expected_metadata: input.metadata.as_ptr(),
        expected_metadata_len: input.metadata.len(),
        trusted_receipt: input.receipt.as_ptr(),
        trusted_receipt_len: input.receipt.len(),
        snapshot: input.snapshot.as_ptr(),
        snapshot_len: input.snapshot.len(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotRestoreResultV1>();
    let mut result = MlsProviderSnapshotRestoreResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: 0,
        epoch: 0,
        phase: 0,
        reserved_bytes: [0; 7],
    };
    unsafe { provider_snapshot_ffi::restore(&request, &mut result) }?;
    assert_ne!(result.handle, 0);
    Ok(result.handle)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn restore_provider_snapshot_ffi(input: ProviderSnapshotRestoreInput<'_>) -> u64 {
    restore_provider_snapshot_ffi_result(input).unwrap()
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn prepare_provider_bootstrap(
    session_handle: u64,
    key_package: &[u8],
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
) -> Vec<u8> {
    let mut output = vec![0_u8; MAX_BOOTSTRAP_BUNDLE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapPrepareRequestV1>();
    let request = MlsSessionBootstrapPrepareRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        peer_key_package: key_package.as_ptr(),
        peer_key_package_len: key_package.len(),
        invitation_id: invitation_id.as_ptr(),
        key_package_ref: key_package_ref.as_ptr(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapPrepareResultV1>();
    let mut result = MlsSessionBootstrapPrepareResultV1 {
        struct_size,
        abi_version,
        reserved,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
        bundle_digest: [0; 32],
        epoch: 0,
    };
    unsafe { session_bootstrap_prepare(&request, &mut result) }.unwrap();
    output.truncate(output_length);
    output
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn join_provider_bootstrap(session_handle: u64, bundle: &[u8]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapJoinRequestV1>();
    let request = MlsSessionBootstrapJoinRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        bundle: bundle.as_ptr(),
        bundle_len: bundle.len(),
    };
    unsafe { session_bootstrap_join(&request) }.unwrap();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn prepare_provider_bootstrap_ack(session_handle: u64) -> (Vec<u8>, [u8; 32]) {
    let mut output = vec![0_u8; MAX_MLS_WIRE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapAckPrepareRequestV1>();
    let request = MlsSessionBootstrapAckPrepareRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapAckPrepareResultV1>();
    let mut result = MlsSessionBootstrapAckPrepareResultV1 {
        struct_size,
        abi_version,
        reserved,
        epoch: 0,
        digest: [0; 32],
    };
    unsafe { session_bootstrap_ack_prepare(&request, &mut result) }.unwrap();
    output.truncate(output_length);
    (output, result.digest)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn confirm_provider_bootstrap_ack(session_handle: u64, digest: [u8; 32]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapAckConfirmRequestV1>();
    let request = MlsSessionBootstrapAckConfirmRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        wire_digest: digest.as_ptr(),
        update_slot: 11,
    };
    unsafe { session_bootstrap_ack_confirm(&request) }.unwrap();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn receive_provider_bootstrap_ack(session_handle: u64, wire: &[u8]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionBootstrapAckReceiveRequestV1>();
    let request = MlsSessionBootstrapAckReceiveRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        wire: wire.as_ptr(),
        wire_len: wire.len(),
    };
    unsafe { session_bootstrap_ack_receive(&request) }.unwrap();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn create_protected_test_credential(payload: &[u8]) -> u64 {
    let mut handle = 0_u64;
    let mut protection = 0_u8;
    protected_secret::create_credential_utf8(
        payload.as_ptr(),
        payload.len(),
        MAX_APPLICATION_BYTES,
        &mut handle,
        &mut protection,
    )
    .unwrap();
    assert_ne!(handle, 0);
    assert_ne!(protection, 0);
    handle
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn send_provider_protected_message(
    session_handle: u64,
    plaintext_handle: u64,
) -> Result<Vec<u8>, NativeError> {
    let mut output = vec![0_u8; MAX_MLS_WIRE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionSendProtectedRequestV1>();
    let request = MlsSessionSendProtectedRequestV1 {
        current_slot: 12,
        struct_size,
        abi_version,
        reserved,
        session_handle,
        plaintext_handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    unsafe { session_send_protected(&request) }?;
    output.truncate(output_length);
    Ok(output)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn receive_provider_protected_message(session_handle: u64, wire: &[u8]) -> (u64, usize, u8) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionReceiveProtectedRequestV1>();
    let request = MlsSessionReceiveProtectedRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        wire: wire.as_ptr(),
        wire_len: wire.len(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionReceiveProtectedResultV1>();
    let mut result = MlsSessionReceiveProtectedResultV1 {
        struct_size,
        abi_version,
        reserved,
        plaintext_handle: 0,
        plaintext_len: 0,
        protection: 0,
        reserved_bytes: [0; 7],
    };
    unsafe { session_receive_protected(&request, &mut result) }.unwrap();
    (
        result.plaintext_handle,
        result.plaintext_len,
        result.protection,
    )
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn send_provider_message_with_payload(session_handle: u64, payload: &[u8]) -> Vec<u8> {
    let mut output = vec![0_u8; MAX_MLS_WIRE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionSendRequestV1>();
    let request = MlsSessionSendRequestV1 {
        current_slot: 12,
        struct_size,
        abi_version,
        reserved,
        session_handle,
        plaintext: payload.as_ptr(),
        plaintext_len: payload.len(),
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    unsafe { session_send(&request) }.unwrap();
    output.truncate(output_length);
    output
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn receive_provider_message_bytes(session_handle: u64, wire: &[u8]) -> Vec<u8> {
    let mut output = vec![0_u8; MAX_APPLICATION_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionReceiveRequestV1>();
    let request = MlsSessionReceiveRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        wire: wire.as_ptr(),
        wire_len: wire.len(),
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    unsafe { session_receive(&request) }.unwrap();
    output.truncate(output_length);
    output
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn prepare_provider_commit(session_handle: u64) -> Result<(Vec<u8>, [u8; 32], u64), NativeError> {
    let mut output = vec![0_u8; MAX_MLS_WIRE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitPrepareRequestV1>();
    let request = MlsSessionCommitPrepareRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitPrepareResultV1>();
    let mut result = MlsSessionCommitPrepareResultV1 {
        struct_size,
        abi_version,
        reserved,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
        epoch: 0,
        digest: [0; 32],
    };
    unsafe { session_commit_prepare(&request, &mut result) }?;
    output.truncate(output_length);
    Ok((output, result.digest, result.epoch))
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn confirm_provider_commit(session_handle: u64, digest: [u8; 32]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitConfirmRequestV1>();
    let request = MlsSessionCommitConfirmRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        commit_digest: digest.as_ptr(),
        update_slot: 12,
    };
    unsafe { session_commit_confirm(&request) }.unwrap();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn receive_provider_commit(session_handle: u64, commit: &[u8]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitReceiveRequestV1>();
    let request = MlsSessionCommitReceiveRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        commit: commit.as_ptr(),
        commit_len: commit.len(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitReceiveResultV1>();
    let mut result = MlsSessionCommitReceiveResultV1 {
        struct_size,
        abi_version,
        reserved,
        disposition: 0,
        reserved_bytes: [0; 7],
        epoch: 0,
    };
    unsafe { session_commit_receive(&request, &mut result) }.unwrap();
    assert_eq!(result.disposition, COMMIT_DISPOSITION_APPLIED);
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn prepare_provider_commit_ack(session_handle: u64) -> (Vec<u8>, [u8; 32]) {
    let mut output = vec![0_u8; MAX_MLS_WIRE_BYTES];
    let mut output_length = 0_usize;
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckPrepareRequestV1>();
    let request = MlsSessionCommitAckPrepareRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckPrepareResultV1>();
    let mut result = MlsSessionCommitAckPrepareResultV1 {
        struct_size,
        abi_version,
        reserved,
        epoch: 0,
        digest: [0; 32],
    };
    unsafe { session_commit_ack_prepare(&request, &mut result) }.unwrap();
    output.truncate(output_length);
    (output, result.digest)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn confirm_provider_commit_ack(session_handle: u64, digest: [u8; 32]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckConfirmRequestV1>();
    let request = MlsSessionCommitAckConfirmRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        wire_digest: digest.as_ptr(),
        update_slot: 13,
    };
    unsafe { session_commit_ack_confirm(&request) }.unwrap();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn acknowledge_provider_commit(session_handle: u64, wire: &[u8]) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionCommitAckRequestV1>();
    let request = MlsSessionCommitAckRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle,
        wire: wire.as_ptr(),
        wire_len: wire.len(),
    };
    unsafe { session_commit_ack(&request) }.unwrap();
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn destroy_provider_session(session_handle: u64) {
    let (struct_size, abi_version, reserved) = header::<MlsSessionDestroyRequestV1>();
    let request = MlsSessionDestroyRequestV1 {
        struct_size,
        abi_version,
        reserved,
        handle: session_handle,
    };
    unsafe { session_destroy(&request) }.unwrap();
}

#[cfg(not(feature = "secure-communication-openmls-provider"))]
#[test]
fn key_package_export_valid_shape_remains_explicitly_unavailable() {
    let output = vec![0_u8; MAX_KEY_PACKAGE_BYTES];
    let mut length = usize::MAX;
    let (struct_size, abi_version, reserved) = header::<MlsSessionKeyPackageExportRequestV1>();
    let request = MlsSessionKeyPackageExportRequestV1 {
        struct_size,
        abi_version,
        reserved,
        session_handle: 7,
        output: output.as_ptr() as *mut u8,
        output_capacity: output.len(),
        output_length: &mut length,
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionKeyPackageExportResultV1>();
    let mut result = MlsSessionKeyPackageExportResultV1 {
        struct_size,
        abi_version,
        reserved,
        key_package_ref: [1; KEY_PACKAGE_REF_BYTES],
    };
    assert_eq!(
        unsafe { session_key_package_export(&request, &mut result) },
        Err(NativeError::Unavailable)
    );
    assert_eq!(length, 0);
    assert_eq!(result.key_package_ref, [0; KEY_PACKAGE_REF_BYTES]);
}

#[cfg(not(feature = "secure-communication-openmls-provider"))]
#[test]
fn valid_shape_still_returns_explicit_unavailable() {
    let certificate = [1_u8; 32];
    let leaf = [2_u8; PUBLIC_KEY_BYTES];
    let root = [3_u8; PUBLIC_KEY_BYTES];
    let generation = [4_u8; CONVERSATION_GENERATION_BYTES];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateRequestV1>();
    let request = MlsSessionCreateRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: 1,
        peer_certificate: certificate.as_ptr(),
        peer_certificate_len: certificate.len(),
        peer_leaf_signature_public_key: leaf.as_ptr(),
        trusted_root_public_key: root.as_ptr(),
        predecessor_certificate: std::ptr::null(),
        predecessor_certificate_len: 0,
        conversation_generation: generation.as_ptr(),
        current_slot: 1,
        initial_epoch: 0,
        role: SESSION_ROLE_RECIPIENT,
        reserved_bytes: [0; 7],
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateResultV1>();
    let mut result = MlsSessionCreateResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: 0,
        epoch: 0,
        phase: 0,
        reserved_bytes: [0; 7],
    };
    assert_eq!(
        unsafe { session_create(&request, &mut result) },
        Err(NativeError::Unavailable)
    );
}

#[test]
fn create_rejects_zero_conversation_generation_before_provider_gate() {
    let certificate = [1_u8; 32];
    let leaf = [2_u8; PUBLIC_KEY_BYTES];
    let root = [3_u8; PUBLIC_KEY_BYTES];
    let generation = [0_u8; CONVERSATION_GENERATION_BYTES];
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateRequestV1>();
    let request = MlsSessionCreateRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: 1,
        peer_certificate: certificate.as_ptr(),
        peer_certificate_len: certificate.len(),
        peer_leaf_signature_public_key: leaf.as_ptr(),
        trusted_root_public_key: root.as_ptr(),
        predecessor_certificate: std::ptr::null(),
        predecessor_certificate_len: 0,
        conversation_generation: generation.as_ptr(),
        current_slot: 1,
        initial_epoch: 0,
        role: SESSION_ROLE_INITIATOR,
        reserved_bytes: [0; 7],
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionCreateResultV1>();
    let mut result = MlsSessionCreateResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: u64::MAX,
        epoch: u64::MAX,
        phase: u8::MAX,
        reserved_bytes: [u8::MAX; 7],
    };
    assert_eq!(
        unsafe { session_create(&request, &mut result) },
        Err(NativeError::InvalidParameter)
    );
    assert_eq!(result.handle, 0);
    assert_eq!(result.epoch, 0);
    assert_eq!(result.phase, 0);
    assert_eq!(result.reserved_bytes, [0; 7]);
}

#[test]
fn restore_accepts_the_full_bounded_receipt_budget_before_provider_gate() {
    let snapshot = [9_u8; 1];
    let receipt = vec![8_u8; MAX_CONTROL_BYTES];
    let (struct_size, abi_version, reserved) = header::<MlsSessionRestoreRequestV1>();
    let request = MlsSessionRestoreRequestV1 {
        struct_size,
        abi_version,
        reserved,
        local_identity_handle: 1,
        snapshot: snapshot.as_ptr(),
        snapshot_len: snapshot.len(),
        trusted_receipt: receipt.as_ptr(),
        trusted_receipt_len: receipt.len(),
    };
    let (struct_size, abi_version, reserved) = header::<MlsSessionRestoreResultV1>();
    let mut result = MlsSessionRestoreResultV1 {
        struct_size,
        abi_version,
        reserved,
        handle: u64::MAX,
        epoch: u64::MAX,
        phase: u8::MAX,
        reserved_bytes: [u8::MAX; 7],
    };
    assert_eq!(
        unsafe { session_restore(&request, &mut result) },
        Err(NativeError::Unavailable)
    );
    assert_eq!(result.handle, 0);
    assert_eq!(result.epoch, 0);
    assert_eq!(result.phase, 0);
    assert_eq!(result.reserved_bytes, [0; 7]);
}
