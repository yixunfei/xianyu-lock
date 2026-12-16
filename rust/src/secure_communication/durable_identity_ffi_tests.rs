#![cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]

use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::checkpoint_host::tests::{
    TEST_WRITE_UNAVAILABLE, enable_keyed_storage, lock_test_host, reset_test_host, script_writes,
    test_host_handle,
};
use super::device_key_host::test_support as device_key_test_support;
use super::durable_identity_ffi;
use super::durable_identity_ffi::*;
use crate::error::ResultCode;
use crate::error::{NativeError, NativeResult};
use crate::secure_communication::compute_key_package_ref;
use crate::secure_communication::ffi as identity_ffi;

static DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TempIdentityDirectory {
    path: PathBuf,
}

impl TempIdentityDirectory {
    fn new(label: &str) -> Self {
        let sequence = DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cvt-durable-identity-ffi-{label}-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }

    fn utf8(&self) -> Vec<u8> {
        self.path
            .to_str()
            .expect("test temp path must be UTF-8")
            .as_bytes()
            .to_vec()
    }
}

impl Drop for TempIdentityDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PublicFacts {
    generation: u64,
    serial: u64,
    root: [u8; 32],
    leaf: [u8; 32],
    certificate_hash: [u8; 32],
}

impl PublicFacts {
    fn from_result(result: &DurableIdentityResultV1) -> Self {
        Self {
            generation: result.recovery_generation,
            serial: result.certificate_serial,
            root: result.root_public_key,
            leaf: result.mls_leaf_signature_public_key,
            certificate_hash: result.certificate_hash,
        }
    }
}

#[test]
fn create_rotate_close_and_recover_preserve_the_identity_with_a_fresh_handle() {
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("recover");

    let created = create_identity(&directory).unwrap();
    let created_handle = created.identity_handle;
    let created_facts = PublicFacts::from_result(&created);
    assert_eq!(created_facts.generation, 1);
    assert_eq!(created_facts.serial, 1);
    assert_nonzero_facts(created_facts);
    assert_eq!(inspect_identity(created_handle).unwrap(), created_facts);
    assert_certificate_export_uses_durable_lookup(created_handle);

    let rotated = rotate_identity(created_handle, 100, 200).unwrap();
    let rotated_facts = PublicFacts::from_result(&rotated);
    assert_eq!(rotated_facts.generation, 2);
    assert_eq!(rotated_facts.serial, 2);
    assert_eq!(rotated_facts.root, created_facts.root);
    assert_ne!(rotated_facts.leaf, created_facts.leaf);
    assert_ne!(
        rotated_facts.certificate_hash,
        created_facts.certificate_hash
    );
    assert_eq!(close_identity(created_handle), NativeError::Ok.code());

    let recovered = recover_identity(&directory).unwrap();
    assert_ne!(recovered.identity_handle, created_handle);
    assert_eq!(PublicFacts::from_result(&recovered), rotated_facts);

    let (create_code, failed_create) = create_identity_raw(&directory);
    assert_eq!(create_code, NativeError::Conflict.code());
    assert_result_is_empty(&failed_create);
    assert_eq!(
        close_identity(recovered.identity_handle),
        NativeError::Ok.code()
    );
    assert_eq!(
        close_identity(recovered.identity_handle),
        NativeError::InvalidHandle.code()
    );
}

#[cfg(any(target_os = "android", target_os = "windows"))]
#[test]
fn product_rotation_revokes_previous_identity_evidence_and_leases() {
    use super::runtime_capabilities as runtime;
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("product-rotation");
    let recovered = product_recovered_identity(&directory);
    let lease = runtime::authorize(super::runtime_contract::LOCAL_STORAGE).unwrap();
    let request = DurableIdentityRotateRequestV1 {
        struct_size: size_of::<DurableIdentityRotateRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        identity_handle: recovered.identity_handle,
        not_before_slot: 100,
        not_after_slot: 200,
    };
    let mut result = dirty_result();
    assert_eq!(
        unsafe { cvt_secure_communication_durable_identity_rotate(&request, &mut result) },
        NativeError::Ok.code()
    );
    assert_eq!(result.identity_handle, recovered.identity_handle);
    assert_eq!(
        result.recovery_generation,
        recovered.recovery_generation + 1
    );
    assert_eq!(runtime::snapshot(), identity_ffi::CAPABILITIES);
    assert!(lease.revalidate().is_err());
    assert_eq!(
        close_identity(result.identity_handle),
        NativeError::Ok.code()
    );
}

#[cfg(any(target_os = "android", target_os = "windows"))]
#[test]
fn both_identity_close_apis_revoke_recovery_evidence_and_leases() {
    use super::runtime_capabilities as runtime;
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    for legacy in [false, true] {
        prepare_hosts();
        let directory = TempIdentityDirectory::new("product-close");
        let recovered = product_recovered_identity(&directory);
        let lease = runtime::authorize(super::runtime_contract::LOCAL_STORAGE).unwrap();
        if legacy {
            let request = identity_ffi::IdentityDestroyRequestV1 {
                struct_size: size_of::<identity_ffi::IdentityDestroyRequestV1>() as u32,
                abi_version: identity_ffi::ABI_VERSION,
                reserved: 0,
                handle: recovered.identity_handle,
            };
            assert_eq!(unsafe { identity_ffi::identity_destroy(&request) }, Ok(()));
        } else {
            assert_eq!(
                close_identity(recovered.identity_handle),
                NativeError::Ok.code()
            );
        }
        assert_eq!(runtime::snapshot(), identity_ffi::CAPABILITIES);
        assert!(lease.revalidate().is_err());
    }
}

#[cfg(any(target_os = "android", target_os = "windows"))]
fn product_recovered_identity(directory: &TempIdentityDirectory) -> DurableIdentityResultV1 {
    let created = create_identity(directory).unwrap();
    assert_eq!(
        close_identity(created.identity_handle),
        NativeError::Ok.code()
    );
    // Real store operations with synthetic host keys test proof lifecycle only,
    // not platform hardware or successful peer communication.
    super::encrypted_store_runtime_probe::probe_encrypted_store(
        &directory.path.join("runtime-probe.sqlite3"),
    )
    .unwrap();
    let path = directory.utf8();
    let request = DurableIdentityRecoverRequestV1 {
        struct_size: size_of::<DurableIdentityRecoverRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        directory_path: path.as_ptr(),
        directory_path_len: path.len(),
    };
    let mut result = dirty_result();
    assert_eq!(
        unsafe { cvt_secure_communication_durable_identity_recover(&request, &mut result) },
        NativeError::Ok.code()
    );
    assert_ne!(
        super::runtime_capabilities::snapshot() & identity_ffi::CAPABILITY_IDENTITY_RECOVERY,
        0
    );
    result
}

#[test]
fn failed_rotation_keeps_the_old_identity_anchor_and_recoverable_generation() {
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("failed-rotation");
    let created = create_identity(&directory).unwrap();
    let before = PublicFacts::from_result(&created);

    script_writes(&[TEST_WRITE_UNAVAILABLE]);
    let (code, failed) = rotate_identity_raw(created.identity_handle, 100, 200);
    assert_eq!(code, NativeError::Unavailable.code());
    assert_result_is_empty(&failed);
    assert_eq!(inspect_identity(created.identity_handle).unwrap(), before);
    assert_eq!(
        close_identity(created.identity_handle),
        NativeError::Ok.code()
    );

    let recovered = recover_identity(&directory).unwrap();
    assert_eq!(PublicFacts::from_result(&recovered), before);
    assert_eq!(
        close_identity(recovered.identity_handle),
        NativeError::Ok.code()
    );
}

#[test]
fn wrong_device_key_and_missing_live_anchor_fail_as_rollback() {
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("device-binding");
    let created = create_identity(&directory).unwrap();
    let facts = PublicFacts::from_result(&created);
    assert_eq!(
        close_identity(created.identity_handle),
        NativeError::Ok.code()
    );

    device_key_test_support::select_storage_scope(1);
    let (wrong_device_code, wrong_device) = recover_identity_raw(&directory);
    assert_eq!(wrong_device_code, NativeError::RollbackDetected.code());
    assert_result_is_empty(&wrong_device);

    device_key_test_support::select_storage_scope(0);
    let recovered = recover_identity(&directory).unwrap();
    assert_eq!(PublicFacts::from_result(&recovered), facts);
    reset_test_host();
    enable_keyed_storage();
    let (inspect_code, inspect_result) = inspect_identity_raw(recovered.identity_handle);
    assert_eq!(inspect_code, NativeError::RollbackDetected.code());
    assert_result_is_empty(&inspect_result);
    assert_eq!(
        close_identity(recovered.identity_handle),
        NativeError::Ok.code()
    );
}

#[test]
fn restoring_an_old_identity_slot_cannot_match_the_promoted_anchor() {
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("old-slot");
    let created = create_identity(&directory).unwrap();
    assert_eq!(
        close_identity(created.identity_handle),
        NativeError::Ok.code()
    );
    let old_slot = fs::read(directory.path.join("records.a.cvs2")).unwrap();

    let recovered = recover_identity(&directory).unwrap();
    let rotated = rotate_identity(recovered.identity_handle, 100, 200).unwrap();
    assert_eq!(rotated.recovery_generation, 2);
    assert_eq!(
        close_identity(recovered.identity_handle),
        NativeError::Ok.code()
    );

    fs::write(directory.path.join("records.a.cvs2"), old_slot).unwrap();
    remove_if_present(&directory.path.join("records.b.cvs2"));
    remove_if_present(&directory.path.join("records.a.pending"));
    remove_if_present(&directory.path.join("records.b.pending"));
    let (code, result) = recover_identity_raw(&directory);
    assert_eq!(code, NativeError::RollbackDetected.code());
    assert_result_is_empty(&result);
}

#[test]
fn durable_identity_invitation_uses_persisted_id_and_recovers_after_reopen() {
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("invitation-reopen");
    let created = create_identity(&directory).unwrap();
    let key_package = b"durable-key-package";
    let key_package_ref = compute_key_package_ref(key_package).unwrap();
    let invitation_handle =
        create_local_invitation(created.identity_handle, key_package, key_package_ref);

    let verified = verify_invitation(invitation_handle, 2).unwrap();
    assert_eq!(
        verified.verification_flags,
        identity_ffi::INVITATION_ENVELOPE_SIGNATURE_VERIFIED
            | identity_ffi::INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
            | identity_ffi::INVITATION_VALIDITY_WINDOW_VERIFIED
            | identity_ffi::INVITATION_CERTIFICATE_LINEAGE_COMPLETE
    );
    let persisted = durable_identity_ffi::load_invitation_if_managed(
        created.identity_handle,
        &verified.invitation_id,
    )
    .unwrap()
    .unwrap();
    let persisted_facts =
        cipher_vault_secure_comm_core::secure_communication::DurableInvitationFacts::inspect(
            &persisted, 2,
        )
        .unwrap();
    assert_eq!(persisted_facts.invitation_id(), verified.invitation_id);
    assert_eq!(persisted_facts.key_package_ref(), key_package_ref);
    assert_eq!(
        unsafe {
            identity_ffi::invitation_destroy(&identity_ffi::InvitationDestroyRequestV1 {
                struct_size: size_of::<identity_ffi::InvitationDestroyRequestV1>() as u32,
                abi_version: identity_ffi::ABI_VERSION,
                reserved: 0,
                handle: invitation_handle,
            })
        },
        Ok(())
    );
    assert_eq!(
        close_identity(created.identity_handle),
        NativeError::Ok.code()
    );

    let recovered = recover_identity(&directory).unwrap();
    let recovered_bytes = durable_identity_ffi::load_invitation_if_managed(
        recovered.identity_handle,
        &verified.invitation_id,
    )
    .unwrap()
    .unwrap();
    assert!(!recovered_bytes.is_empty());
    assert!(
        durable_identity_ffi::recover_invitation_if_managed(
            recovered.identity_handle,
            &verified.invitation_id,
            101,
        )
        .is_err()
    );
    assert_eq!(
        close_identity(recovered.identity_handle),
        NativeError::Ok.code()
    );
}

#[test]
fn legacy_recovery_export_rejects_a_durable_handle_before_reading_caller_key() {
    let _checkpoint_guard = lock_test_host();
    let _device_guard = device_key_test_support::lock_state();
    prepare_hosts();
    let directory = TempIdentityDirectory::new("legacy-recovery-boundary");
    let created = create_identity(&directory).unwrap();

    let mut output_length = usize::MAX;
    let request = identity_ffi::IdentityRecoveryExportRequestV1 {
        struct_size: size_of::<identity_ffi::IdentityRecoveryExportRequestV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        identity_handle: created.identity_handle,
        // A durable handle must be rejected before this caller-owned key is
        // read.  Keeping it null makes that ordering observable in the test.
        recovery_key: std::ptr::null(),
        recovery_key_len: 0,
        output: std::ptr::null_mut(),
        output_capacity: 0,
        output_length: &mut output_length,
    };
    assert_eq!(
        unsafe { identity_ffi::identity_recovery_export(&request) },
        Err(NativeError::Unavailable)
    );
    assert_eq!(output_length, 0);
    assert_eq!(
        close_identity(created.identity_handle),
        NativeError::Ok.code()
    );
}

fn prepare_hosts() {
    reset_test_host();
    test_host_handle();
    enable_keyed_storage();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    device_key_test_support::select_storage_scope(0);
}

fn create_local_invitation(
    identity_handle: u64,
    key_package: &[u8],
    key_package_ref: [u8; 32],
) -> u64 {
    let request = identity_ffi::InvitationCreateRequestV1 {
        struct_size: size_of::<identity_ffi::InvitationCreateRequestV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        identity_handle,
        key_package_ref: key_package_ref.as_ptr(),
        key_package: key_package.as_ptr(),
        key_package_len: key_package.len(),
        created_slot: 2,
        expires_slot: 100,
        capabilities: 0,
        transport_offer: std::ptr::null(),
        transport_offer_len: 0,
    };
    let mut result = identity_ffi::InvitationCreateResultV1 {
        struct_size: size_of::<identity_ffi::InvitationCreateResultV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        handle: 0,
    };
    unsafe { identity_ffi::invitation_create(&request, &mut result) }.unwrap();
    result.handle
}

fn verify_invitation(
    invitation_handle: u64,
    current_slot: u64,
) -> NativeResult<identity_ffi::InvitationVerificationResultV1> {
    let request = identity_ffi::InvitationVerifyRequestV1 {
        struct_size: size_of::<identity_ffi::InvitationVerifyRequestV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        invitation_handle,
        current_slot,
    };
    let mut result = identity_ffi::InvitationVerificationResultV1 {
        struct_size: size_of::<identity_ffi::InvitationVerificationResultV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        certificate_serial: 0,
        invitation_id: [0; 16],
        key_package_ref: [0; 32],
        root_public_key: [0; 32],
        certificate_hash: [0; 32],
        predecessor_hash: [0; 32],
        mls_leaf_signature_public_key: [0; 32],
        key_package_hash: [0; 32],
        suite_id: 0,
        reserved_u16: 0,
        verification_flags: 0,
    };
    unsafe { identity_ffi::invitation_verify(&request, &mut result) }?;
    Ok(result)
}

fn create_identity(directory: &TempIdentityDirectory) -> NativeResult<DurableIdentityResultV1> {
    let (code, result) = create_identity_raw(directory);
    if code == NativeError::Ok.code() {
        Ok(result)
    } else {
        Err(error_from_code(code))
    }
}

fn create_identity_raw(directory: &TempIdentityDirectory) -> (i32, DurableIdentityResultV1) {
    let path = directory.utf8();
    let request = DurableIdentityCreateRequestV1 {
        struct_size: size_of::<DurableIdentityCreateRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        directory_path: path.as_ptr(),
        directory_path_len: path.len(),
        not_before_slot: 1,
        not_after_slot: 100,
    };
    let mut result = dirty_result();
    // Candidate host tests exercise the internal operation, not product admission.
    let code = unsafe { durable_identity_ffi::create(&request, &mut result) }.code();
    (code, result)
}

fn recover_identity(directory: &TempIdentityDirectory) -> NativeResult<DurableIdentityResultV1> {
    let (code, result) = recover_identity_raw(directory);
    if code == NativeError::Ok.code() {
        Ok(result)
    } else {
        Err(error_from_code(code))
    }
}

fn recover_identity_raw(directory: &TempIdentityDirectory) -> (i32, DurableIdentityResultV1) {
    let path = directory.utf8();
    let request = DurableIdentityRecoverRequestV1 {
        struct_size: size_of::<DurableIdentityRecoverRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        directory_path: path.as_ptr(),
        directory_path_len: path.len(),
    };
    let mut result = dirty_result();
    // Candidate host tests exercise the internal operation, not product admission.
    let code = unsafe { durable_identity_ffi::recover(&request, &mut result) }.code();
    (code, result)
}

fn inspect_identity(handle: u64) -> NativeResult<PublicFacts> {
    let (code, result) = inspect_identity_raw(handle);
    if code == NativeError::Ok.code() {
        Ok(PublicFacts::from_result(&result))
    } else {
        Err(error_from_code(code))
    }
}

fn inspect_identity_raw(handle: u64) -> (i32, DurableIdentityResultV1) {
    let request = identity_request(handle);
    let mut result = dirty_result();
    // Candidate host tests exercise the internal operation, not product admission.
    let code = unsafe { durable_identity_ffi::inspect(&request, &mut result) }.code();
    (code, result)
}

fn rotate_identity(
    handle: u64,
    not_before_slot: u64,
    not_after_slot: u64,
) -> NativeResult<DurableIdentityResultV1> {
    let (code, result) = rotate_identity_raw(handle, not_before_slot, not_after_slot);
    if code == NativeError::Ok.code() {
        Ok(result)
    } else {
        Err(error_from_code(code))
    }
}

fn rotate_identity_raw(
    handle: u64,
    not_before_slot: u64,
    not_after_slot: u64,
) -> (i32, DurableIdentityResultV1) {
    let request = DurableIdentityRotateRequestV1 {
        struct_size: size_of::<DurableIdentityRotateRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        identity_handle: handle,
        not_before_slot,
        not_after_slot,
    };
    let mut result = dirty_result();
    // Candidate host tests exercise the internal operation, not product admission.
    let code = unsafe { durable_identity_ffi::rotate(&request, &mut result) }.code();
    (code, result)
}

fn close_identity(handle: u64) -> i32 {
    let request = identity_request(handle);
    unsafe { cvt_secure_communication_durable_identity_close(&request) }
}

fn identity_request(identity_handle: u64) -> DurableIdentityRequestV1 {
    DurableIdentityRequestV1 {
        struct_size: size_of::<DurableIdentityRequestV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        identity_handle,
    }
}

fn dirty_result() -> DurableIdentityResultV1 {
    DurableIdentityResultV1 {
        struct_size: size_of::<DurableIdentityResultV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        identity_handle: u64::MAX,
        recovery_generation: u64::MAX,
        certificate_serial: u64::MAX,
        root_public_key: [1; 32],
        mls_leaf_signature_public_key: [2; 32],
        certificate_hash: [3; 32],
    }
}

fn assert_result_is_empty(result: &DurableIdentityResultV1) {
    assert_eq!(result.identity_handle, 0);
    assert_eq!(result.recovery_generation, 0);
    assert_eq!(result.certificate_serial, 0);
    assert_eq!(result.root_public_key, [0; 32]);
    assert_eq!(result.mls_leaf_signature_public_key, [0; 32]);
    assert_eq!(result.certificate_hash, [0; 32]);
}

fn assert_nonzero_facts(facts: PublicFacts) {
    assert!(facts.root.iter().any(|byte| *byte != 0));
    assert!(facts.leaf.iter().any(|byte| *byte != 0));
    assert!(facts.certificate_hash.iter().any(|byte| *byte != 0));
}

fn assert_certificate_export_uses_durable_lookup(handle: u64) {
    let mut output = [0_u8; 512];
    let mut output_length = 0_usize;
    let request = identity_ffi::IdentityExportRequestV1 {
        struct_size: size_of::<identity_ffi::IdentityExportRequestV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
        output_length: &mut output_length,
    };
    assert_eq!(
        unsafe { identity_ffi::identity_export_certificate(&request) },
        Ok(())
    );
    assert!(output_length > 0);
}

fn remove_if_present(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("failed to remove {}: {error}", path.display()),
    }
}

fn error_from_code(code: i32) -> NativeError {
    match code {
        1 => NativeError::NullPointer,
        2 => NativeError::InvalidLength,
        3 => NativeError::UnsupportedAlgorithm,
        4 => NativeError::InvalidParameter,
        5 => NativeError::CryptoFailure,
        6 => NativeError::ThreadPoolFailure,
        7 => NativeError::AuthenticationFailed,
        8 => NativeError::BufferTooSmall,
        9 => NativeError::InvalidHandle,
        10 => NativeError::InternalPanic,
        11 => NativeError::MemoryLockUnavailable,
        12 => NativeError::Unavailable,
        13 => NativeError::Conflict,
        14 => NativeError::NotFound,
        15 => NativeError::RollbackDetected,
        16 => NativeError::StorageCorrupt,
        _ => panic!("unexpected native error code {code}"),
    }
}
