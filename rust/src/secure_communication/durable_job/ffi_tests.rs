#![cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]

use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cipher_vault_secure_comm_core::secure_communication::{
    DeviceIdentity,
    openmls_provider::{OpenMlsSession, SessionRole},
    provision_first_device,
};

use self::abi_helpers::*;
use super::abi::*;
use super::executor;
use crate::error::NativeError;
use crate::protected_secret;
use crate::secure_communication::checkpoint_host::tests::{
    TEST_WRITE_UNAVAILABLE, enable_keyed_storage, lock_test_host, reset_test_host, script_writes,
    test_host_handle,
};
use crate::secure_communication::device_key_host::test_support as device_key_test_support;
use crate::secure_communication::durable_checkpoint_store::recover_native_durable_provider;
use crate::secure_communication::durable_identity_ffi;
use crate::secure_communication::durable_pairing_ffi;
use crate::secure_communication::durable_pairing_ffi::TRUST_SAFETY_CODE_CONFIRMED;
use crate::secure_communication::ffi as identity_ffi;
use crate::secure_communication::limits::KEY_PACKAGE_REF_BYTES;

const ROLE_INITIATOR: u8 = 1;
const ROLE_RECIPIENT: u8 = 2;
static DATABASE_SEQUENCE: AtomicU64 = AtomicU64::new(0);
mod abi_helpers;
mod command_tests;
mod recovery_tests;

struct EndpointFacts {
    certificate: Vec<u8>,
    certificate_hash: [u8; 32],
    leaf: [u8; 32],
    root: [u8; 32],
}

struct TempIdentityDirectory {
    path: PathBuf,
}

impl TempIdentityDirectory {
    fn new(label: &str) -> Self {
        let sequence = DATABASE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self {
            path: std::env::temp_dir().join(format!(
                "cvt-durable-job-identity-{label}-{}-{sequence}",
                std::process::id()
            )),
        }
    }
}

impl Drop for TempIdentityDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

impl EndpointFacts {
    fn from_identity(identity: &DeviceIdentity) -> Self {
        Self {
            certificate: identity.certificate().encode().unwrap(),
            certificate_hash: identity.certificate().canonical_hash().unwrap(),
            leaf: identity.mls_leaf_public_key(),
            root: identity.root_public_key(),
        }
    }
}

struct RegisteredEndpoint {
    _identity_directory: TempIdentityDirectory,
    handle: u64,
    facts: EndpointFacts,
    storage_scope: u8,
    admission_handle: u64,
}

impl RegisteredEndpoint {
    fn independently_provisioned(storage_scope: u8) -> Self {
        assert_ne!(storage_scope, 0, "independent endpoint needs a test scope");
        device_key_test_support::select_storage_scope(storage_scope);
        let identity_directory = TempIdentityDirectory::new(&format!("scope-{storage_scope}"));
        let path = identity_directory
            .path
            .to_str()
            .expect("temporary identity path must be UTF-8")
            .as_bytes()
            .to_vec();
        let request = durable_identity_ffi::DurableIdentityCreateRequestV1 {
            struct_size: size_of::<durable_identity_ffi::DurableIdentityCreateRequestV1>() as u32,
            abi_version: durable_identity_ffi::ABI_VERSION,
            reserved: 0,
            directory_path: path.as_ptr(),
            directory_path_len: path.len(),
            not_before_slot: 1,
            not_after_slot: 100,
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
        unsafe { durable_identity_ffi::create(&request, &mut result) }.unwrap();
        let identity = identity_ffi::get_identity_for_session(result.identity_handle).unwrap();
        let facts = EndpointFacts {
            certificate: identity.certificate().encode().unwrap(),
            certificate_hash: identity.certificate().canonical_hash().unwrap(),
            leaf: identity.mls_leaf_public_key(),
            root: identity.root_public_key(),
        };
        Self {
            _identity_directory: identity_directory,
            handle: result.identity_handle,
            facts,
            storage_scope,
            admission_handle: 0,
        }
    }
}

impl Drop for RegisteredEndpoint {
    fn drop(&mut self) {
        if self.handle == 0 {
            return;
        }
        let request = durable_identity_ffi::DurableIdentityRequestV1 {
            struct_size: size_of::<durable_identity_ffi::DurableIdentityRequestV1>() as u32,
            abi_version: durable_identity_ffi::ABI_VERSION,
            reserved: 0,
            identity_handle: self.handle,
        };
        let _ = unsafe { durable_identity_ffi::close(&request) };
        self.handle = 0;
    }
}

struct TempDatabase {
    path: PathBuf,
}

impl TempDatabase {
    fn new(label: &str) -> Self {
        let sequence = DATABASE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "cvt-durable-job-ffi-{label}-{}-{sequence}.sqlite3",
            std::process::id()
        );
        Self {
            path: std::env::temp_dir().join(name),
        }
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        for path in [
            self.path.clone(),
            PathBuf::from(format!("{}-wal", self.path.display())),
            PathBuf::from(format!("{}-shm", self.path.display())),
        ] {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct StartSpec<'a> {
    command_id: [u8; 16],
    operation: u32,
    role: u8,
    local_identity_handle: u64,
    admission_handle: u64,
    database_path: &'a Path,
    generation: &'a [u8; 16],
    current_slot: u64,
    update_slot: u64,
    initial_epoch: u64,
    input: Option<&'a [u8]>,
    plaintext_handle: u64,
    storage_scope: u8,
}

impl<'a> StartSpec<'a> {
    fn new(
        operation: u32,
        role: u8,
        local: &'a RegisteredEndpoint,
        database_path: &'a Path,
        generation: &'a [u8; 16],
    ) -> Self {
        Self {
            command_id: if (OP_INITIATOR_BOOTSTRAP..=OP_COMMIT_ACK).contains(&operation) {
                let sequence = DATABASE_SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
                let mut id = [0; 16];
                id[..8].copy_from_slice(&sequence.to_be_bytes());
                id
            } else {
                [0; 16]
            },
            operation,
            role,
            local_identity_handle: local.handle,
            admission_handle: if operation == OP_RECIPIENT_KEY_PACKAGE {
                0
            } else {
                local.admission_handle
            },
            database_path,
            generation,
            current_slot: 0,
            update_slot: 0,
            initial_epoch: 0,
            input: None,
            plaintext_handle: 0,
            storage_scope: local.storage_scope,
        }
    }
}

struct TakenJob {
    code: i32,
    origin: Option<[u8; 160]>,
    output: Vec<u8>,
    output_length: usize,
    result: DurableJobTakeResultV1,
}

struct ActiveSession {
    _database: TempDatabase,
    database_path: PathBuf,
    generation: [u8; 16],
    recipient: RegisteredEndpoint,
    initiator: OpenMlsSession,
}

struct NativePair {
    initiator: RegisteredEndpoint,
    recipient: RegisteredEndpoint,
    initiator_database: TempDatabase,
    recipient_database: TempDatabase,
    generation: [u8; 16],
}

impl NativePair {
    fn bootstrap(label: &str, generation: [u8; 16]) -> Self {
        let first = RegisteredEndpoint::independently_provisioned(1);
        let second = RegisteredEndpoint::independently_provisioned(2);
        let (initiator, recipient) = if first.facts.certificate_hash > second.facts.certificate_hash
        {
            (first, second)
        } else {
            (second, first)
        };
        let mut pair = Self {
            initiator,
            recipient,
            initiator_database: TempDatabase::new(&format!("{label}-initiator")),
            recipient_database: TempDatabase::new(&format!("{label}-recipient")),
            generation,
        };
        pair.establish_admissions();
        let bootstrap = native_prepare_bootstrap(&pair);
        let ack = native_join_bootstrap(&pair, &bootstrap);
        native_accept_bootstrap_ack(&pair, &ack);
        pair
    }

    fn establish_admissions(&mut self) {
        let initiator_key_package = publish_key_package(
            &self.initiator,
            &self.recipient.facts,
            &self.initiator_database.path,
            &self.generation,
        );
        let invitation = create_invitation_handle(
            &self.initiator,
            &initiator_key_package.0,
            initiator_key_package.1,
            [0x71; 16],
        );
        self.recipient.admission_handle =
            bind_and_admit(&self.recipient, invitation, 10, TRUST_SAFETY_CODE_CONFIRMED);

        let (recipient_key_package, recipient_key_package_ref) = native_publish_key_package(self);
        let invitation = create_invitation_handle(
            &self.recipient,
            &recipient_key_package,
            recipient_key_package_ref,
            [0x72; 16],
        );
        self.initiator.admission_handle =
            bind_and_admit(&self.initiator, invitation, 10, TRUST_SAFETY_CODE_CONFIRMED);
    }
}

fn export_key_package_for_identity(
    identity: Arc<DeviceIdentity>,
    peer: &EndpointFacts,
    generation: &[u8; 16],
    slot: u64,
    _marker: u8,
) -> (Vec<u8>, [u8; KEY_PACKAGE_REF_BYTES]) {
    let mut session = OpenMlsSession::create_with_generation(
        identity,
        &peer.certificate,
        peer.leaf,
        peer.root,
        None,
        *generation,
        slot,
        1,
        SessionRole::Recipient,
    )
    .unwrap();
    session.export_key_package().unwrap()
}

fn create_invitation_handle(
    local: &RegisteredEndpoint,
    key_package: &[u8],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    invitation_id: [u8; 16],
) -> u64 {
    create_invitation_handle_raw(
        local.handle,
        local.storage_scope,
        key_package,
        key_package_ref,
        invitation_id,
    )
}

fn create_invitation_handle_raw(
    identity_handle: u64,
    storage_scope: u8,
    key_package: &[u8],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    invitation_id: [u8; 16],
) -> u64 {
    let _ = invitation_id;
    device_key_test_support::select_storage_scope(storage_scope);
    let request = identity_ffi::InvitationCreateRequestV1 {
        struct_size: size_of::<identity_ffi::InvitationCreateRequestV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        identity_handle,
        key_package_ref: key_package_ref.as_ptr(),
        key_package: key_package.as_ptr(),
        key_package_len: key_package.len(),
        created_slot: 10,
        expires_slot: 80,
        capabilities: 0,
        transport_offer: null(),
        transport_offer_len: 0,
    };
    let mut result = identity_ffi::InvitationCreateResultV1 {
        struct_size: size_of::<identity_ffi::InvitationCreateResultV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        handle: 0,
    };
    unsafe { identity_ffi::invitation_create(&request, &mut result) }.unwrap();
    assert_ne!(result.handle, 0);
    // A different installation receives invitation bytes, never the sender's
    // durable handle. Materialize that transfer while its key scope is active.
    let encoded = identity_ffi::clone_private_invitation(result.handle).unwrap();
    let imported = identity_ffi::import_private_invitation(encoded, 10).unwrap();
    unsafe {
        identity_ffi::invitation_destroy(&identity_ffi::InvitationDestroyRequestV1 {
            struct_size: size_of::<identity_ffi::InvitationDestroyRequestV1>() as u32,
            abi_version: identity_ffi::ABI_VERSION,
            reserved: 0,
            handle: result.handle,
        })
    }
    .unwrap();
    imported
}

fn bind_and_admit(
    local: &RegisteredEndpoint,
    invitation_handle: u64,
    current_slot: u64,
    trust_method: u8,
) -> u64 {
    device_key_test_support::select_storage_scope(local.storage_scope);
    let bind_request = durable_pairing_ffi::DurableInvitationBindRequestV1 {
        struct_size: size_of::<durable_pairing_ffi::DurableInvitationBindRequestV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        identity_handle: local.handle,
        invitation_handle,
        current_slot,
        direction: durable_pairing_ffi::DIRECTION_PEER,
        reserved_bytes: [0; 7],
    };
    let mut bind_result = dirty_pairing_result();
    unsafe { durable_pairing_ffi::bind_invitation(&bind_request, &mut bind_result) }.unwrap();
    assert_eq!(
        bind_result.handle_kind,
        durable_pairing_ffi::HANDLE_KIND_INVITATION
    );

    let admit_request = durable_pairing_ffi::DurablePeerAdmitRequestV1 {
        struct_size: size_of::<durable_pairing_ffi::DurablePeerAdmitRequestV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        invitation_handle: bind_result.pairing_handle,
        current_slot,
        trust_method,
        reserved_bytes: [0; 7],
        expected_identity_generation: bind_result.identity_generation,
        confirmed_peer_root: bind_result.root_public_key,
        confirmed_invitation_digest: bind_result.invitation_digest,
        confirmation_handle: crate::secure_communication::pairing_ceremony::confirmed_fixture(
            local.handle,
            bind_result.invitation_id,
            crate::secure_communication::PairingConfirmation {
                identity_generation: bind_result.identity_generation,
                peer_root_public_key: bind_result.root_public_key,
                invitation_digest: bind_result.invitation_digest,
            },
        ),
    };
    let mut admit_result = dirty_pairing_result();
    let code = unsafe { durable_pairing_ffi::admit_peer(&admit_request, &mut admit_result) };
    let destroy_request = durable_pairing_ffi::DurablePairingDestroyRequestV1 {
        struct_size: size_of::<durable_pairing_ffi::DurablePairingDestroyRequestV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        pairing_handle: bind_result.pairing_handle,
    };
    let _ = unsafe { durable_pairing_ffi::destroy(&destroy_request) };
    unsafe {
        identity_ffi::invitation_destroy(&identity_ffi::InvitationDestroyRequestV1 {
            struct_size: size_of::<identity_ffi::InvitationDestroyRequestV1>() as u32,
            abi_version: identity_ffi::ABI_VERSION,
            reserved: 0,
            handle: invitation_handle,
        })
    }
    .unwrap();
    code.unwrap();
    assert_eq!(
        admit_result.handle_kind,
        durable_pairing_ffi::HANDLE_KIND_ADMISSION
    );
    admit_result.pairing_handle
}

fn dirty_pairing_result() -> durable_pairing_ffi::DurablePairingResultV1 {
    durable_pairing_ffi::DurablePairingResultV1 {
        struct_size: size_of::<durable_pairing_ffi::DurablePairingResultV1>() as u32,
        abi_version: durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        pairing_handle: 0,
        identity_generation: 0,
        certificate_serial: 0,
        invitation_id: [0; 16],
        admission_id: [0; 16],
        key_package_ref: [0; 32],
        key_package_hash: [0; 32],
        root_public_key: [0; 32],
        certificate_hash: [0; 32],
        mls_leaf_signature_public_key: [0; 32],
        suite_id: 0,
        trust_method: 0,
        handle_kind: 0,
        verification_flags: 0,
        invitation_digest: [0; 32],
        binding_digest: [0; 32],
    }
}

#[test]
fn c_abi_runs_durable_bootstrap_protected_messages_and_exact_recovery() {
    let _checkpoint_guard = lock_test_host();
    let _device_key_guard = device_key_test_support::lock_state();
    reset_test_host();
    test_host_handle();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    enable_keyed_storage();

    let mut session = bootstrap_session();
    assert_protected_inbound(&mut session);
    assert_protected_outbound(&mut session);
    assert_exact_recovery_token(&session);
}

#[test]
fn c_abi_cancel_reports_each_linearized_disposition() {
    let queued = executor::insert_cancellation_fixture(STATUS_QUEUED).unwrap();
    assert_eq!(cancel_job(queued), CANCEL_ACCEPTED);
    assert_eq!(cancel_job(queued), CANCEL_ALREADY_REQUESTED);
    assert!(executor::get(queued).unwrap().begin().unwrap().is_none());
    assert_eq!(cancel_job(queued), CANCEL_TERMINAL);
    assert_eq!(destroy_job(queued), NativeError::Ok.code());

    let committing = executor::insert_cancellation_fixture(STATUS_RUNNING).unwrap();
    executor::get(committing).unwrap().begin_commit().unwrap();
    assert_eq!(cancel_job(committing), CANCEL_TOO_LATE);
    assert_eq!(destroy_job(committing), NativeError::Ok.code());
}

#[test]
fn c_abi_runs_both_native_roles_through_commit_ack_epochs() {
    let _checkpoint_guard = lock_test_host();
    let _device_key_guard = device_key_test_support::lock_state();
    reset_test_host();
    test_host_handle();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    enable_keyed_storage();

    let pair = NativePair::bootstrap("epochs", [0x65; 16]);

    let first_commit = native_prepare_commit(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
    );
    let first_ack = native_receive_commit(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        &first_commit,
        13,
    );
    native_accept_commit_ack(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        &first_ack,
        13,
    );
    let second_commit = native_prepare_commit(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        14,
    );
    let second_ack = native_receive_commit(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        &second_commit,
        15,
    );
    native_accept_commit_ack(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        &second_ack,
        15,
    );
}

#[test]
fn c_abi_rejects_commit_and_ack_replays_without_advancing_twice() {
    let _checkpoint_guard = lock_test_host();
    let _device_key_guard = device_key_test_support::lock_state();
    reset_test_host();
    test_host_handle();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    enable_keyed_storage();

    let pair = NativePair::bootstrap("replay", [0x67; 16]);
    let commit = native_prepare_commit(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
    );
    let ack = native_receive_commit(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        &commit,
        13,
    );

    assert_wire_job_fails(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        OP_COMMIT_RECEIVE,
        &commit,
        13,
        13,
        NativeError::CommunicationReplay,
    );
    native_accept_commit_ack(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        &ack,
        13,
    );
    assert_wire_job_fails(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        OP_COMMIT_ACK,
        &ack,
        13,
        0,
        NativeError::CommunicationReplay,
    );
}

#[test]
fn c_abi_rolls_back_out_of_order_receive_and_recovers_exact_outbox() {
    let _checkpoint_guard = lock_test_host();
    let _device_key_guard = device_key_test_support::lock_state();
    reset_test_host();
    test_host_handle();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    enable_keyed_storage();

    let pair = NativePair::bootstrap("out-of-order", [0x68; 16]);
    let commit = native_prepare_commit(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
    );
    let ack = native_receive_commit(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        &commit,
        13,
    );
    let outbound = native_send_application(
        &pair.recipient,
        &pair.initiator.facts,
        &pair.recipient_database.path,
        &pair.generation,
        ROLE_RECIPIENT,
        13,
        b"future epoch private message",
    );
    assert_exact_outbox(
        &pair.recipient,
        &pair.recipient_database.path,
        &pair.generation,
        outbound.result.primary_object_id,
        &outbound.output,
    );

    assert_wire_job_fails(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        OP_APPLICATION_RECEIVE,
        &outbound.output,
        13,
        0,
        NativeError::Conflict,
    );
    native_accept_commit_ack(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        &ack,
        13,
    );
    assert_protected_receive(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        14,
        &outbound.output,
        b"future epoch private message",
    );
}

#[test]
fn c_abi_transaction_failure_preserves_session_anchor_and_existing_outbox() {
    let _checkpoint_guard = lock_test_host();
    let _device_key_guard = device_key_test_support::lock_state();
    reset_test_host();
    test_host_handle();
    device_key_test_support::configure(0);
    device_key_test_support::host_handle();
    enable_keyed_storage();

    let pair = NativePair::bootstrap("transaction-failure", [0x69; 16]);
    let baseline = native_send_application(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
        b"committed before injected failure",
    );
    let before = native_snapshot_export(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
    );

    script_writes(&[TEST_WRITE_UNAVAILABLE]);
    let failed_handle = start_native_application_send(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
        b"must never publish",
    );
    let failed = wait_for_terminal(failed_handle);
    assert_eq!(failed.status, STATUS_FAILED);
    assert_eq!(failed.error_code, NativeError::Unavailable.code());
    assert_eq!(failed.result_flags, 0);
    assert_eq!(failed.result_bytes, 0);
    assert_eq!(
        take_job(failed_handle, 0).code,
        NativeError::InvalidHandle.code()
    );
    destroy_successful_job(failed_handle);

    let after = native_snapshot_export(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
    );
    assert_eq!(after.output, before.output);
    assert_eq!(after.result.receipt, before.result.receipt);
    assert_exact_outbox(
        &pair.initiator,
        &pair.initiator_database.path,
        &pair.generation,
        baseline.result.primary_object_id,
        &baseline.output,
    );

    let retry = native_send_application(
        &pair.initiator,
        &pair.recipient.facts,
        &pair.initiator_database.path,
        &pair.generation,
        ROLE_INITIATOR,
        12,
        b"must never publish",
    );
    assert_ne!(retry.result.receipt, before.result.receipt);
}

fn bootstrap_session() -> ActiveSession {
    let database = TempDatabase::new("workflow");
    let database_path = database.path.clone();
    let generation = [0x63; 16];
    let mut recipient = RegisteredEndpoint::independently_provisioned(1);
    let (vault_key, root_vault, initiator_device) = provision_first_device(1, 100).unwrap();
    let initiator_handle =
        identity_ffi::insert_test_identity(vault_key, root_vault, initiator_device.clone())
            .unwrap();
    let initiator_facts = EndpointFacts::from_identity(&initiator_device);
    let initiator_identity = Arc::new(initiator_device);
    let initiator_key_package = export_key_package_for_identity(
        Arc::clone(&initiator_identity),
        &recipient.facts,
        &generation,
        10,
        0x63,
    );
    let invitation = create_invitation_handle_raw(
        initiator_handle,
        0,
        &initiator_key_package.0,
        initiator_key_package.1,
        [0x64; 16],
    );
    recipient.admission_handle =
        bind_and_admit(&recipient, invitation, 10, TRUST_SAFETY_CODE_CONFIRMED);
    let destroy_request = identity_ffi::IdentityDestroyRequestV1 {
        struct_size: size_of::<identity_ffi::IdentityDestroyRequestV1>() as u32,
        abi_version: identity_ffi::ABI_VERSION,
        reserved: 0,
        handle: initiator_handle,
    };
    unsafe { identity_ffi::identity_destroy(&destroy_request) }.unwrap();

    let (key_package, key_package_ref) =
        publish_key_package(&recipient, &initiator_facts, &database_path, &generation);
    let mut initiator = OpenMlsSession::create_with_generation(
        initiator_identity,
        &recipient.facts.certificate,
        recipient.facts.leaf,
        recipient.facts.root,
        None,
        generation,
        10,
        1,
        SessionRole::Initiator,
    )
    .unwrap();
    let invitation_id = [0x64; 16];
    let (bootstrap, _, _) = initiator
        .prepare_bootstrap(&key_package, invitation_id, key_package_ref)
        .unwrap();
    let ack = join_recipient(
        &recipient,
        &initiator_facts,
        &database_path,
        &generation,
        &bootstrap,
    );
    initiator.receive_bootstrap_ack(&ack).unwrap();
    ActiveSession {
        _database: database,
        database_path,
        generation,
        recipient,
        initiator,
    }
}

fn publish_key_package(
    recipient: &RegisteredEndpoint,
    _initiator: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
) -> (Vec<u8>, [u8; 32]) {
    let mut spec = StartSpec::new(
        OP_RECIPIENT_KEY_PACKAGE,
        ROLE_RECIPIENT,
        recipient,
        database,
        generation,
    );
    spec.current_slot = 10;
    spec.initial_epoch = 1;
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_ne!(completed.result_flags & RESULT_HAS_KEY_PACKAGE_REF, 0);
    assert_eq!(cancel_job(handle), CANCEL_TERMINAL);

    let short = take_job(handle, 0);
    assert_eq!(short.code, NativeError::BufferTooSmall.code());
    assert!(short.output_length > 0);
    let taken = take_job(handle, short.output_length);
    assert_eq!(taken.code, NativeError::Ok.code());
    assert_eq!(taken.output_length, taken.output.len());
    assert_ne!(taken.result.key_package_ref, [0; 32]);
    assert_eq!(
        take_job(handle, taken.output_length).code,
        NativeError::InvalidHandle.code()
    );
    assert_eq!(poll_job(handle).status, STATUS_RESULT_TAKEN);
    assert_eq!(destroy_job(handle), NativeError::Ok.code());
    assert_eq!(destroy_job(handle), NativeError::Ok.code());
    (taken.output, taken.result.key_package_ref)
}

fn join_recipient(
    recipient: &RegisteredEndpoint,
    _initiator: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    bootstrap: &[u8],
) -> Vec<u8> {
    let mut spec = StartSpec::new(
        OP_RECIPIENT_JOIN,
        ROLE_RECIPIENT,
        recipient,
        database,
        generation,
    );
    spec.current_slot = 10;
    spec.update_slot = 11;
    spec.input = Some(bootstrap);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    let taken = take_job(handle, completed.result_bytes as usize);
    assert_eq!(taken.code, NativeError::Ok.code());
    assert_ne!(
        taken.result.result_flags & RESULT_HAS_SECONDARY_OBJECT_ID,
        0
    );
    assert_eq!(destroy_job(handle), NativeError::Ok.code());
    taken.output
}

fn native_publish_key_package(pair: &NativePair) -> (Vec<u8>, [u8; 32]) {
    let mut spec = StartSpec::new(
        OP_RECIPIENT_KEY_PACKAGE,
        ROLE_RECIPIENT,
        &pair.recipient,
        &pair.recipient_database.path,
        &pair.generation,
    );
    spec.current_slot = 10;
    spec.initial_epoch = 1;
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    let taken = take_success(handle, completed.result_bytes as usize);
    let key_package_ref = taken.result.key_package_ref;
    assert_ne!(key_package_ref, [0; 32]);
    destroy_successful_job(handle);
    (taken.output, key_package_ref)
}

fn native_prepare_bootstrap(pair: &NativePair) -> Vec<u8> {
    let mut spec = StartSpec::new(
        OP_INITIATOR_BOOTSTRAP,
        1,
        &pair.initiator,
        &pair.initiator_database.path,
        &pair.generation,
    );
    spec.current_slot = 10;
    spec.initial_epoch = 1;
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(
        completed.status, STATUS_SUCCEEDED,
        "initiator bootstrap failed: error={} phase={} flags={} bytes={}",
        completed.error_code, completed.phase, completed.result_flags, completed.result_bytes
    );
    assert_ne!(completed.result_flags & RESULT_HAS_PROTOCOL_DIGEST, 0);
    let taken = take_success(handle, completed.result_bytes as usize);
    destroy_successful_job(handle);
    taken.output
}

fn native_join_bootstrap(pair: &NativePair, bootstrap: &[u8]) -> Vec<u8> {
    let mut spec = StartSpec::new(
        OP_RECIPIENT_JOIN,
        ROLE_RECIPIENT,
        &pair.recipient,
        &pair.recipient_database.path,
        &pair.generation,
    );
    spec.current_slot = 10;
    spec.update_slot = 11;
    spec.input = Some(bootstrap);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    let taken = take_success(handle, completed.result_bytes as usize);
    destroy_successful_job(handle);
    taken.output
}

fn native_accept_bootstrap_ack(pair: &NativePair, ack: &[u8]) {
    let mut spec = StartSpec::new(
        OP_INITIATOR_BOOTSTRAP_ACK,
        1,
        &pair.initiator,
        &pair.initiator_database.path,
        &pair.generation,
    );
    spec.current_slot = 11;
    spec.input = Some(ack);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(completed.result_bytes, 0);
    let _ = take_success(handle, 0);
    destroy_successful_job(handle);
}

fn native_prepare_commit(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    slot: u64,
) -> Vec<u8> {
    let mut spec = StartSpec::new(OP_COMMIT_PREPARE, role, local, database, generation);
    spec.current_slot = slot;
    spec.update_slot = slot;
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(completed.result_flags & RESULT_HAS_EPOCH, RESULT_HAS_EPOCH);
    let taken = take_success(handle, completed.result_bytes as usize);
    destroy_successful_job(handle);
    taken.output
}

fn native_receive_commit(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    commit: &[u8],
    slot: u64,
) -> Vec<u8> {
    let mut spec = StartSpec::new(OP_COMMIT_RECEIVE, role, local, database, generation);
    spec.current_slot = slot;
    spec.update_slot = slot;
    spec.input = Some(commit);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(
        completed.result_flags & RESULT_HAS_SECONDARY_OBJECT_ID,
        RESULT_HAS_SECONDARY_OBJECT_ID
    );
    let taken = take_success(handle, completed.result_bytes as usize);
    destroy_successful_job(handle);
    taken.output
}

fn native_accept_commit_ack(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    ack: &[u8],
    slot: u64,
) {
    let mut spec = StartSpec::new(OP_COMMIT_ACK, role, local, database, generation);
    spec.current_slot = slot;
    spec.input = Some(ack);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    let _ = take_success(handle, 0);
    destroy_successful_job(handle);
}

#[expect(
    clippy::too_many_arguments,
    reason = "the helper mirrors the complete durable wire-job trust boundary"
)]
fn assert_wire_job_fails(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    operation: u32,
    wire: &[u8],
    current_slot: u64,
    update_slot: u64,
    expected: NativeError,
) {
    let handle = start_native_wire_job(
        local,
        _peer,
        database,
        generation,
        role,
        operation,
        wire,
        current_slot,
        update_slot,
    );
    let failed = wait_for_terminal(handle);
    assert_eq!(failed.status, STATUS_FAILED);
    assert_eq!(failed.error_code, expected.code());
    assert_eq!(failed.result_flags, 0);
    assert_eq!(failed.result_bytes, 0);
    assert_eq!(take_job(handle, 0).code, NativeError::InvalidHandle.code());
    destroy_successful_job(handle);
}

#[expect(
    clippy::too_many_arguments,
    reason = "the helper mirrors the complete durable wire-job trust boundary"
)]
fn start_native_wire_job(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    operation: u32,
    wire: &[u8],
    current_slot: u64,
    update_slot: u64,
) -> u64 {
    let mut spec = StartSpec::new(operation, role, local, database, generation);
    spec.current_slot = current_slot;
    spec.update_slot = update_slot;
    spec.input = Some(wire);
    start_job(spec)
}

fn native_send_application(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    current_slot: u64,
    plaintext: &[u8],
) -> TakenJob {
    let handle = start_native_application_send(
        local,
        _peer,
        database,
        generation,
        role,
        current_slot,
        plaintext,
    );
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    let taken = take_success(handle, completed.result_bytes as usize);
    assert_ne!(taken.result.result_flags & RESULT_HAS_PRIMARY_OBJECT_ID, 0);
    destroy_successful_job(handle);
    taken
}

fn start_native_application_send(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    current_slot: u64,
    plaintext: &[u8],
) -> u64 {
    let mut plaintext_handle = 0;
    let mut protection = 0;
    protected_secret::create_credential_utf8(
        plaintext.as_ptr(),
        plaintext.len(),
        plaintext.len(),
        &mut plaintext_handle,
        &mut protection,
    )
    .unwrap();
    assert_ne!(protection, 0);
    let mut spec = StartSpec::new(OP_APPLICATION_SEND, role, local, database, generation);
    spec.current_slot = current_slot;
    spec.plaintext_handle = plaintext_handle;
    let handle = start_job(spec);
    protected_secret::destroy(plaintext_handle).unwrap();
    handle
}

fn native_snapshot_export(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    current_slot: u64,
) -> TakenJob {
    let mut spec = StartSpec::new(OP_SNAPSHOT_EXPORT, role, local, database, generation);
    spec.current_slot = current_slot;
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(completed.result_bytes as usize, RECOVERY_TOKEN_BYTES);
    let taken = take_success(handle, RECOVERY_TOKEN_BYTES);
    assert_ne!(taken.result.result_flags & RESULT_IS_RECOVERY_TOKEN, 0);
    destroy_successful_job(handle);
    taken
}

#[expect(
    clippy::too_many_arguments,
    reason = "the helper mirrors the complete protected-receive trust boundary"
)]
fn assert_protected_receive(
    local: &RegisteredEndpoint,
    _peer: &EndpointFacts,
    database: &Path,
    generation: &[u8; 16],
    role: u8,
    current_slot: u64,
    wire: &[u8],
    expected_plaintext: &[u8],
) {
    let handle = start_native_wire_job(
        local,
        _peer,
        database,
        generation,
        role,
        OP_APPLICATION_RECEIVE,
        wire,
        current_slot,
        0,
    );
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(completed.result_bytes, 0);
    assert_ne!(completed.result_flags & RESULT_HAS_PROTECTED_MESSAGE, 0);
    let taken = take_success(handle, 0);
    let protected_handle = taken.result.protected_message_handle;
    assert_ne!(protected_handle, 0);
    protected_secret::with_credential_bytes(protected_handle, |plaintext| {
        assert_eq!(plaintext, expected_plaintext);
        Ok(())
    })
    .unwrap();
    protected_secret::destroy(protected_handle).unwrap();
    destroy_successful_job(handle);
}

fn assert_exact_outbox(
    endpoint: &RegisteredEndpoint,
    database: &Path,
    generation: &[u8; 16],
    object_id: [u8; 32],
    expected_wire: &[u8],
) {
    device_key_test_support::select_storage_scope(endpoint.storage_scope);
    let coordinator = recover_native_durable_provider(database).unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    assert_eq!(
        transaction
            .provider()
            .load_outbox_exact(generation, &object_id)
            .unwrap(),
        Some(expected_wire.to_vec())
    );
    transaction.abort().unwrap();
}

fn assert_protected_inbound(session: &mut ActiveSession) {
    let plaintext = b"ffi protected inbound";
    let wire = session.initiator.send_at(plaintext, 12).unwrap();
    let mut spec = session_spec(session, OP_APPLICATION_RECEIVE, ROLE_RECIPIENT);
    spec.current_slot = 12;
    spec.input = Some(&wire);
    let handle = start_job(spec);
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(completed.result_bytes, 0);
    assert_ne!(completed.result_flags & RESULT_HAS_PROTECTED_MESSAGE, 0);

    let taken = take_job(handle, 0);
    assert_eq!(taken.code, NativeError::Ok.code());
    assert_eq!(taken.output_length, 0);
    assert_ne!(taken.result.protected_message_handle, 0);
    assert_eq!(
        taken.result.protected_message_length,
        plaintext.len() as u64
    );
    protected_secret::with_credential_bytes(taken.result.protected_message_handle, |opened| {
        assert_eq!(opened, plaintext);
        Ok(())
    })
    .unwrap();
    protected_secret::destroy(taken.result.protected_message_handle).unwrap();
    assert_eq!(destroy_job(handle), NativeError::Ok.code());
}

fn assert_protected_outbound(session: &mut ActiveSession) {
    let plaintext = b"ffi protected outbound";
    let mut plaintext_handle = 0;
    let mut protection = 0;
    protected_secret::create_credential_utf8(
        plaintext.as_ptr(),
        plaintext.len(),
        plaintext.len(),
        &mut plaintext_handle,
        &mut protection,
    )
    .unwrap();
    assert_ne!(protection, 0);

    let mut spec = session_spec(session, OP_APPLICATION_SEND, ROLE_RECIPIENT);
    spec.current_slot = 12;
    spec.plaintext_handle = plaintext_handle;
    let handle = start_job(spec);
    protected_secret::destroy(plaintext_handle).unwrap();
    let completed = wait_for_terminal(handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    let taken = take_job(handle, completed.result_bytes as usize);
    assert_eq!(taken.code, NativeError::Ok.code());
    assert_eq!(
        &*session.initiator.receive(&taken.output).unwrap(),
        plaintext
    );
    assert_eq!(destroy_job(handle), NativeError::Ok.code());
}

fn assert_exact_recovery_token(session: &ActiveSession) {
    let mut export = session_spec(session, OP_SNAPSHOT_EXPORT, ROLE_RECIPIENT);
    export.current_slot = 12;
    let export_handle = start_job(export);
    let completed = wait_for_terminal(export_handle);
    assert_eq!(completed.status, STATUS_SUCCEEDED);
    assert_eq!(completed.result_bytes as usize, RECOVERY_TOKEN_BYTES);
    let token = take_job(export_handle, RECOVERY_TOKEN_BYTES);
    assert_eq!(token.code, NativeError::Ok.code());
    assert_ne!(token.result.result_flags & RESULT_IS_RECOVERY_TOKEN, 0);
    assert_eq!(destroy_job(export_handle), NativeError::Ok.code());

    let restore_handle = start_restore(session, &token.output);
    assert_eq!(wait_for_terminal(restore_handle).status, STATUS_SUCCEEDED);
    assert_eq!(take_job(restore_handle, 0).code, NativeError::Ok.code());
    assert_eq!(destroy_job(restore_handle), NativeError::Ok.code());

    let mut tampered = token.output;
    tampered[RECOVERY_TOKEN_BYTES / 2] ^= 1;
    let tampered_handle = start_restore(session, &tampered);
    let failed = wait_for_terminal(tampered_handle);
    assert_eq!(failed.status, STATUS_FAILED);
    assert_eq!(failed.error_code, NativeError::AuthenticationFailed.code());
    assert_eq!(destroy_job(tampered_handle), NativeError::Ok.code());
}

fn start_restore(session: &ActiveSession, token: &[u8]) -> u64 {
    let mut restore = session_spec(session, OP_SNAPSHOT_RESTORE, ROLE_RECIPIENT);
    restore.current_slot = 12;
    restore.input = Some(token);
    start_job(restore)
}

fn session_spec<'a>(session: &'a ActiveSession, operation: u32, role: u8) -> StartSpec<'a> {
    StartSpec::new(
        operation,
        role,
        &session.recipient,
        &session.database_path,
        &session.generation,
    )
}
