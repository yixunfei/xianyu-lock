//! Behavioural tests for the opaque durable pairing ABI.
//!
//! These tests exercise the candidate registry boundary only. They do not
//! promote the candidate provider or any platform capability into the product
//! capability mask.

use std::mem::size_of;

use super::durable_pairing_ffi::*;
use crate::error::NativeError;

#[cfg(not(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
)))]
#[test]
fn pairing_operations_are_unavailable_without_the_complete_candidate_gate() {
    let request = DurableInvitationBindRequestV1 {
        struct_size: size_of::<DurableInvitationBindRequestV1>() as u32,
        abi_version: DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        identity_handle: 1,
        invitation_handle: 1,
        current_slot: 1,
        direction: DIRECTION_PEER,
        reserved_bytes: [0; 7],
    };
    let mut result = dirty_result();
    assert_eq!(
        unsafe { bind_invitation(&request, &mut result) },
        Err(NativeError::Unavailable)
    );
    assert_result_is_empty(&result);
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
mod candidate_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use crate::error::NativeResult;
    use crate::secure_communication::ffi::{
        INVITATION_CERTIFICATE_LINEAGE_COMPLETE, INVITATION_CERTIFICATE_SIGNATURE_VERIFIED,
        INVITATION_ENVELOPE_SIGNATURE_VERIFIED, INVITATION_MLS_LEAF_KEY_BOUND,
        INVITATION_TRUST_ANCHOR_VERIFIED, INVITATION_VALIDITY_WINDOW_VERIFIED,
    };

    use cipher_vault_secure_comm_core::secure_communication::{
        DeviceIdentity,
        openmls_provider::{OpenMlsSession, SessionRole},
        provision_first_device,
    };

    use super::super::checkpoint_host::tests::{
        enable_keyed_storage, lock_test_host, reset_test_host, test_host_handle,
    };
    use super::super::device_key_host::test_support as device_key_test_support;
    use super::super::durable_identity_ffi;
    use super::super::ffi as identity_ffi;

    static PATH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new(label: &str) -> Self {
            let sequence = PATH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cvt-durable-pairing-{label}-{}-{sequence}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }

        fn bytes(&self) -> Vec<u8> {
            self.0
                .to_str()
                .expect("test path must be UTF-8")
                .as_bytes()
                .to_vec()
        }
    }

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct LocalIdentity {
        _directory: TempDirectory,
        handle: u64,
    }

    impl LocalIdentity {
        fn create(label: &str) -> Self {
            device_key_test_support::select_storage_scope(0);
            let directory = TempDirectory::new(label);
            let path = directory.bytes();
            let request = durable_identity_ffi::DurableIdentityCreateRequestV1 {
                struct_size: size_of::<durable_identity_ffi::DurableIdentityCreateRequestV1>()
                    as u32,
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
            assert_eq!(
                unsafe { durable_identity_ffi::create(&request, &mut result) },
                Ok(())
            );
            Self {
                _directory: directory,
                handle: result.identity_handle,
            }
        }

        fn identity(&self) -> Arc<DeviceIdentity> {
            identity_ffi::get_identity_for_session(self.handle).unwrap()
        }
    }

    impl Drop for LocalIdentity {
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

    struct PairingFixture {
        local: LocalIdentity,
        peer_handle: u64,
        invitation_handle: u64,
    }

    impl PairingFixture {
        fn new(label: &str) -> Self {
            let local = LocalIdentity::create(label);
            let local_identity = local.identity();
            let (vault_key, root_vault, peer_device) = provision_first_device(1, 100).unwrap();
            let peer_handle =
                identity_ffi::insert_test_identity(vault_key, root_vault, peer_device).unwrap();
            let peer_identity = identity_ffi::get_identity_for_session(peer_handle).unwrap();
            let mut session = OpenMlsSession::create_with_generation(
                Arc::clone(&peer_identity),
                &local_identity.certificate().encode().unwrap(),
                local_identity.mls_leaf_public_key(),
                local_identity.root_public_key(),
                None,
                [0x41; 16],
                10,
                1,
                SessionRole::Recipient,
            )
            .unwrap();
            let (key_package, key_package_ref) = session.export_key_package().unwrap();
            let invitation_handle = create_invitation(peer_handle, &key_package, key_package_ref);
            Self {
                local,
                peer_handle,
                invitation_handle,
            }
        }
    }

    impl Drop for PairingFixture {
        fn drop(&mut self) {
            if self.invitation_handle != 0 {
                let request = identity_ffi::InvitationDestroyRequestV1 {
                    struct_size: size_of::<identity_ffi::InvitationDestroyRequestV1>() as u32,
                    abi_version: identity_ffi::ABI_VERSION,
                    reserved: 0,
                    handle: self.invitation_handle,
                };
                let _ = unsafe { identity_ffi::invitation_destroy(&request) };
                self.invitation_handle = 0;
            }
            if self.peer_handle != 0 {
                let request = identity_ffi::IdentityDestroyRequestV1 {
                    struct_size: size_of::<identity_ffi::IdentityDestroyRequestV1>() as u32,
                    abi_version: identity_ffi::ABI_VERSION,
                    reserved: 0,
                    handle: self.peer_handle,
                };
                let _ = unsafe { identity_ffi::identity_destroy(&request) };
                self.peer_handle = 0;
            }
        }
    }

    fn prepare_hosts() {
        reset_test_host();
        test_host_handle();
        enable_keyed_storage();
        device_key_test_support::configure(0);
        device_key_test_support::host_handle();
        device_key_test_support::select_storage_scope(0);
    }

    fn create_invitation(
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
            created_slot: 10,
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
        assert_eq!(
            unsafe { identity_ffi::invitation_create(&request, &mut result) },
            Ok(())
        );
        result.handle
    }

    fn bind(fixture: &PairingFixture) -> DurablePairingResultV1 {
        device_key_test_support::select_storage_scope(0);
        let request = DurableInvitationBindRequestV1 {
            struct_size: size_of::<DurableInvitationBindRequestV1>() as u32,
            abi_version: DURABLE_PAIRING_ABI_VERSION,
            reserved: 0,
            identity_handle: fixture.local.handle,
            invitation_handle: fixture.invitation_handle,
            current_slot: 10,
            direction: DIRECTION_PEER,
            reserved_bytes: [0; 7],
        };
        let mut result = dirty_result();
        assert_eq!(unsafe { bind_invitation(&request, &mut result) }, Ok(()));
        assert_eq!(result.handle_kind, HANDLE_KIND_INVITATION);
        result
    }

    fn admit(invitation_handle: u64) -> DurablePairingResultV1 {
        let mut facts = dirty_result();
        unsafe {
            inspect(
                &DurablePairingInspectRequestV1 {
                    struct_size: size_of::<DurablePairingInspectRequestV1>() as u32,
                    abi_version: DURABLE_PAIRING_ABI_VERSION,
                    reserved: 0,
                    pairing_handle: invitation_handle,
                    current_slot: 10,
                },
                &mut facts,
            )
        }
        .unwrap();
        let request = DurablePeerAdmitRequestV1 {
            struct_size: size_of::<DurablePeerAdmitRequestV1>() as u32,
            abi_version: DURABLE_PAIRING_ABI_VERSION,
            reserved: 0,
            invitation_handle,
            current_slot: 10,
            trust_method: TRUST_SAFETY_CODE_CONFIRMED,
            reserved_bytes: [0; 7],
            expected_identity_generation: facts.identity_generation,
            confirmed_peer_root: facts.root_public_key,
            confirmed_invitation_digest: facts.invitation_digest,
            confirmation_handle: confirmation_fixture(&facts),
        };
        let mut result = dirty_result();
        assert_eq!(unsafe { admit_peer(&request, &mut result) }, Ok(()));
        assert_eq!(result.handle_kind, HANDLE_KIND_ADMISSION);
        result
    }

    fn confirmation_fixture(facts: &DurablePairingResultV1) -> u64 {
        let (identity, invitation) = invitation_key(facts.pairing_handle).unwrap();
        crate::secure_communication::pairing_ceremony::confirmed_fixture(
            identity,
            invitation,
            crate::secure_communication::PairingConfirmation {
                identity_generation: facts.identity_generation,
                peer_root_public_key: facts.root_public_key,
                invitation_digest: facts.invitation_digest,
            },
        )
    }

    fn destroy(handle: u64) -> NativeResult {
        let request = DurablePairingDestroyRequestV1 {
            struct_size: size_of::<DurablePairingDestroyRequestV1>() as u32,
            abi_version: DURABLE_PAIRING_ABI_VERSION,
            reserved: 0,
            pairing_handle: handle,
        };
        unsafe { super::destroy(&request) }
    }

    #[test]
    fn invalid_stale_and_destroyed_pairing_handles_fail_closed() {
        let _checkpoint_guard = lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        prepare_hosts();
        let fixture = PairingFixture::new("invalid");
        let mut result = dirty_result();
        let inspect = DurablePairingInspectRequestV1 {
            struct_size: size_of::<DurablePairingInspectRequestV1>() as u32,
            abi_version: DURABLE_PAIRING_ABI_VERSION,
            reserved: 0,
            pairing_handle: u64::MAX,
            current_slot: 10,
        };
        assert_eq!(
            unsafe { super::inspect(&inspect, &mut result) },
            Err(NativeError::InvalidHandle)
        );
        assert_result_is_empty(&result);

        let bound = bind(&fixture);
        assert_eq!(destroy(bound.pairing_handle), Ok(()));
        assert_eq!(destroy(bound.pairing_handle), Ok(()));
        let mut after_destroy = dirty_result();
        let inspect = DurablePairingInspectRequestV1 {
            pairing_handle: bound.pairing_handle,
            ..inspect
        };
        assert_eq!(
            unsafe { super::inspect(&inspect, &mut after_destroy) },
            Err(NativeError::InvalidHandle)
        );
        assert_result_is_empty(&after_destroy);
    }

    #[test]
    fn duplicate_bind_and_admit_are_idempotent_and_return_same_handles() {
        let _checkpoint_guard = lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        prepare_hosts();
        let fixture = PairingFixture::new("idempotent");
        let first = bind(&fixture);
        let second = bind(&fixture);
        assert_eq!(first.pairing_handle, second.pairing_handle);
        assert_eq!(first.invitation_id, second.invitation_id);
        assert_eq!(first.key_package_ref, second.key_package_ref);

        let first_admission = admit(first.pairing_handle);
        let second_admission = admit(second.pairing_handle);
        assert_eq!(
            first_admission.pairing_handle,
            second_admission.pairing_handle
        );
        assert_eq!(first_admission.admission_id, second_admission.admission_id);
        assert_eq!(
            first_admission.verification_flags,
            INVITATION_ENVELOPE_SIGNATURE_VERIFIED
                | INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
                | INVITATION_VALIDITY_WINDOW_VERIFIED
                | INVITATION_CERTIFICATE_LINEAGE_COMPLETE
                | INVITATION_MLS_LEAF_KEY_BOUND
                | INVITATION_TRUST_ANCHOR_VERIFIED
        );
        assert_eq!(destroy(first.pairing_handle), Ok(()));
        assert_eq!(destroy(first_admission.pairing_handle), Ok(()));
    }

    #[test]
    fn confirmation_mismatch_and_stale_generation_reset_result_without_admission() {
        let _checkpoint_guard = lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        prepare_hosts();
        let fixture = PairingFixture::new("confirmation");
        let facts = bind(&fixture);
        for field in 0..3 {
            let mut request = DurablePeerAdmitRequestV1 {
                struct_size: size_of::<DurablePeerAdmitRequestV1>() as u32,
                abi_version: DURABLE_PAIRING_ABI_VERSION,
                reserved: 0,
                invitation_handle: facts.pairing_handle,
                current_slot: 10,
                trust_method: TRUST_SAFETY_CODE_CONFIRMED,
                reserved_bytes: [0; 7],
                expected_identity_generation: facts.identity_generation,
                confirmed_peer_root: facts.root_public_key,
                confirmed_invitation_digest: facts.invitation_digest,
                confirmation_handle: confirmation_fixture(&facts),
            };
            match field {
                0 => request.confirmed_peer_root[0] ^= 1,
                1 => request.confirmed_invitation_digest[0] ^= 1,
                _ => request.expected_identity_generation += 1,
            }
            let mut result = dirty_result();
            assert!(unsafe { admit_peer(&request, &mut result) }.is_err());
            assert_result_is_empty(&result);
        }
        let admission = admit(facts.pairing_handle);
        assert_ne!(admission.admission_id, [0; 16]);
    }

    #[test]
    fn admission_lease_survives_identity_close_until_worker_release() {
        let _checkpoint_guard = lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        prepare_hosts();
        let mut fixture = PairingFixture::new("lease");
        let invitation = bind(&fixture);
        let admission = admit(invitation.pairing_handle);
        let lease = super::acquire_admission_lease(admission.pairing_handle, 10).unwrap();
        let local_root = fixture.local.identity().root_public_key();
        let peer_root = identity_ffi::get_identity_for_session(fixture.peer_handle)
            .unwrap()
            .root_public_key();
        let admission_generation = admission.identity_generation;

        let close_request = durable_identity_ffi::DurableIdentityRequestV1 {
            struct_size: size_of::<durable_identity_ffi::DurableIdentityRequestV1>() as u32,
            abi_version: durable_identity_ffi::ABI_VERSION,
            reserved: 0,
            identity_handle: fixture.local.handle,
        };
        assert_eq!(
            unsafe { durable_identity_ffi::close(&close_request) },
            Ok(())
        );
        fixture.local.handle = 0;

        let mut called = false;
        lease
            .with_verified(10, |identity, context, generation| {
                called = true;
                assert_eq!(identity.root_public_key(), local_root);
                assert_eq!(context.binding().peer_root_public_key(), peer_root);
                assert_eq!(generation, admission_generation);
                Ok(())
            })
            .unwrap();
        assert!(called);
        assert_eq!(destroy(invitation.pairing_handle), Ok(()));
        assert_eq!(destroy(admission.pairing_handle), Ok(()));
    }

    #[test]
    fn admission_lease_serializes_with_identity_rotation() {
        let _checkpoint_guard = lock_test_host();
        let _device_guard = device_key_test_support::lock_state();
        prepare_hosts();
        let fixture = PairingFixture::new("rotation-race");
        let invitation = bind(&fixture);
        let admission = admit(invitation.pairing_handle);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let admission_handle = admission.pairing_handle;
        let lease_thread = thread::spawn(move || {
            let lease = super::acquire_admission_lease(admission_handle, 10).unwrap();
            lease.with_verified(10, |_, _, _| {
                started_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("lease release signal");
                Ok(())
            })
        });
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("lease callback did not start");

        let identity_handle = fixture.local.handle;
        let (rotation_started_tx, rotation_started_rx) = mpsc::channel();
        let rotation_thread = thread::spawn(move || {
            rotation_started_tx.send(()).unwrap();
            let request = durable_identity_ffi::DurableIdentityRotateRequestV1 {
                struct_size: size_of::<durable_identity_ffi::DurableIdentityRotateRequestV1>()
                    as u32,
                abi_version: durable_identity_ffi::ABI_VERSION,
                reserved: 0,
                identity_handle,
                not_before_slot: 100,
                not_after_slot: 200,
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
            unsafe { durable_identity_ffi::rotate(&request, &mut result) }
        });
        rotation_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("rotation thread did not start");
        thread::sleep(Duration::from_millis(50));
        assert!(!rotation_thread.is_finished());
        release_tx.send(()).unwrap();
        lease_thread.join().unwrap().unwrap();
        assert_eq!(rotation_thread.join().unwrap(), Ok(()));
        assert_eq!(destroy(invitation.pairing_handle), Ok(()));
        assert_eq!(destroy(admission.pairing_handle), Ok(()));
    }
}

fn dirty_result() -> DurablePairingResultV1 {
    DurablePairingResultV1 {
        struct_size: size_of::<DurablePairingResultV1>() as u32,
        abi_version: DURABLE_PAIRING_ABI_VERSION,
        reserved: 0,
        pairing_handle: u64::MAX,
        identity_generation: u64::MAX,
        certificate_serial: u64::MAX,
        invitation_id: [1; 16],
        admission_id: [2; 16],
        key_package_ref: [3; 32],
        key_package_hash: [4; 32],
        root_public_key: [5; 32],
        certificate_hash: [6; 32],
        mls_leaf_signature_public_key: [7; 32],
        suite_id: u16::MAX,
        trust_method: u8::MAX,
        handle_kind: u8::MAX,
        verification_flags: u32::MAX,
        invitation_digest: [8; 32],
        binding_digest: [9; 32],
    }
}

fn assert_result_is_empty(result: &DurablePairingResultV1) {
    assert_eq!(result.pairing_handle, 0);
    assert_eq!(result.identity_generation, 0);
    assert_eq!(result.certificate_serial, 0);
    assert_eq!(result.invitation_id, [0; 16]);
    assert_eq!(result.admission_id, [0; 16]);
    assert_eq!(result.key_package_ref, [0; 32]);
    assert_eq!(result.key_package_hash, [0; 32]);
    assert_eq!(result.root_public_key, [0; 32]);
    assert_eq!(result.certificate_hash, [0; 32]);
    assert_eq!(result.mls_leaf_signature_public_key, [0; 32]);
    assert_eq!(result.suite_id, 0);
    assert_eq!(result.trust_method, 0);
    assert_eq!(result.handle_kind, 0);
    assert_eq!(result.verification_flags, 0);
    assert_eq!(result.invitation_digest, [0; 32]);
    assert_eq!(result.binding_digest, [0; 32]);
}
