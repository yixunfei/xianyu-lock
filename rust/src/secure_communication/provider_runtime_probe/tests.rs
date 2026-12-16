use super::*;
use crate::secure_communication::{
    checkpoint_host::tests as checkpoint, device_key_host::test_support as device,
    durable_checkpoint_store::initialize_native_durable_provider, provision_first_device,
};
use cipher_vault_secure_comm_durable::{DurableProviderError, StoredLocalKeyPackage};

fn initialize_hosts() {
    checkpoint::reset_test_host();
    checkpoint::enable_keyed_storage();
    checkpoint::test_host_handle();
    device::configure(0);
    device::select_storage_scope(0);
    device::host_handle();
}

fn current_identity() -> (u64, Arc<DeviceIdentity>) {
    let slot = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60;
    let (_, _, identity) = provision_first_device(slot - 1, slot + 100).unwrap();
    (slot, Arc::new(identity))
}

#[test]
fn restarted_probe_reclaims_committed_but_uncleaned_bundles() {
    let _checkpoint_guard = checkpoint::lock_test_host();
    let _device_guard = device::lock_state();
    initialize_hosts();
    let database = ProbeDatabase::new("restart");
    let (slot, identity) = current_identity();
    let coordinator = initialize_native_durable_provider(&database.0).unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    let (bytes, reference) =
        publish_local_key_package(&transaction.openmls_provider(), Arc::clone(&identity), slot)
            .unwrap();
    transaction.commit().unwrap();
    drop(coordinator);

    let recovered = recover_native_durable_provider(&database.0).unwrap();
    verify_provider(recovered, &database.0, &[Arc::clone(&identity)]).unwrap();
    let recovered = recover_native_durable_provider(&database.0).unwrap();
    let transaction = recovered.begin_transaction().unwrap();
    assert_eq!(
        verify_local_key_package(
            &transaction.openmls_provider(),
            &identity,
            slot,
            &bytes,
            &reference,
        ),
        Err(super::super::SecureCommunicationError::AlreadyConsumed)
    );
    assert_eq!(transaction.discard_unbound_probe_key_packages().unwrap(), 0);
    transaction.abort().unwrap();
    checkpoint::reset_test_host();
}

#[test]
fn probe_cleanup_rejects_published_material_without_deleting_it() {
    let _checkpoint_guard = checkpoint::lock_test_host();
    let _device_guard = device::lock_state();
    initialize_hosts();
    let database = ProbeDatabase::new("published");
    let (slot, identity) = current_identity();
    let coordinator = initialize_native_durable_provider(&database.0).unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    let (bytes, reference) =
        publish_local_key_package(&transaction.openmls_provider(), Arc::clone(&identity), slot)
            .unwrap();
    transaction
        .stage_local_key_package(
            &[1; 16],
            &StoredLocalKeyPackage {
                certificate_hash: identity.certificate().canonical_hash().unwrap(),
                initial_epoch: 1,
                key_package_ref: reference,
                exact_bytes: bytes.clone(),
                consumed: false,
            },
        )
        .unwrap();
    transaction.commit().unwrap();
    drop(coordinator);

    let recovered = recover_native_durable_provider(&database.0).unwrap();
    let before = recovered.checkpoint().committed();
    let transaction = recovered.begin_transaction().unwrap();
    assert!(matches!(
        transaction.discard_unbound_probe_key_packages(),
        Err(DurableProviderError::Conflict)
    ));
    verify_local_key_package(
        &transaction.openmls_provider(),
        &identity,
        slot,
        &bytes,
        &reference,
    )
    .unwrap();
    transaction.abort().unwrap();
    assert_eq!(recovered.provider().current_receipt().unwrap(), before);
    checkpoint::reset_test_host();
}

struct ProbeDatabase(std::path::PathBuf);

impl ProbeDatabase {
    fn new(label: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "cvt-probe-material-{}-{label}.db",
            std::process::id()
        )))
    }
}

impl Drop for ProbeDatabase {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}
