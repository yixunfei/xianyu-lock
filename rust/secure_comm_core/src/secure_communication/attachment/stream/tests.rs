use super::*;
use crate::secure_communication::limits::MIN_ATTACHMENT_CHUNK_BYTES;
use crate::secure_communication::{RollbackAnchorV1, StorageRootKey};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub(super) struct Anchor(Arc<Mutex<Option<RollbackAnchorV1>>>);
impl RollbackAnchorStore for Anchor {
    fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>> {
        Ok(*self.0.lock().unwrap())
    }
    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> SecureResult {
        let mut current = self.0.lock().unwrap();
        if current.as_ref() != expected {
            return Err(Error::Conflict);
        }
        *current = Some(*replacement);
        Ok(())
    }
}
pub(super) struct Fixture {
    pub(super) directory: PathBuf,
    anchor: Anchor,
}
impl Fixture {
    pub(super) fn new() -> Self {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).unwrap();
        let directory = std::env::temp_dir().join(format!("cvt-attachment-{:x?}", random));
        fs::create_dir(&directory).unwrap();
        Self {
            directory,
            anchor: Anchor::default(),
        }
    }
    fn store(&self) -> DurableEncryptedRecordStore<Anchor> {
        DurableEncryptedRecordStore::open(
            &self.directory,
            StorageRootKey::from_bytes([13; 32]).unwrap(),
            self.anchor.clone(),
        )
        .unwrap()
    }
    pub(super) fn prepare(&self, source: &Path) -> AttachmentTransfer<Anchor> {
        AttachmentTransfer::prepare(
            self.store(),
            &self.directory,
            source,
            MIN_ATTACHMENT_CHUNK_BYTES,
            || false,
        )
        .unwrap()
    }
    pub(super) fn recover(&self) -> SecureResult<AttachmentTransfer<Anchor>> {
        AttachmentTransfer::recover(self.store(), &self.directory)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn progress_cache_recovers_out_of_order_chunks_and_export_still_authenticates() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("source.bin");
    fs::write(&path, vec![7; MIN_ATTACHMENT_CHUNK_BYTES as usize + 1]).unwrap();
    let mut send = sender.prepare(&path);
    let manifest = send.protected_manifest_payload().unwrap();
    let mut receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &manifest).unwrap();
    receive
        .accept_ciphertext(1, &send.read_ciphertext(1).unwrap())
        .unwrap();
    drop(receive);
    let mut receive = receiver.recover().unwrap();
    assert_eq!(receive.next_missing_chunk().unwrap(), 0);
    assert!(receive.has_received_chunk(1).unwrap());
    assert!(receive.has_received_chunk(2).is_err());
    receive
        .accept_ciphertext(0, &send.read_ciphertext(0).unwrap())
        .unwrap();
    assert_eq!(receive.next_missing_chunk().unwrap(), 2);
    // A positive progress hint must never authorize plaintext export.
    let path = chunk_path(&receiver.directory, 1);
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(path, bytes).unwrap();
    assert!(receive.has_received_chunk(1).unwrap());
    let output = source.directory.join("result.bin");
    assert!(receive.export_plaintext(&output, || false).is_err());
    assert!(!output.exists());
}

#[test]
fn retry_is_bound_to_the_original_transfer_and_consumed_before_resending() {
    let source = Fixture::new();
    let a = Fixture::new();
    let b = Fixture::new();
    let path = source.directory.join("source.bin");
    fs::write(&path, b"attachment").unwrap();
    assert!(AttachmentTransfer::inactive(&mut a.store()).unwrap());
    let mut first = a.prepare(&path);
    first.set_manifest_pending(true).unwrap();
    let id = first.file_id();
    drop(first);
    assert!(!AttachmentTransfer::inactive(&mut a.store()).unwrap());
    let mut second = b.prepare(&path);
    assert!(!second.manifest_pending());
    assert!(second.set_manifest_pending(false).is_err());
    drop(second);
    let mut restored = a.recover().unwrap();
    assert_eq!(restored.file_id(), id);
    assert!(restored.manifest_pending());
    restored.set_manifest_pending(false).unwrap();
    drop(restored);
    let mut consumed = a.recover().unwrap();
    assert!(!consumed.manifest_pending());
    consumed.cancel().unwrap();
    drop(consumed);
    assert!(AttachmentTransfer::inactive(&mut a.store()).unwrap());
    assert!(matches!(a.recover(), Err(Error::AlreadyConsumed)));
}

#[test]
fn sender_recovery_reuses_ciphertext_after_source_changes() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let path = source.directory.join("source.bin");
    fs::write(&path, b"0123456789abcdef!").unwrap();
    let mut transfer = sender.prepare(&path);
    let first = transfer.read_ciphertext(0).unwrap();
    let manifest = transfer.protected_manifest_payload().unwrap();
    drop(transfer);
    fs::write(path, b"modified content").unwrap();
    let mut restored = sender.recover().unwrap();
    assert_eq!(restored.read_ciphertext(0).unwrap(), first);
    assert_eq!(restored.protected_manifest_payload().unwrap(), manifest);
}

#[test]
fn receiver_partial_recovery_authenticates_retries_and_exports_only_complete_file() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("secret.bin");
    let plaintext = vec![0x61; MIN_ATTACHMENT_CHUNK_BYTES as usize + 23];
    fs::write(&path, &plaintext).unwrap();
    let mut send = sender.prepare(&path);
    let manifest = send.protected_manifest_payload().unwrap();
    let mut receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &manifest).unwrap();
    let first = send.read_ciphertext(0).unwrap();
    receive.accept_ciphertext(0, &first).unwrap();
    let output = source.directory.join("result.bin");
    assert!(receive.export_plaintext(&output, || false).is_err());
    assert!(!output.exists());
    drop(receive);
    let mut receive = receiver.recover().unwrap();
    assert_eq!(receive.next_missing_chunk().unwrap(), 1);
    receive.accept_ciphertext(0, &first).unwrap();
    let mut corrupt = first.clone();
    corrupt[0] ^= 1;
    assert_eq!(
        receive.accept_ciphertext(0, &corrupt),
        Err(Error::AuthenticationFailed)
    );
    for index in 1..send.chunk_count() {
        receive
            .accept_ciphertext(index, &send.read_ciphertext(index).unwrap())
            .unwrap();
    }
    receive.export_plaintext(&output, || false).unwrap();
    assert_eq!(fs::read(&output).unwrap(), plaintext);
    assert_eq!(
        receive.export_plaintext(&output, || false),
        Err(Error::Conflict)
    );
}

#[test]
fn cancellation_is_anchored_and_cannot_resume() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"payload").unwrap();
    let mut transfer = sender.prepare(&path);
    transfer.cancel().unwrap();
    drop(transfer);
    assert!(matches!(sender.recover(), Err(Error::AlreadyConsumed)));
}

#[test]
fn interrupted_preparation_cannot_reuse_existing_chunk_nonces() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"0123456789abcdef").unwrap();
    let calls = std::cell::Cell::new(0);
    let result = AttachmentTransfer::prepare(
        sender.store(),
        &sender.directory,
        &path,
        MIN_ATTACHMENT_CHUNK_BYTES,
        || {
            let n = calls.get();
            calls.set(n + 1);
            n > 0
        },
    );
    assert!(matches!(result, Err(Error::InvalidState)));
    assert!(sender.recover().is_err());
    let result = AttachmentTransfer::prepare(
        sender.store(),
        &sender.directory,
        &path,
        MIN_ATTACHMENT_CHUNK_BYTES,
        || false,
    );
    assert!(matches!(result, Err(Error::Conflict)));
}

#[test]
fn bundle_is_streamed_and_bound_to_the_secret_manifest() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"streamed data requiring several chunks").unwrap();
    let mut send = sender.prepare(&path);
    let payload = send.protected_manifest_payload().unwrap();
    let bundle = source.directory.join("data.cvtatt");
    send.export_ciphertext_bundle(&bundle, || false).unwrap();
    let mut receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload).unwrap();
    receive.import_ciphertext_bundle(&bundle, || false).unwrap();
    receive.import_ciphertext_bundle(&bundle, || false).unwrap();
    let output = source.directory.join("out.bin");
    receive.export_plaintext(&output, || false).unwrap();
    assert_eq!(fs::read(output).unwrap(), fs::read(path).unwrap());
    let mut corrupted = fs::read(&bundle).unwrap();
    corrupted[8] ^= 1;
    fs::write(&bundle, corrupted).unwrap();
    assert_eq!(
        receive.import_ciphertext_bundle(&bundle, || false),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn cancelled_export_creates_no_plaintext_destination() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"12345").unwrap();
    let mut send = sender.prepare(&path);
    let payload = send.protected_manifest_payload().unwrap();
    let mut receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload).unwrap();
    receive
        .accept_ciphertext(0, &send.read_ciphertext(0).unwrap())
        .unwrap();
    let output = source.directory.join("out.bin");
    assert_eq!(
        receive.export_plaintext(&output, || true),
        Err(Error::InvalidState)
    );
    assert!(!output.exists());
}

#[test]
fn repeated_manifest_recovery_preserves_existing_received_chunks() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"0123456789abcdef").unwrap();
    let mut send = sender.prepare(&path);
    let payload = send.protected_manifest_payload().unwrap();
    let mut receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload).unwrap();
    receive
        .accept_ciphertext(0, &send.read_ciphertext(0).unwrap())
        .unwrap();
    drop(receive);
    let mut restored =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload).unwrap();
    assert_eq!(restored.next_missing_chunk().unwrap(), 1);
    restored.cancel().unwrap();
    drop(restored);
    assert!(matches!(
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload),
        Err(Error::AlreadyConsumed)
    ));
}

#[test]
fn unpublished_partial_ciphertext_is_ignored_during_receive_recovery() {
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"12345").unwrap();
    let mut send = sender.prepare(&path);
    let payload = send.protected_manifest_payload().unwrap();
    let receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload).unwrap();
    drop(receive);
    fs::write(
        receiver
            .directory
            .join("chunk-0000000000000000.interrupted.pending"),
        b"partial ciphertext",
    )
    .unwrap();
    let mut restored = receiver.recover().unwrap();
    assert_eq!(restored.next_missing_chunk().unwrap(), 0);
    restored
        .accept_ciphertext(0, &send.read_ciphertext(0).unwrap())
        .unwrap();
    assert_eq!(restored.next_missing_chunk().unwrap(), 1);
}

#[test]
fn hostile_geometry_is_rejected_before_directory_io_or_manifest_persistence() {
    let receiver = Fixture::new();
    let manifest = AttachmentManifestV1::generate(
        1,
        1,
        "tiny.bin",
        "application/octet-stream",
        RetentionPolicy::Persistent,
    )
    .unwrap();
    let mut encoded = manifest.encode_for_encrypted_payload().unwrap();
    encoded[18..26].copy_from_slice(&(1024 * 1024_u64).to_be_bytes());
    encoded[30..38].copy_from_slice(&(1024 * 1024_u64).to_be_bytes());
    let mut payload = PREFIX.to_vec();
    for byte in encoded {
        payload.extend_from_slice(&[hex(byte >> 4), hex(byte & 15)]);
    }
    let nonexistent = receiver.directory.join("does-not-exist");
    assert!(matches!(
        AttachmentTransfer::receive(receiver.store(), &nonexistent, &payload),
        Err(Error::CapacityExceeded)
    ));
    assert_eq!(receiver.store().record_count(), 0);
    assert!(!nonexistent.exists());
}

#[test]
fn import_capacity_deadline_and_cancel_are_checked_before_source_io() {
    use std::time::Duration;
    let source = Fixture::new();
    let sender = Fixture::new();
    let receiver = Fixture::new();
    let path = source.directory.join("a.bin");
    fs::write(&path, b"small payload").unwrap();
    let mut send = sender.prepare(&path);
    let payload = send.protected_manifest_payload().unwrap();
    let mut receive =
        AttachmentTransfer::receive(receiver.store(), &receiver.directory, &payload).unwrap();
    let absent = source.directory.join("missing.bundle");
    assert_eq!(
        receive.import_with_budget(
            &absent,
            &|| false,
            ImportBudget::new(0, Duration::from_secs(10))
        ),
        Err(Error::CapacityExceeded)
    );
    assert_eq!(
        receive.import_with_budget(
            &absent,
            &|| false,
            ImportBudget::new(MAX_ATTACHMENT_SPOOL_BYTES, Duration::ZERO)
        ),
        Err(Error::Expired)
    );
    assert_eq!(
        receive.import_ciphertext_bundle(&absent, || true),
        Err(Error::InvalidState)
    );
    assert_eq!(receive.next_missing_chunk().unwrap(), 0);
}
