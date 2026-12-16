//! Bounded native file streaming. Only ciphertext is staged on disk; the
//! manifest and cancellation state live in the anchored encrypted record.
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{AttachmentManifestV1, MAX_MANIFEST_BYTES};
use crate::secure_communication::limits::{AEAD_TAG_BYTES, MAX_ATTACHMENT_SPOOL_BYTES};
use crate::secure_communication::{
    DurableEncryptedRecordStore, FileDurabilityBarrier, RecordDomain, RetentionPolicy,
    RollbackAnchorStore, SecureCommunicationError as Error, SecureResult, StdFileDurabilityBarrier,
};

const RECORD: [u8; 16] = *b"cvt.attachment02";
// Local encrypted record only. The wire manifest and FFI transfer direction
// remain unchanged. Older readers reject this state rather than replay it.
const RETRY_MANIFEST: u8 = 4;
const PREFIX: &[u8] = b"CVTAM1:";
const BUNDLE: &[u8; 8] = b"CVTATT1\0";

mod budget;
mod network;
use budget::{ImportBudget, admit_spool};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AttachmentTransferStatus {
    Sending = 1,
    Receiving = 2,
    Cancelled = 3,
}

pub struct AttachmentTransfer<A: RollbackAnchorStore> {
    store: DurableEncryptedRecordStore<A>,
    directory: PathBuf,
    manifest: AttachmentManifestV1,
    status: AttachmentTransferStatus,
    manifest_pending: bool,
    received_chunks: BTreeSet<u64>,
    next_unverified_chunk: u64,
}

impl<A: RollbackAnchorStore> AttachmentTransfer<A> {
    /// A source is snapshotted once. Retries read the original ciphertext,
    /// never reopen/re-encrypt mutable source bytes under a reused nonce.
    pub fn prepare(
        mut store: DurableEncryptedRecordStore<A>,
        directory: &Path,
        source: &Path,
        chunk_size: u32,
        cancelled: impl Fn() -> bool,
    ) -> SecureResult<Self> {
        if store.record_count() != 0 {
            return Err(Error::Conflict);
        }
        let mut input = open_source(source)?;
        let metadata = input.metadata().map_err(io)?;
        if !metadata.is_file() {
            return Err(Error::InvalidParameter);
        }
        let name = source
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or(Error::InvalidParameter)?;
        let mut manifest = AttachmentManifestV1::generate(
            metadata.len(),
            chunk_size,
            name,
            "application/octet-stream",
            RetentionPolicy::Persistent,
        )?;
        admit_spool(&manifest, MAX_ATTACHMENT_SPOOL_BYTES)?;
        let directory = require_directory(directory)?;
        // An interrupted preparation has no committed manifest and must use
        // a fresh directory/key; existing ciphertext files are never replaced.
        let mut hash = Sha256::new();
        for index in 0..manifest.chunk_count {
            if cancelled() {
                return Err(Error::InvalidState);
            }
            let mut bytes = Zeroizing::new(vec![0; manifest.expected_chunk_len(index)?]);
            input.read_exact(&mut bytes).map_err(io)?;
            hash.update(&*bytes);
            let sealed = manifest.seal_chunk(index, &bytes)?;
            write_new(&chunk_path(&directory, index), &sealed)?;
        }
        let mut excess = [0; 1];
        if input.read(&mut excess).map_err(io)? != 0
            || input.metadata().map_err(io)?.len() != metadata.len()
            || input.metadata().map_err(io)?.modified().ok() != metadata.modified().ok()
        {
            return Err(Error::Conflict);
        }
        if cancelled() {
            return Err(Error::InvalidState);
        }
        manifest.plaintext_sha256 = hash.finalize().into();
        persist(&mut store, &manifest, AttachmentTransferStatus::Sending)?;
        Ok(Self {
            store,
            directory,
            manifest,
            status: AttachmentTransferStatus::Sending,
            manifest_pending: false,
            received_chunks: BTreeSet::new(),
            next_unverified_chunk: 0,
        })
    }

    /// Input has already been decrypted by the native MLS receive job. The
    /// ASCII envelope permits existing protected native UTF-8 message handles
    /// without ever projecting the secret manifest into the Dart heap.
    pub fn receive(
        mut store: DurableEncryptedRecordStore<A>,
        directory: &Path,
        protected_payload: &[u8],
    ) -> SecureResult<Self> {
        let manifest = decode_payload(protected_payload)?;
        admit_spool(&manifest, MAX_ATTACHMENT_SPOOL_BYTES)?;
        if manifest.retention != RetentionPolicy::Persistent {
            return Err(Error::InvalidParameter);
        }
        let directory = require_directory(directory)?;
        if store.record_count() != 0 {
            let existing = Self::recover(store, &directory)?;
            if existing.status != AttachmentTransferStatus::Receiving
                || existing.manifest != manifest
            {
                return Err(Error::Conflict);
            }
            return Ok(existing);
        }
        persist(&mut store, &manifest, AttachmentTransferStatus::Receiving)?;
        Ok(Self {
            store,
            directory,
            manifest,
            status: AttachmentTransferStatus::Receiving,
            manifest_pending: false,
            received_chunks: BTreeSet::new(),
            next_unverified_chunk: 0,
        })
    }

    pub fn recover(
        mut store: DurableEncryptedRecordStore<A>,
        directory: &Path,
    ) -> SecureResult<Self> {
        let directory = require_directory(directory)?;
        let record = store.get(RecordDomain::Attachment, &RECORD)?;
        let status = match record.first().copied() {
            Some(1 | RETRY_MANIFEST) => AttachmentTransferStatus::Sending,
            Some(2) => AttachmentTransferStatus::Receiving,
            Some(3) => return Err(Error::AlreadyConsumed),
            _ => return Err(Error::StorageCorrupt),
        };
        let manifest = AttachmentManifestV1::decode(&record[1..])?;
        admit_spool(&manifest, MAX_ATTACHMENT_SPOOL_BYTES)?;
        Ok(Self {
            store,
            directory,
            manifest,
            status,
            manifest_pending: record[0] == RETRY_MANIFEST,
            received_chunks: BTreeSet::new(),
            next_unverified_chunk: 0,
        })
    }

    pub fn status(&self) -> AttachmentTransferStatus {
        self.status
    }
    pub fn manifest_pending(&self) -> bool {
        self.status == AttachmentTransferStatus::Sending && self.manifest_pending
    }

    pub fn set_manifest_pending(&mut self, pending: bool) -> SecureResult {
        self.require_status(AttachmentTransferStatus::Sending)?;
        if self.manifest_pending == pending {
            return Err(Error::Conflict);
        }
        let mut bytes = Zeroizing::new(vec![if pending {
            RETRY_MANIFEST
        } else {
            AttachmentTransferStatus::Sending as u8
        }]);
        let manifest = Zeroizing::new(self.manifest.encode_for_encrypted_payload()?);
        bytes.extend_from_slice(&manifest);
        self.store
            .put_or_replace(RecordDomain::Attachment, RECORD, &bytes)?;
        self.manifest_pending = pending;
        Ok(())
    }

    /// The caller holds the exclusive store lock. A cancelled record remains
    /// anchored permanently. An empty receiver can still accept a later retry.
    pub fn inactive(store: &mut DurableEncryptedRecordStore<A>) -> SecureResult<bool> {
        store.verify_anchor()?;
        if store.record_count() == 0 {
            return Ok(true);
        }
        let record = store.get(RecordDomain::Attachment, &RECORD)?;
        Ok(record.as_slice() == [AttachmentTransferStatus::Cancelled as u8])
    }
    pub fn declared_length(&self) -> u64 {
        self.manifest.declared_length
    }
    pub fn chunk_count(&self) -> u64 {
        self.manifest.chunk_count
    }
    pub fn file_id(&self) -> [u8; 16] {
        self.manifest.file_id
    }
    pub fn chunk_size(&self) -> u32 {
        self.manifest.chunk_size
    }

    /// Secret-bearing bytes: native callers may only create a protected
    /// source handle or pass these directly into the MLS transaction.
    pub fn protected_manifest_payload(&mut self) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.require_status(AttachmentTransferStatus::Sending)?;
        let bytes = Zeroizing::new(self.manifest.encode_for_encrypted_payload()?);
        let mut output = Zeroizing::new(Vec::with_capacity(PREFIX.len() + bytes.len() * 2));
        output.extend_from_slice(PREFIX);
        for byte in &*bytes {
            output.push(hex(byte >> 4));
            output.push(hex(byte & 15));
        }
        Ok(output)
    }

    pub fn read_ciphertext(&mut self, index: u64) -> SecureResult<Vec<u8>> {
        self.require_status(AttachmentTransferStatus::Sending)?;
        let ciphertext = read_chunk(&self.directory, &self.manifest, index)?;
        self.manifest.open_chunk(index, &ciphertext)?;
        Ok(ciphertext)
    }

    /// Duplicate chunks are admitted only as exact ciphertext retries. Each
    /// successful write is flushed before it is reported to the caller.
    pub fn accept_ciphertext(&mut self, index: u64, ciphertext: &[u8]) -> SecureResult {
        self.require_status(AttachmentTransferStatus::Receiving)?;
        self.manifest.open_chunk(index, ciphertext)?;
        let path = chunk_path(&self.directory, index);
        match write_new(&path, ciphertext) {
            Ok(()) => {
                self.received_chunks.insert(index);
                Ok(())
            }
            Err(Error::Conflict) => {
                let previous = read_chunk(&self.directory, &self.manifest, index)?;
                if previous == ciphertext {
                    self.received_chunks.insert(index);
                    Ok(())
                } else {
                    Err(Error::Conflict)
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Authenticate each existing chunk once per open transfer. Cached entries
    /// are progress hints only; export always authenticates the spool again.
    pub fn next_missing_chunk(&mut self) -> SecureResult<u64> {
        self.require_status(AttachmentTransferStatus::Receiving)?;
        while self.next_unverified_chunk < self.manifest.chunk_count {
            if !self.has_received_chunk(self.next_unverified_chunk)? {
                return Ok(self.next_unverified_chunk);
            }
            self.next_unverified_chunk += 1;
        }
        Ok(self.manifest.chunk_count)
    }

    pub fn has_received_chunk(&mut self, index: u64) -> SecureResult<bool> {
        self.require_status(AttachmentTransferStatus::Receiving)?;
        self.manifest.expected_chunk_len(index)?;
        if self.received_chunks.contains(&index) {
            return Ok(true);
        }
        match read_chunk(&self.directory, &self.manifest, index) {
            Ok(bytes) => {
                self.manifest.open_chunk(index, &bytes)?;
                self.received_chunks.insert(index);
                Ok(true)
            }
            Err(Error::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// Export is the explicit user-approved plaintext destination. Verify
    /// every chunk and the entire hash before creating it; never overwrite.
    pub fn export_plaintext(
        &mut self,
        destination: &Path,
        cancelled: impl Fn() -> bool,
    ) -> SecureResult {
        self.require_status(AttachmentTransferStatus::Receiving)?;
        self.verify_stream(&cancelled)?;
        if cancelled() {
            return Err(Error::InvalidState);
        }
        publish_export(destination, &cancelled, |output| {
            self.write_plaintext(output, &cancelled)
        })
    }

    pub fn cancel(&mut self) -> SecureResult {
        self.store.verify_anchor()?;
        self.store.put_or_replace(
            RecordDomain::Attachment,
            RECORD,
            &[AttachmentTransferStatus::Cancelled as u8],
        )?;
        self.status = AttachmentTransferStatus::Cancelled;
        Ok(())
    }

    pub fn export_ciphertext_bundle(
        &mut self,
        destination: &Path,
        cancelled: impl Fn() -> bool,
    ) -> SecureResult {
        self.require_status(AttachmentTransferStatus::Sending)?;
        publish_export(destination, &cancelled, |output| {
            self.write_bundle(output, &cancelled)
        })
    }

    pub fn import_ciphertext_bundle(
        &mut self,
        source: &Path,
        cancelled: impl Fn() -> bool,
    ) -> SecureResult {
        self.import_with_budget(source, &cancelled, ImportBudget::standard())
    }

    fn import_with_budget(
        &mut self,
        source: &Path,
        cancelled: &impl Fn() -> bool,
        budget: ImportBudget,
    ) -> SecureResult {
        admit_spool(&self.manifest, budget.maximum_spool_bytes)?;
        budget.check(cancelled)?;
        self.require_status(AttachmentTransferStatus::Receiving)?;
        budget.check(cancelled)?;
        let mut input = File::open(source).map_err(io)?;
        let expected = self
            .manifest
            .chunk_count
            .checked_mul(AEAD_TAG_BYTES as u64)
            .and_then(|tags| tags.checked_add(self.manifest.declared_length))
            .and_then(|bytes| bytes.checked_add(32))
            .ok_or(Error::InvalidLength)?;
        let metadata = input.metadata().map_err(io)?;
        if !metadata.is_file() || metadata.len() != expected {
            return Err(Error::InvalidLength);
        }
        budget.check(cancelled)?;
        let mut header = [0; 32];
        input.read_exact(&mut header).map_err(io)?;
        if &header[..8] != BUNDLE
            || header[8..24] != self.manifest.file_id
            || header[24..] != self.manifest.chunk_count.to_be_bytes()
        {
            return Err(Error::AuthenticationFailed);
        }
        for index in 0..self.manifest.chunk_count {
            budget.check(cancelled)?;
            let mut ciphertext = vec![0; self.manifest.expected_chunk_len(index)? + AEAD_TAG_BYTES];
            input.read_exact(&mut ciphertext).map_err(io)?;
            budget.check(cancelled)?;
            self.accept_ciphertext(index, &ciphertext)?;
            budget.check(cancelled)?;
        }
        self.verify_import_stream(cancelled, &budget)
    }

    fn verify_import_stream(
        &self,
        cancelled: &impl Fn() -> bool,
        budget: &ImportBudget,
    ) -> SecureResult {
        let mut hash = Sha256::new();
        for index in 0..self.manifest.chunk_count {
            budget.check(cancelled)?;
            let ciphertext = read_chunk(&self.directory, &self.manifest, index)?;
            budget.check(cancelled)?;
            let plaintext = self.manifest.open_chunk(index, &ciphertext)?;
            hash.update(&*plaintext);
            budget.check(cancelled)?;
        }
        if hash.finalize().as_slice() != self.manifest.plaintext_sha256 {
            return Err(Error::AuthenticationFailed);
        }
        budget.check(cancelled)
    }

    fn write_bundle(&mut self, output: &mut File, cancelled: &impl Fn() -> bool) -> SecureResult {
        output.write_all(BUNDLE).map_err(io)?;
        output.write_all(&self.manifest.file_id).map_err(io)?;
        output
            .write_all(&self.manifest.chunk_count.to_be_bytes())
            .map_err(io)?;
        for index in 0..self.manifest.chunk_count {
            if cancelled() {
                return Err(Error::InvalidState);
            }
            output
                .write_all(&self.read_ciphertext(index)?)
                .map_err(io)?;
        }
        output.sync_all().map_err(io)
    }

    fn require_status(&mut self, expected: AttachmentTransferStatus) -> SecureResult {
        self.store.verify_anchor()?;
        if self.status != expected {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    fn verify_stream(&self, cancelled: &impl Fn() -> bool) -> SecureResult {
        let mut hash = Sha256::new();
        for index in 0..self.manifest.chunk_count {
            if cancelled() {
                return Err(Error::InvalidState);
            }
            let ciphertext = read_chunk(&self.directory, &self.manifest, index)?;
            let plaintext = self.manifest.open_chunk(index, &ciphertext)?;
            hash.update(&*plaintext);
        }
        if hash.finalize().as_slice() != self.manifest.plaintext_sha256 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(())
    }

    fn write_plaintext(&self, output: &mut File, cancelled: &impl Fn() -> bool) -> SecureResult {
        let mut hash = Sha256::new();
        for index in 0..self.manifest.chunk_count {
            if cancelled() {
                return Err(Error::InvalidState);
            }
            let ciphertext = read_chunk(&self.directory, &self.manifest, index)?;
            let plaintext = self.manifest.open_chunk(index, &ciphertext)?;
            hash.update(&*plaintext);
            output.write_all(&plaintext).map_err(io)?;
        }
        if hash.finalize().as_slice() != self.manifest.plaintext_sha256 {
            return Err(Error::AuthenticationFailed);
        }
        output.sync_all().map_err(io)
    }
}

pub(super) fn decode_payload(bytes: &[u8]) -> SecureResult<AttachmentManifestV1> {
    let encoded = bytes.strip_prefix(PREFIX).ok_or(Error::InvalidParameter)?;
    if encoded.len() > MAX_MANIFEST_BYTES * 2 || !encoded.len().is_multiple_of(2) {
        return Err(Error::InvalidLength);
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(encoded.len() / 2));
    for pair in encoded.as_chunks::<2>().0 {
        decoded.push(unhex(pair[0])? << 4 | unhex(pair[1])?);
    }
    AttachmentManifestV1::decode(&decoded)
}

fn hex(value: u8) -> u8 {
    b"0123456789abcdef"[value as usize]
}
fn unhex(value: u8) -> SecureResult<u8> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(Error::NonCanonical),
    }
}

fn persist<A: RollbackAnchorStore>(
    store: &mut DurableEncryptedRecordStore<A>,
    manifest: &AttachmentManifestV1,
    status: AttachmentTransferStatus,
) -> SecureResult {
    let mut bytes = Zeroizing::new(vec![status as u8]);
    let manifest = Zeroizing::new(manifest.encode_for_encrypted_payload()?);
    bytes.extend_from_slice(&manifest);
    store.put_or_replace(RecordDomain::Attachment, RECORD, &bytes)
}

fn require_directory(directory: &Path) -> SecureResult<PathBuf> {
    if !directory.is_absolute() || !fs::symlink_metadata(directory).map_err(io)?.is_dir() {
        return Err(Error::InvalidParameter);
    }
    directory.canonicalize().map_err(io)
}
fn chunk_path(directory: &Path, index: u64) -> PathBuf {
    directory.join(format!("chunk-{index:016x}.cvtc"))
}
fn read_chunk(
    directory: &Path,
    manifest: &AttachmentManifestV1,
    index: u64,
) -> SecureResult<Vec<u8>> {
    let expected = manifest.expected_chunk_len(index)? + 16;
    let path = chunk_path(directory, index);
    let metadata = fs::symlink_metadata(&path).map_err(io)?;
    if !metadata.is_file() || metadata.len() != expected as u64 {
        return Err(Error::StorageCorrupt);
    }
    let mut file = File::open(path).map_err(io)?;
    let mut bytes = vec![0; expected];
    file.read_exact(&mut bytes).map_err(io)?;
    Ok(bytes)
}
fn publish_export(
    destination: &Path,
    cancelled: &impl Fn() -> bool,
    write: impl FnOnce(&mut File) -> SecureResult,
) -> SecureResult {
    let parent = destination.parent().ok_or(Error::InvalidParameter)?;
    let mut staged = tempfile::Builder::new()
        .prefix(".cvt-attachment-")
        .suffix(".pending")
        .tempfile_in(parent)
        .map_err(io)?;
    write(staged.as_file_mut())?;
    if cancelled() {
        return Err(Error::InvalidState);
    }
    staged
        .persist_noclobber(destination)
        .map_err(|e| io(e.error))?;
    Ok(())
}

fn open_source(path: &Path) -> SecureResult<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    options.open(path).map_err(io)
}
fn write_new(path: &Path, bytes: &[u8]) -> SecureResult {
    if path.try_exists().map_err(io)? {
        return Err(Error::Conflict);
    }
    let mut random = [0; 16];
    getrandom::getrandom(&mut random).map_err(|_| Error::RandomFailure)?;
    let name = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let pending = path.with_extension(format!("{name}.pending"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)
        .map_err(io)?;
    let result = (|| {
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        // Link publication is atomic and never replaces another file. A
        // crash before publication leaves only an ignored ciphertext temp.
        fs::hard_link(&pending, path).map_err(io)?;
        StdFileDurabilityBarrier.sync_directory(path.parent().ok_or(Error::InvalidParameter)?)
    })();
    drop(file);
    let _ = fs::remove_file(pending);
    result
}
fn io(error: std::io::Error) -> Error {
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => Error::Conflict,
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::Unavailable,
    }
}

#[cfg(test)]
mod tests;
