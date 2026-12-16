//! Crash-consistent encrypted record publication.
//!
//! This module is a storage boundary, not a platform capability claim.  The
//! record payload is sealed with [`StorageRootKey`], while rollback protection
//! is delegated to an external compare-and-write anchor provider.  A local
//! file and an in-memory anchor are therefore useful for tests and host-side
//! integration only; product code must inject a platform-bound provider whose
//! durability and anti-rollback properties have been independently proven.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{MAX_RECORDS, MAX_STORE_BYTES, OBJECT_ID_BYTES};
use super::record_store::{
    MemoryEncryptedRecordStore, RecordDomain, RollbackAnchorV1, StorageRootKey,
};

mod revalidation;

const SLOT_A_NAME: &str = "records.a.cvs2";
const SLOT_B_NAME: &str = "records.b.cvs2";
const SLOT_A_PENDING_NAME: &str = "records.a.pending";
const SLOT_B_PENDING_NAME: &str = "records.b.pending";
const STORE_LOCK_NAME: &str = "records.lock";
const MAX_SNAPSHOT_BYTES: usize = MAX_STORE_BYTES + MAX_RECORDS * 128 + 512;

/// A trusted, monotonic rollback anchor.  Implementations must compare the
/// complete anchor atomically with their platform-protected value.  Returning
/// `Ok(())` before the replacement is durably committed is a provider bug.
pub trait RollbackAnchorStore {
    fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>>;

    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> SecureResult;
}

/// Filesystem durability is separated from the record logic so each platform
/// can provide a reviewed directory-entry barrier. Returning `Unavailable`
/// is safer than silently treating a flushed file as a power-loss proof.
pub trait FileDurabilityBarrier {
    fn sync_file(&self, file: &File) -> SecureResult;

    fn sync_directory(&self, directory: &Path) -> SecureResult;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StdFileDurabilityBarrier;

impl FileDurabilityBarrier for StdFileDurabilityBarrier {
    fn sync_file(&self, file: &File) -> SecureResult {
        file.sync_all().map_err(map_io)
    }

    fn sync_directory(&self, directory: &Path) -> SecureResult {
        sync_directory_with_std(directory)
    }
}

/// A bounded configuration copied into every durable snapshot.  Lowering a
/// limit after a snapshot was created is allowed; raising it never bypasses
/// the protocol-wide hard limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableStoreLimits {
    pub max_records: usize,
    pub max_bytes: usize,
}

impl Default for DurableStoreLimits {
    fn default() -> Self {
        Self {
            max_records: MAX_RECORDS,
            max_bytes: MAX_STORE_BYTES,
        }
    }
}

impl DurableStoreLimits {
    fn validate(self) -> SecureResult {
        if self.max_records == 0
            || self.max_records > MAX_RECORDS
            || self.max_bytes == 0
            || self.max_bytes > MAX_STORE_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum DurableSlot {
    A,
    B,
}

impl DurableSlot {
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

struct SlotCandidate {
    store: MemoryEncryptedRecordStore,
    slot: DurableSlot,
    pending: bool,
}

/// An operating-system backed, process-lifetime lock for one durable store.
///
/// The external rollback anchor protects against stale/copying attacks, but
/// it does not serialize two writers that point at the same directory. The
/// lock is acquired before reading the anchor or any slot and retained until
/// the store is dropped. The pathname is intentionally never removed: the OS
/// releases the descriptor lock when the owning process exits, without a
/// deletion/recreation TOCTOU window.
struct StoreLock {
    _file: File,
}

type InitialRecordFactory =
    Box<dyn FnOnce() -> SecureResult<(RecordDomain, [u8; OBJECT_ID_BYTES], Vec<u8>)>>;

impl StoreLock {
    fn acquire(directory: &Path) -> SecureResult<Self> {
        let path = directory.join(STORE_LOCK_NAME);
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true);
            let file = options.open(&path).map_err(map_lock_io)?;
            set_private_permissions(&path)?;
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if result != 0 {
                return Err(map_lock_errno(std::io::Error::last_os_error()));
            }
            Ok(Self { _file: file })
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            // A zero share mode denies subsequent opens (including delete)
            // until this handle is closed. This is the Windows equivalent of
            // a non-blocking exclusive flock for the store lifetime.
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).share_mode(0);
            let file = options.open(&path).map_err(map_lock_io)?;
            set_private_permissions(&path)?;
            Ok(Self { _file: file })
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Err(SecureCommunicationError::Unavailable)
        }
    }
}

fn map_lock_io(error: std::io::Error) -> SecureCommunicationError {
    #[cfg(windows)]
    {
        // ERROR_SHARING_VIOLATION (32) and ERROR_LOCK_VIOLATION (33) are
        // surfaced as sharing/permission errors by std and mean another
        // process currently owns this store.
        if matches!(error.raw_os_error(), Some(32 | 33)) {
            return SecureCommunicationError::Conflict;
        }
    }
    if error.kind() == std::io::ErrorKind::WouldBlock {
        SecureCommunicationError::Conflict
    } else {
        map_io(error)
    }
}

#[cfg(unix)]
fn map_lock_errno(error: std::io::Error) -> SecureCommunicationError {
    if matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN
    ) {
        SecureCommunicationError::Conflict
    } else {
        map_io(error)
    }
}

/// A file-backed encrypted record store with two-slot publication.
pub struct DurableEncryptedRecordStore<
    A: RollbackAnchorStore,
    B: FileDurabilityBarrier = StdFileDurabilityBarrier,
> {
    directory: PathBuf,
    _lock: StoreLock,
    anchor_store: A,
    store: MemoryEncryptedRecordStore,
    active_slot: DurableSlot,
    limits: DurableStoreLimits,
    durability: B,
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> core::fmt::Debug
    for DurableEncryptedRecordStore<A, B>
{
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DurableEncryptedRecordStore")
            .field("directory", &self.directory)
            .field("generation", &self.store.generation())
            .field("record_count", &self.store.record_count())
            .field("active_slot", &self.active_slot)
            .finish_non_exhaustive()
    }
}

impl<A: RollbackAnchorStore> DurableEncryptedRecordStore<A, StdFileDurabilityBarrier> {
    /// Opens an existing store or creates a generation-zero store when both
    /// the directory and the external anchor are empty.
    pub fn open(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
    ) -> SecureResult<Self> {
        Self::open_with_barrier(
            directory,
            root_key,
            anchor_store,
            DurableStoreLimits::default(),
            StdFileDurabilityBarrier,
        )
    }

    pub fn open_with_limits(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        limits: DurableStoreLimits,
    ) -> SecureResult<Self> {
        Self::open_with_barrier(
            directory,
            root_key,
            anchor_store,
            limits,
            StdFileDurabilityBarrier,
        )
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableEncryptedRecordStore<A, B> {
    pub fn open_with_barrier(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        limits: DurableStoreLimits,
        durability: B,
    ) -> SecureResult<Self> {
        Self::open_with_barrier_internal(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            None,
        )
    }

    /// Opens a store and publishes one initial record in the same first-slot
    /// commit as the external rollback anchor.  This closes the otherwise
    /// dangerous empty-store window between creating generation zero and
    /// writing an identity/contact marker: a process termination can leave
    /// either a completely empty, unanchored directory or one authenticated
    /// generation containing the complete record, never an apparently fresh
    /// store that silently mints replacement identity state.
    #[expect(
        clippy::too_many_arguments,
        reason = "the initial record is an explicit part of the durability boundary"
    )]
    pub fn open_with_initial_record(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        limits: DurableStoreLimits,
        durability: B,
        domain: RecordDomain,
        record_id: [u8; OBJECT_ID_BYTES],
        plaintext: &[u8],
    ) -> SecureResult<Self> {
        let plaintext = plaintext.to_vec();
        Self::open_or_create_with_initial_record(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            Box::new(move || Ok((domain, record_id, plaintext))),
        )
    }

    /// Opens an existing store or creates it with a lazily-built initial
    /// record. The closure is evaluated only after the process lock is held
    /// and only when the external anchor and every slot are empty. This is the
    /// constructor primitive used by identity/card registries to avoid a
    /// check-then-create race across processes.
    pub fn open_or_create_with_initial_record<F>(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        anchor_store: A,
        limits: DurableStoreLimits,
        durability: B,
        initial_record: F,
    ) -> SecureResult<Self>
    where
        F: FnOnce() -> SecureResult<(RecordDomain, [u8; OBJECT_ID_BYTES], Vec<u8>)> + 'static,
    {
        Self::open_with_barrier_internal(
            directory,
            root_key,
            anchor_store,
            limits,
            durability,
            Some(Box::new(initial_record)),
        )
    }

    fn open_with_barrier_internal(
        directory: impl AsRef<Path>,
        root_key: StorageRootKey,
        mut anchor_store: A,
        limits: DurableStoreLimits,
        durability: B,
        initial_record: Option<InitialRecordFactory>,
    ) -> SecureResult<Self> {
        limits.validate()?;
        let directory = prepare_directory(directory.as_ref())?;
        // The lock must precede the anchor read and candidate scan. Holding it
        // for the complete store lifetime serializes all local writers and
        // prevents two creators from both observing an empty anchor.
        let lock = StoreLock::acquire(&directory)?;
        let trusted_anchor = anchor_store.read_anchor()?;
        let candidates = read_candidates(&directory, &root_key);
        let mut valid = Vec::new();
        let mut saw_corrupt_final = false;
        let mut saw_corrupt_pending = false;
        for (index, result) in candidates.into_iter().enumerate() {
            match result {
                Ok(Some(candidate)) => valid.push(candidate),
                Ok(None) => {}
                Err(_) if index < 2 => saw_corrupt_final = true,
                Err(_) => saw_corrupt_pending = true,
            }
        }

        let Some(trusted_anchor) = trusted_anchor else {
            if !valid.is_empty() || saw_corrupt_final || saw_corrupt_pending {
                // A file without its platform anchor is ambiguous: accepting
                // it would turn a copied snapshot into a rollback oracle.
                return Err(SecureCommunicationError::RollbackDetected);
            }
            let store = MemoryEncryptedRecordStore::with_limits(
                root_key.clone(),
                limits.max_records,
                limits.max_bytes,
            )?;
            let mut store = store;
            if let Some(initial_factory) = initial_record {
                let (domain, record_id, plaintext) = initial_factory()?;
                store.put_or_replace(domain, record_id, &plaintext)?;
            }
            let mut durable = Self {
                directory,
                _lock: lock,
                anchor_store,
                store,
                active_slot: DurableSlot::A,
                limits,
                durability,
            };
            durable.publish_initial()?;
            return Ok(durable);
        };
        trusted_anchor.validate()?;

        // A final slot is committed state and is written only through the
        // validated pending+rename path.  Seeing a malformed final leaf is
        // therefore evidence of tampering or storage failure, even if the
        // opposite slot happens to match the external anchor.  Refusing to
        // select the apparently good slot avoids turning an attacker-created
        // fork into a recoverable state.  In contrast, a malformed pending
        // leaf is an expected crash residue and can be ignored when a
        // committed, anchor-matching final slot is available.
        if saw_corrupt_final {
            return Err(SecureCommunicationError::StorageCorrupt);
        }

        let mut matching = valid
            .into_iter()
            .filter(|candidate| anchors_equal(candidate.store.anchor(), trusted_anchor))
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return if saw_corrupt_pending {
                Err(SecureCommunicationError::StorageCorrupt)
            } else {
                Err(SecureCommunicationError::RollbackDetected)
            };
        }
        // Prefer a final slot over a pending slot. If recovery finds only the
        // pending copy, promote it before exposing the store to callers.
        matching.sort_by_key(|candidate| (candidate.pending, candidate.slot));
        let selected = matching.remove(0);
        ensure_snapshot_limits(&selected.store, limits)?;
        let mut durable = Self {
            directory,
            _lock: lock,
            anchor_store,
            store: selected.store,
            active_slot: selected.slot,
            limits,
            durability,
        };
        if selected.pending {
            durable.promote_pending(selected.slot)?;
        }
        durable.verify_external_anchor()?;
        Ok(durable)
    }

    pub fn generation(&self) -> u64 {
        self.store.generation()
    }

    pub fn record_count(&self) -> usize {
        self.store.record_count()
    }

    pub fn ciphertext_bytes(&self) -> usize {
        self.store.ciphertext_bytes()
    }

    pub fn anchor(&self) -> RollbackAnchorV1 {
        self.store.anchor()
    }

    pub fn verify_anchor(&mut self) -> SecureResult {
        self.store.verify_anchor()?;
        self.verify_external_anchor()
    }

    pub fn put(
        &mut self,
        domain: RecordDomain,
        record_id: [u8; OBJECT_ID_BYTES],
        plaintext: &[u8],
    ) -> SecureResult {
        self.verify_external_anchor()?;
        let mut candidate = self.store.transaction_copy();
        candidate.put(domain, record_id, plaintext)?;
        self.publish(candidate)
    }

    /// Atomically inserts or replaces one encrypted record. This is used by
    /// durable aggregate components (for example the public-card burn ledger)
    /// that have a stable record id. It deliberately avoids a delete+put pair,
    /// which would expose an intermediate missing record after a crash.
    pub fn put_or_replace(
        &mut self,
        domain: RecordDomain,
        record_id: [u8; OBJECT_ID_BYTES],
        plaintext: &[u8],
    ) -> SecureResult {
        self.verify_external_anchor()?;
        let mut candidate = self.store.transaction_copy();
        candidate.put_or_replace(domain, record_id, plaintext)?;
        self.publish(candidate)
    }

    pub fn get(
        &mut self,
        domain: RecordDomain,
        record_id: &[u8; OBJECT_ID_BYTES],
    ) -> SecureResult<zeroize::Zeroizing<Vec<u8>>> {
        self.verify_external_anchor()?;
        self.store.get(domain, record_id)
    }

    /// Replaces an aggregate's records in one snapshot and one anchor CAS.
    /// Validation failures leave the previous domain and anchor untouched.
    pub fn replace_domain<'a>(
        &mut self,
        domain: RecordDomain,
        records: impl IntoIterator<Item = ([u8; OBJECT_ID_BYTES], &'a [u8])>,
    ) -> SecureResult {
        self.verify_external_anchor()?;
        let mut candidate = self.store.transaction_copy();
        candidate.delete_domain(domain)?;
        for (record_id, bytes) in records {
            candidate.put(domain, record_id, bytes)?;
        }
        self.publish(candidate)
    }

    pub fn delete(
        &mut self,
        domain: RecordDomain,
        record_id: &[u8; OBJECT_ID_BYTES],
    ) -> SecureResult {
        self.verify_external_anchor()?;
        let mut candidate = self.store.transaction_copy();
        candidate.delete(domain, record_id)?;
        self.publish(candidate)
    }

    pub fn delete_domain(&mut self, domain: RecordDomain) -> SecureResult<usize> {
        self.verify_external_anchor()?;
        let mut candidate = self.store.transaction_copy();
        let removed = candidate.delete_domain(domain)?;
        if removed == 0 {
            return Ok(0);
        }
        self.publish(candidate)?;
        Ok(removed)
    }

    fn publish_initial(&mut self) -> SecureResult {
        let anchor = self.store.anchor();
        write_slot(
            &slot_path(&self.directory, DurableSlot::A),
            &self.store.encode_encrypted_snapshot()?,
            &self.durability,
        )?;
        self.anchor_store.compare_and_write_anchor(None, &anchor)?;
        #[cfg(test)]
        crash_tests::checkpoint("anchor_committed");
        self.active_slot = DurableSlot::A;
        Ok(())
    }

    fn publish(&mut self, candidate: MemoryEncryptedRecordStore) -> SecureResult {
        candidate.verify_anchor()?;
        ensure_snapshot_limits(&candidate, self.limits)?;
        let expected = self.store.anchor();
        let replacement = candidate.anchor();
        if replacement.generation <= expected.generation {
            return Err(SecureCommunicationError::InvalidState);
        }
        let target = self.active_slot.other();
        let target_path = slot_path(&self.directory, target);
        let snapshot = candidate.encode_encrypted_snapshot()?;
        write_slot(&target_path, &snapshot, &self.durability)?;
        // The external anchor is the linearization point. If this CAS fails,
        // the newly written slot remains harmless and will not be selected on
        // restart because it does not match the trusted anchor.
        self.anchor_store
            .compare_and_write_anchor(Some(&expected), &replacement)?;
        #[cfg(test)]
        crash_tests::checkpoint("anchor_committed");
        self.store = candidate;
        self.active_slot = target;
        Ok(())
    }

    fn promote_pending(&mut self, slot: DurableSlot) -> SecureResult {
        let pending = pending_path(&self.directory, slot);
        let final_path = slot_path(&self.directory, slot);
        atomic_replace(&pending, &final_path)?;
        self.durability.sync_directory(
            final_path
                .parent()
                .ok_or(SecureCommunicationError::InvalidParameter)?,
        )
    }

    fn verify_external_anchor(&mut self) -> SecureResult {
        let observed = self
            .anchor_store
            .read_anchor()?
            .ok_or(SecureCommunicationError::RollbackDetected)?;
        if anchors_equal(observed, self.store.anchor()) {
            Ok(())
        } else {
            Err(SecureCommunicationError::RollbackDetected)
        }
    }
}

/// A deliberately non-durable anchor implementation for unit tests and
/// deterministic host-side composition tests. It must never be used as a
/// product rollback boundary.
#[derive(Clone, Debug, Default)]
pub struct MemoryRollbackAnchorStore {
    anchor: Option<RollbackAnchorV1>,
    unavailable: bool,
}

impl MemoryRollbackAnchorStore {
    pub fn current(&self) -> Option<RollbackAnchorV1> {
        self.anchor
    }

    pub fn set_unavailable(&mut self, unavailable: bool) {
        self.unavailable = unavailable;
    }
}

impl RollbackAnchorStore for MemoryRollbackAnchorStore {
    fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>> {
        if self.unavailable {
            return Err(SecureCommunicationError::Unavailable);
        }
        Ok(self.anchor)
    }

    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> SecureResult {
        if self.unavailable {
            return Err(SecureCommunicationError::Unavailable);
        }
        replacement.validate()?;
        let expected_matches = match (self.anchor, expected) {
            (None, None) => true,
            (Some(current), Some(expected)) => anchors_equal(current, *expected),
            _ => false,
        };
        if !expected_matches {
            return Err(SecureCommunicationError::Conflict);
        }
        self.anchor = Some(*replacement);
        Ok(())
    }
}

fn prepare_directory(directory: &Path) -> SecureResult<PathBuf> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(directory).map_err(map_io)?;
        }
        Err(error) => return Err(map_io(error)),
    }
    set_private_permissions(directory)?;
    Ok(directory.to_path_buf())
}

fn read_candidates(
    directory: &Path,
    root_key: &StorageRootKey,
) -> [SecureResult<Option<SlotCandidate>>; 4] {
    [
        read_slot(
            &slot_path(directory, DurableSlot::A),
            root_key,
            DurableSlot::A,
            false,
        ),
        read_slot(
            &slot_path(directory, DurableSlot::B),
            root_key,
            DurableSlot::B,
            false,
        ),
        read_slot(
            &pending_path(directory, DurableSlot::A),
            root_key,
            DurableSlot::A,
            true,
        ),
        read_slot(
            &pending_path(directory, DurableSlot::B),
            root_key,
            DurableSlot::B,
            true,
        ),
    ]
}

fn read_slot(
    path: &Path,
    root_key: &StorageRootKey,
    slot: DurableSlot,
    pending: bool,
) -> SecureResult<Option<SlotCandidate>> {
    let Some(bytes) = read_bounded_file(path)? else {
        return Ok(None);
    };
    let store = MemoryEncryptedRecordStore::decode_encrypted_snapshot(root_key.clone(), &bytes)?;
    Ok(Some(SlotCandidate {
        store,
        slot,
        pending,
    }))
}

fn read_bounded_file(path: &Path) -> SecureResult<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(map_io(error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    let file_len =
        usize::try_from(metadata.len()).map_err(|_| SecureCommunicationError::InvalidLength)?;
    if file_len == 0 || file_len > MAX_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let file = File::open(path).map_err(map_io)?;
    let mut bytes = Vec::with_capacity(file_len);
    file.take((MAX_SNAPSHOT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(map_io)?;
    if bytes.len() != file_len || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    Ok(Some(bytes))
}

fn write_slot<B: FileDurabilityBarrier>(path: &Path, bytes: &[u8], barrier: &B) -> SecureResult {
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let pending = pending_path_from_final(path);
    match fs::symlink_metadata(&pending) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            // A directory, device, or symlink at a protocol-owned pending
            // pathname is not crash residue.  Treating it as a removable
            // stale file would either follow an attacker-controlled path or
            // turn a storage fault into an availability-only error.
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        Ok(_) => {
            // A stale pending file is never trusted by this write operation.
            // The final slot and the other slot remain available if this
            // replacement is interrupted.
            fs::remove_file(&pending).map_err(map_io)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(map_io(error)),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = options.open(&pending).map_err(map_io)?;
    set_private_permissions(&pending)?;
    #[cfg(test)]
    crash_tests::checkpoint("pending_created");
    file.write_all(bytes).map_err(map_io)?;
    #[cfg(test)]
    crash_tests::checkpoint("pending_written");
    barrier.sync_file(&file)?;
    #[cfg(test)]
    crash_tests::checkpoint("file_synced");
    drop(file);
    barrier.sync_directory(
        pending
            .parent()
            .ok_or(SecureCommunicationError::InvalidParameter)?,
    )?;
    #[cfg(test)]
    crash_tests::checkpoint("pending_directory_synced");
    atomic_replace(&pending, path)?;
    #[cfg(test)]
    crash_tests::checkpoint("slot_replaced");
    barrier.sync_directory(
        path.parent()
            .ok_or(SecureCommunicationError::InvalidParameter)?,
    )?;
    #[cfg(test)]
    crash_tests::checkpoint("slot_directory_synced");
    Ok(())
}

fn atomic_replace(from: &Path, to: &Path) -> SecureResult {
    let source = fs::symlink_metadata(from).map_err(map_io)?;
    if source.file_type().is_symlink() || !source.is_file() {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    let target = match fs::symlink_metadata(to) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(SecureCommunicationError::StorageCorrupt);
            }
            Some(metadata)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(map_io(error)),
    };
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(first) => {
            // On Unix rename(2) already has replacement semantics.  Never
            // turn an arbitrary rename error into a delete-and-retry: a
            // permission, I/O, or directory error must leave the old target
            // untouched so the external anchor remains authoritative.
            #[cfg(not(windows))]
            {
                let _ = target;
                Err(map_io(first))
            }

            // Windows' std::fs::rename does not replace an existing file.
            // Restrict the compatibility fallback to the documented
            // target-exists errors, and verify the source/target shape before
            // removing anything.  If the source disappeared after the first
            // check, remove_file is deliberately not attempted.
            #[cfg(windows)]
            {
                if !is_windows_target_exists_error(&first) || target.is_none() {
                    return Err(map_io(first));
                }
                match fs::symlink_metadata(from) {
                    Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
                    Ok(_) => return Err(SecureCommunicationError::StorageCorrupt),
                    Err(error) => return Err(map_io(error)),
                }
                fs::remove_file(to).map_err(map_io)?;
                fs::rename(from, to).map_err(map_io)
            }
        }
    }
}

#[cfg(windows)]
fn is_windows_target_exists_error(error: &std::io::Error) -> bool {
    // ERROR_FILE_EXISTS (80) and ERROR_ALREADY_EXISTS (183) are the two
    // errors emitted by the Windows rename implementation for an occupied
    // destination.  Do not include ERROR_ACCESS_DENIED: it is also returned
    // for ACL failures and would make the fallback destructive in that case.
    matches!(error.raw_os_error(), Some(80 | 183))
}

fn slot_path(directory: &Path, slot: DurableSlot) -> PathBuf {
    directory.join(match slot {
        DurableSlot::A => SLOT_A_NAME,
        DurableSlot::B => SLOT_B_NAME,
    })
}

fn pending_path(directory: &Path, slot: DurableSlot) -> PathBuf {
    directory.join(match slot {
        DurableSlot::A => SLOT_A_PENDING_NAME,
        DurableSlot::B => SLOT_B_PENDING_NAME,
    })
}

fn pending_path_from_final(path: &Path) -> PathBuf {
    let name = path.file_name().and_then(|value| value.to_str());
    match name {
        Some(SLOT_A_NAME) => path.with_file_name(SLOT_A_PENDING_NAME),
        Some(SLOT_B_NAME) => path.with_file_name(SLOT_B_PENDING_NAME),
        _ => path.with_extension("pending"),
    }
}

fn anchors_equal(left: RollbackAnchorV1, right: RollbackAnchorV1) -> bool {
    left.generation == right.generation
        && super::crypto::constant_time_equal(&left.state_hash, &right.state_hash)
        && super::crypto::constant_time_equal(&left.authenticator, &right.authenticator)
}

fn ensure_snapshot_limits(
    store: &MemoryEncryptedRecordStore,
    limits: DurableStoreLimits,
) -> SecureResult {
    if store.record_count() > limits.max_records || store.ciphertext_bytes() > limits.max_bytes {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    Ok(())
}

fn map_io(error: std::io::Error) -> SecureCommunicationError {
    match error.kind() {
        std::io::ErrorKind::InvalidInput => SecureCommunicationError::InvalidParameter,
        std::io::ErrorKind::PermissionDenied
        | std::io::ErrorKind::StorageFull
        | std::io::ErrorKind::WriteZero
        | std::io::ErrorKind::UnexpectedEof => SecureCommunicationError::Unavailable,
        _ => SecureCommunicationError::Unavailable,
    }
}

fn set_private_permissions(path: &Path) -> SecureResult {
    let _ = path;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::symlink_metadata(path).map_err(map_io)?;
        if metadata.file_type().is_symlink() {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(map_io)?;
    }
    Ok(())
}

fn sync_directory_with_std(directory: &Path) -> SecureResult {
    #[cfg(unix)]
    {
        File::open(directory)
            .map_err(map_io)?
            .sync_all()
            .map_err(map_io)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS permits opening a directory handle so
        // FlushFileBuffers can commit the rename entry on NTFS.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        options
            .open(directory)
            .map_err(map_io)?
            .sync_all()
            .map_err(map_io)?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = directory;
        Err(SecureCommunicationError::Unavailable)
    }
}

#[cfg(test)]
#[path = "durable_record_store/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "durable_record_store/crash_tests.rs"]
mod crash_tests;
