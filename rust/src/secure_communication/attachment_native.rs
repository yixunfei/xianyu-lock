//! Native ownership of file sources, encrypted spools and received manifests.
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::send_catalog_anchor::{CatalogKeyDomain, NativeSendCatalogAnchor, load_catalog_keys};
use super::{AttachmentTransfer, DurableEncryptedRecordStore, DurableStoreLimits};
use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::secure_memory::MemoryProtection;

type Transfer = AttachmentTransfer<NativeSendCatalogAnchor>;
fn checkpoint(owner: &OwnedAttachment, lease: super::runtime_capabilities::RuntimeLease) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if owner.cancelled.load(Ordering::Acquire)
            || owner.abandoned.load(Ordering::Acquire)
            || lease.is_revoked()
        {
            return true;
        }
        if lease.revalidate().is_ok() {
            return false;
        }
        if Instant::now() >= deadline {
            return true;
        }
        // A real foreground probe temporarily invalidates its observations.
        // Suspend at the chunk boundary until that same generation is renewed;
        // no file work, cryptography or publication occurs while it is absent.
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub(super) struct OwnedAttachment {
    cancelled: AtomicBool,
    abandoned: AtomicBool,
    transfer: Mutex<Option<Transfer>>,
}
static HANDLES: OnceLock<Mutex<HandleTable<OwnedAttachment>>> = OnceLock::new();
fn registry() -> &'static Mutex<HandleTable<OwnedAttachment>> {
    HANDLES.get_or_init(|| Mutex::new(HandleTable::new(4)))
}
fn get(handle: u64) -> NativeResult<Arc<OwnedAttachment>> {
    registry()
        .lock()
        .map_err(|_| NativeError::InternalPanic)?
        .get(handle)
}

pub(super) fn allocate() -> NativeResult<u64> {
    registry()
        .lock()
        .map_err(|_| NativeError::InternalPanic)?
        .insert(Arc::new(OwnedAttachment {
            cancelled: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            transfer: Mutex::new(None),
        }))
}

pub(super) fn release(handle: u64) -> NativeResult {
    let owner = get(handle)?;
    owner.abandoned.store(true, Ordering::Release);
    registry()
        .lock()
        .map_err(|_| NativeError::InternalPanic)?
        .destroy(handle)
}

fn store(
    path: &Path,
    existing_only: bool,
) -> NativeResult<DurableEncryptedRecordStore<NativeSendCatalogAnchor>> {
    use super::RollbackAnchorStore;
    let (key, mut anchor) =
        load_catalog_keys(path, CatalogKeyDomain::Attachment).map_err(super::ffi::map_error)?;
    // Never create an initial anchor as a side effect of inspecting an
    // unknown directory for cleanup.
    if existing_only
        && anchor
            .read_anchor()
            .map_err(super::ffi::map_error)?
            .is_none()
    {
        return Err(NativeError::InvalidParameter);
    }
    DurableEncryptedRecordStore::open_with_limits(
        path,
        key,
        anchor,
        DurableStoreLimits {
            max_records: 2,
            max_bytes: 16 * 1024,
        },
    )
    .map_err(super::ffi::map_error)
}

/// A quota marker is only a listing hint. It never authorizes deletion or
/// recovery. Authenticate the store and hold its lock throughout cleanup.
pub(super) fn reclaim(directory: &Path) -> NativeResult<bool> {
    use std::fs;
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    let name = directory.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.len() != 34
        || !(name.starts_with("a-") || name.starts_with("r-"))
        || !name[2..].bytes().all(|b| b.is_ascii_hexdigit())
        || directory
            .ancestors()
            .nth(2)
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            != Some("attachments")
        || !fs::symlink_metadata(directory).is_ok_and(|m| m.is_dir())
    {
        return Err(NativeError::InvalidParameter);
    }
    let mut locked = store(directory, true)?;
    if !Transfer::inactive(&mut locked).map_err(super::ffi::map_error)? {
        return Ok(false);
    }
    // Only drop spooled ciphertext in our exact namespace. Keep both anchor
    // slots and all unrelated, unrecognised or non-regular entries intact.
    let entries = fs::read_dir(directory).map_err(|_| NativeError::Unavailable)?;
    for entry in entries {
        let entry = entry.map_err(|_| NativeError::Unavailable)?;
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|n| n.strip_prefix("chunk-"))
            .and_then(|n| n.strip_suffix(".cvtc"))
        else {
            continue;
        };
        if index.len() == 16
            && index.bytes().all(|b| b.is_ascii_hexdigit())
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            lease.revalidate()?;
            fs::remove_file(entry.path()).map_err(|_| NativeError::Unavailable)?;
        }
    }
    lease.revalidate()?;
    let marker = directory.join(".inactive");
    if !fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file()) {
        fs::File::create_new(marker).map_err(|_| NativeError::Unavailable)?;
    }
    Ok(true)
}

pub(super) fn initialize(
    handle: u64,
    directory: &Path,
    source: Option<&Path>,
    message: u64,
    recover: bool,
) -> NativeResult {
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    let owner = get(handle)?;
    let mut slot = owner
        .transfer
        .lock()
        .map_err(|_| NativeError::InternalPanic)?;
    if slot.is_some()
        || owner.cancelled.load(Ordering::Acquire)
        || owner.abandoned.load(Ordering::Acquire)
    {
        return Err(NativeError::Conflict);
    }
    let store = store(directory, recover)?;
    let mut transfer = if recover {
        AttachmentTransfer::recover(store, directory).map_err(super::ffi::map_error)?
    } else if let Some(path) = source {
        AttachmentTransfer::prepare(
            store,
            directory,
            path,
            super::limits::DEFAULT_ATTACHMENT_CHUNK_BYTES,
            || checkpoint(&owner, lease),
        )
        .map_err(super::ffi::map_error)?
    } else {
        crate::protected_secret::with_credential_bytes(message, |bytes| {
            AttachmentTransfer::receive(store, directory, bytes).map_err(super::ffi::map_error)
        })?
    };
    if checkpoint(&owner, lease) {
        if owner.cancelled.load(Ordering::Acquire) {
            transfer.cancel().map_err(super::ffi::map_error)?;
        }
        return Err(NativeError::Unavailable);
    }
    if !recover {
        let marker = directory.join(".inactive");
        if let Ok(metadata) = std::fs::symlink_metadata(&marker) {
            if !metadata.is_file() {
                return Err(NativeError::Conflict);
            }
            std::fs::remove_file(marker).map_err(|_| NativeError::Unavailable)?;
        }
    }
    *slot = Some(transfer);
    Ok(())
}

pub(super) fn with_transfer<T>(
    handle: u64,
    f: impl FnOnce(&mut Transfer) -> NativeResult<T>,
) -> NativeResult<T> {
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    let owner = get(handle)?;
    if owner.cancelled.load(Ordering::Acquire) || owner.abandoned.load(Ordering::Acquire) {
        return Err(NativeError::InvalidHandle);
    }
    let mut transfer = owner
        .transfer
        .lock()
        .map_err(|_| NativeError::InternalPanic)?;
    let active = transfer.as_mut().ok_or(NativeError::InvalidHandle)?;
    let result = f(active);
    if owner.cancelled.load(Ordering::Acquire) {
        active.cancel().map_err(super::ffi::map_error)?;
        return Err(NativeError::Unavailable);
    }
    if checkpoint(&owner, lease) {
        transfer.take();
        return Err(NativeError::Unavailable);
    }
    result
}

pub(super) fn manifest_handle(handle: u64) -> NativeResult<u64> {
    let bytes = with_transfer(handle, |transfer| {
        transfer
            .protected_manifest_payload()
            .map_err(super::ffi::map_error)
    })?;
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    let (mut output, mut protection) = (0, 0);
    crate::protected_secret::create_credential_utf8(
        bytes.as_ptr(),
        bytes.len(),
        bytes.len(),
        &mut output,
        &mut protection,
    )?;
    if protection != MemoryProtection::Locked as u8 || lease.revalidate().is_err() {
        let _ = crate::protected_secret::destroy(output);
        return Err(NativeError::Unavailable);
    }
    Ok(output)
}

pub(super) fn is_manifest(handle: u64) -> NativeResult<bool> {
    crate::protected_secret::with_credential_bytes(handle, |bytes| {
        Ok(super::AttachmentManifestV1::decode_protected_payload(bytes).is_ok())
    })
}

pub(super) fn manifest_id(handle: u64) -> NativeResult<[u8; 16]> {
    crate::protected_secret::with_credential_bytes(handle, |bytes| {
        Ok(super::AttachmentManifestV1::decode_protected_payload(bytes)
            .map_err(super::ffi::map_error)?
            .file_id)
    })
}

pub(super) fn export(handle: u64, destination: &Path) -> NativeResult {
    let owner = get(handle)?;
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    with_transfer(handle, |transfer| {
        transfer
            .export_plaintext(destination, || checkpoint(&owner, lease))
            .map_err(super::ffi::map_error)
    })
}

pub(super) fn cancel(handle: u64) -> NativeResult {
    let owner = get(handle)?;
    owner.cancelled.store(true, Ordering::Release);
    // Preparation observes the atomic flag between bounded chunks. A busy
    // operation will persist cancellation before publishing a usable handle.
    if let Ok(mut slot) = owner.transfer.try_lock()
        && let Some(transfer) = slot.as_mut()
    {
        transfer.cancel().map_err(super::ffi::map_error)?;
    }
    Ok(())
}

pub(super) fn bundle(handle: u64, path: &Path, importing: bool) -> NativeResult {
    let owner = get(handle)?;
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    with_transfer(handle, |transfer| {
        let cancelled = || checkpoint(&owner, lease);
        if importing {
            transfer.import_ciphertext_bundle(path, cancelled)
        } else {
            transfer.export_ciphertext_bundle(path, cancelled)
        }
        .map_err(super::ffi::map_error)
    })
}

pub(super) fn revoke() {
    if let Ok(table) = registry().lock() {
        for owner in table.values() {
            owner.abandoned.store(true, Ordering::Release);
            if let Ok(mut transfer) = owner.transfer.try_lock() {
                transfer.take();
            }
        }
    }
}
