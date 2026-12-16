//! Versioned MLS session ABI.
//!
//! The ABI is intentionally present before the OpenMLS provider is shipped
//! in the product graph.  This gives Dart and platform code one stable,
//! bounded contract to target while keeping the default capability
//! fail-closed: every operation validates its complete request and then
//! returns [`NativeError::Unavailable`] until an approved provider is linked.
//!
//! No provider state, plaintext, key material, or serialized MLS object is
//! stored in this module.  A future provider adapter must implement these
//! operations behind the same capability gate and must keep all sensitive
//! state in Rust-owned opaque handles.

use std::mem::size_of;
use std::slice;

#[cfg(feature = "secure-communication-openmls-provider")]
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use crate::error::{NativeError, NativeResult};
#[cfg(feature = "secure-communication-openmls-provider")]
use crate::protected_secret;

#[cfg(feature = "secure-communication-openmls-provider")]
use crate::handle_table::HandleTable;

use super::ffi::ABI_VERSION;
#[cfg(feature = "secure-communication-openmls-provider")]
use super::ffi::get_identity_for_session;
#[cfg(feature = "secure-communication-openmls-provider")]
use super::ffi::map_error;
use super::limits::{
    CONVERSATION_GENERATION_BYTES, KEY_PACKAGE_REF_BYTES, MAX_APPLICATION_BYTES,
    MAX_BOOTSTRAP_BUNDLE_BYTES, MAX_CONTROL_BYTES, MAX_DEVICE_CERTIFICATE_BYTES,
    MAX_KEY_PACKAGE_BYTES, MAX_MLS_WIRE_BYTES, MAX_SESSION_SNAPSHOT_BYTES, PUBLIC_KEY_BYTES,
};
#[cfg(feature = "secure-communication-openmls-provider")]
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::{
    OpenMlsSession, SessionRole,
};

pub const SESSION_ABI_VERSION: u32 = ABI_VERSION;

pub const SESSION_ROLE_INITIATOR: u8 = 1;
pub const SESSION_ROLE_RECIPIENT: u8 = 2;

/// Wire-level disposition values reserved for the provider-backed commit
/// implementation.  They are kept in the ABI now so a later provider cannot
/// silently invent a different result encoding.
#[allow(dead_code)]
pub const COMMIT_DISPOSITION_APPLIED: u8 = 1;
#[allow(dead_code)]
pub const COMMIT_DISPOSITION_DUPLICATE: u8 = 2;

#[repr(C)]
pub struct MlsSessionCreateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub local_identity_handle: u64,
    pub peer_certificate: *const u8,
    pub peer_certificate_len: usize,
    pub peer_leaf_signature_public_key: *const u8,
    pub trusted_root_public_key: *const u8,
    pub predecessor_certificate: *const u8,
    pub predecessor_certificate_len: usize,
    pub conversation_generation: *const u8,
    pub current_slot: u64,
    pub initial_epoch: u64,
    pub role: u8,
    pub reserved_bytes: [u8; 7],
}

#[repr(C)]
pub struct MlsSessionCreateResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
    pub epoch: u64,
    pub phase: u8,
    pub reserved_bytes: [u8; 7],
}

#[repr(C)]
pub struct MlsSessionDestroyRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
}

/// Reads the live provider-backed epoch and lifecycle phase for an opaque
/// session.  The result is deliberately metadata-only; no ratchet material
/// or provider storage crosses the ABI.  This additive ABI-v1 operation lets
/// callers refresh state after a transition instead of trusting a value that
/// was captured when the handle was created.
#[repr(C)]
pub struct MlsSessionStatusRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
}

#[repr(C)]
pub struct MlsSessionStatusResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub epoch: u64,
    pub phase: u8,
    pub reserved_bytes: [u8; 7],
}

/// Exports a recipient-owned, one-time KeyPackage through the opaque session
/// boundary.  The provider owns generation and private state; callers only
/// receive the serialized public package and its exact 32-byte hash reference.
#[repr(C)]
pub struct MlsSessionKeyPackageExportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct MlsSessionKeyPackageExportResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
}

#[repr(C)]
pub struct MlsSessionBootstrapPrepareRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub peer_key_package: *const u8,
    pub peer_key_package_len: usize,
    pub invitation_id: *const u8,
    pub key_package_ref: *const u8,
}

#[repr(C)]
pub struct MlsSessionBootstrapPrepareResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
    pub bundle_digest: [u8; 32],
    pub epoch: u64,
}

#[repr(C)]
pub struct MlsSessionBootstrapJoinRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub bundle: *const u8,
    pub bundle_len: usize,
}

#[repr(C)]
pub struct MlsSessionBootstrapAckPrepareRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct MlsSessionBootstrapAckPrepareResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub epoch: u64,
    pub digest: [u8; 32],
}

#[repr(C)]
pub struct MlsSessionBootstrapAckConfirmRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub wire_digest: *const u8,
    pub update_slot: u64,
}

#[repr(C)]
pub struct MlsSessionBootstrapAckReceiveRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub wire: *const u8,
    pub wire_len: usize,
}

#[repr(C)]
pub struct MlsSessionSendRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub current_slot: u64,
    pub plaintext: *const u8,
    pub plaintext_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct MlsSessionReceiveRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub wire: *const u8,
    pub wire_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

/// Encrypts plaintext borrowed from a Rust-owned credential handle. The
/// handle remains owned by the caller and is never serialized into the wire.
#[repr(C)]
pub struct MlsSessionSendProtectedRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub current_slot: u64,
    pub plaintext_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

/// Decrypts an MLS PrivateMessage into a new Rust-owned credential handle.
#[repr(C)]
pub struct MlsSessionReceiveProtectedRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub wire: *const u8,
    pub wire_len: usize,
}

#[repr(C)]
pub struct MlsSessionReceiveProtectedResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub plaintext_handle: u64,
    pub plaintext_len: usize,
    pub protection: u8,
    pub reserved_bytes: [u8; 7],
}

#[repr(C)]
pub struct MlsSessionCommitPrepareRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
}

#[repr(C)]
pub struct MlsSessionCommitPrepareResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
    pub epoch: u64,
    pub digest: [u8; 32],
}

/// Confirms that the exact Commit returned by `commit_prepare` was admitted
/// to the durable outbox. The digest is copied from the caller only after a
/// fixed-width/non-zero check and is compared with Rust-owned pending state.
#[repr(C)]
pub struct MlsSessionCommitConfirmRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub commit_digest: *const u8,
    pub update_slot: u64,
}

#[repr(C)]
pub struct MlsSessionCommitReceiveRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub commit: *const u8,
    pub commit_len: usize,
}

#[repr(C)]
pub struct MlsSessionCommitReceiveResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub disposition: u8,
    pub reserved_bytes: [u8; 7],
    pub epoch: u64,
}

#[repr(C)]
pub struct MlsSessionCommitAckRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub wire: *const u8,
    pub wire_len: usize,
}

/// Prepares the receiver's exact encrypted CommitAck. The state remains
/// `CommitAwaitingAck` until the matching confirm call succeeds.
#[repr(C)]
pub struct MlsSessionCommitAckPrepareRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct MlsSessionCommitAckPrepareResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub epoch: u64,
    pub digest: [u8; 32],
}

/// Confirms that the exact CommitAck ciphertext returned by
/// `commit_ack_prepare` was admitted to the durable outbox.
#[repr(C)]
pub struct MlsSessionCommitAckConfirmRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub wire_digest: *const u8,
    pub update_slot: u64,
}

#[repr(C)]
pub struct MlsSessionSnapshotExportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct MlsSessionRestoreRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub local_identity_handle: u64,
    pub snapshot: *const u8,
    pub snapshot_len: usize,
    pub trusted_receipt: *const u8,
    pub trusted_receipt_len: usize,
}

#[repr(C)]
pub struct MlsSessionRestoreResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
    pub epoch: u64,
    pub phase: u8,
    pub reserved_bytes: [u8; 7],
}

impl MlsSessionCreateResultV1 {
    pub fn reset_payload(&mut self) {
        self.handle = 0;
        self.epoch = 0;
        self.phase = 0;
        self.reserved_bytes = [0; 7];
    }
}

impl MlsSessionStatusResultV1 {
    pub fn reset_payload(&mut self) {
        self.epoch = 0;
        self.phase = 0;
        self.reserved_bytes = [0; 7];
    }
}

impl MlsSessionKeyPackageExportResultV1 {
    pub fn reset_payload(&mut self) {
        self.key_package_ref = [0; KEY_PACKAGE_REF_BYTES];
    }
}

impl MlsSessionBootstrapPrepareResultV1 {
    pub fn reset_payload(&mut self) {
        self.bundle_digest = [0; 32];
        self.epoch = 0;
    }
}

impl MlsSessionBootstrapAckPrepareResultV1 {
    pub fn reset_payload(&mut self) {
        self.epoch = 0;
        self.digest = [0; 32];
    }
}

impl MlsSessionCommitPrepareResultV1 {
    pub fn reset_payload(&mut self) {
        self.epoch = 0;
        self.digest = [0; 32];
    }
}

impl MlsSessionCommitAckPrepareResultV1 {
    pub fn reset_payload(&mut self) {
        self.epoch = 0;
        self.digest = [0; 32];
    }
}

impl MlsSessionCommitReceiveResultV1 {
    pub fn reset_payload(&mut self) {
        self.disposition = 0;
        self.reserved_bytes = [0; 7];
        self.epoch = 0;
    }
}

impl MlsSessionReceiveProtectedResultV1 {
    pub fn reset_payload(&mut self) {
        self.plaintext_handle = 0;
        self.plaintext_len = 0;
        self.protection = 0;
        self.reserved_bytes = [0; 7];
    }
}

impl MlsSessionRestoreResultV1 {
    pub fn reset_payload(&mut self) {
        self.handle = 0;
        self.epoch = 0;
        self.phase = 0;
        self.reserved_bytes = [0; 7];
    }
}

/// Returns whether the opt-in OpenMLS candidate is linked into this product
/// binary. The default product graph remains explicitly unavailable.
pub const fn provider_available() -> bool {
    cfg!(feature = "secure-communication-openmls-provider")
}

#[cfg(feature = "secure-communication-openmls-provider")]
const MAX_SESSION_HANDLES: usize = 64;

#[cfg(feature = "secure-communication-openmls-provider")]
type SessionCell = Mutex<OpenMlsSession>;

#[cfg(feature = "secure-communication-openmls-provider")]
static SESSIONS: OnceLock<Mutex<HandleTable<SessionCell>>> = OnceLock::new();

#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) fn sessions() -> &'static Mutex<HandleTable<SessionCell>> {
    SESSIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSION_HANDLES)))
}

#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) fn lock_sessions() -> NativeResult<MutexGuard<'static, HandleTable<SessionCell>>> {
    sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)
}

#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) fn session_cell(handle: u64) -> NativeResult<Arc<SessionCell>> {
    lock_sessions()?.get(handle)
}

#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) fn with_session<T>(
    handle: u64,
    operation: impl FnOnce(&mut OpenMlsSession) -> NativeResult<T>,
) -> NativeResult<T> {
    let cell = session_cell(handle)?;
    let mut session = cell.lock().map_err(|_| NativeError::ThreadPoolFailure)?;
    operation(&mut session)
}

/// Inserts a fully reconstructed provider session into the same bounded
/// handle table used by normal session creation.  The helper is crate-local so
/// only the reviewed provider-snapshot restore boundary can mint a session
/// handle from persisted state.
#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) fn insert_session(session: OpenMlsSession) -> NativeResult<u64> {
    lock_sessions()?.insert(Arc::new(Mutex::new(session)))
}

/// Performs a non-mutating handle admission before validating an output
/// capacity that could otherwise mask a stale/forged handle.  This keeps the
/// error order deterministic for stateful calls: malformed input is rejected
/// first, then the opaque handle is checked, and only then is a caller-owned
/// output region admitted.  The default product graph has no session table,
/// so the helper is a no-op there and the public result remains
/// `Unavailable`.
pub(crate) fn validate_session_handle(handle: u64) -> NativeResult {
    if handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let _ = session_cell(handle)?;
    }
    Ok(())
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn session_create(
    request: *const MlsSessionCreateRequestV1,
    result: *mut MlsSessionCreateResultV1,
) -> NativeResult {
    unsafe { session_create_with_clock(request, result, false) }
}

pub unsafe fn session_create_with_clock(
    request: *const MlsSessionCreateRequestV1,
    result: *mut MlsSessionCreateResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionCreateResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCreateRequestV1>(),
    )?;
    validate_create_request(request)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let peer_certificate = unsafe {
            input_slice(
                request.peer_certificate,
                request.peer_certificate_len,
                MAX_DEVICE_CERTIFICATE_BYTES,
                false,
            )?
        };
        let peer_leaf = unsafe {
            read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.peer_leaf_signature_public_key)?
        };
        let trusted_root =
            unsafe { read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.trusted_root_public_key)? };
        let predecessor = if request.predecessor_certificate_len == 0 {
            None
        } else {
            let bytes = unsafe {
                input_slice(
                    request.predecessor_certificate,
                    request.predecessor_certificate_len,
                    MAX_DEVICE_CERTIFICATE_BYTES,
                    false,
                )?
            };
            Some(
                cipher_vault_secure_comm_core::secure_communication::DeviceCertificateV1::decode(
                    bytes,
                )
                .map_err(map_error)?,
            )
        };
        let generation = unsafe {
            read_fixed_nonzero::<CONVERSATION_GENERATION_BYTES>(request.conversation_generation)?
        };
        let identity = get_identity_for_session(request.local_identity_handle)?;
        let role = match request.role {
            SESSION_ROLE_INITIATOR => SessionRole::Initiator,
            SESSION_ROLE_RECIPIENT => SessionRole::Recipient,
            _ => return Err(NativeError::InvalidParameter),
        };
        let session = OpenMlsSession::create_with_generation(
            identity,
            peer_certificate,
            peer_leaf,
            trusted_root,
            predecessor.as_ref(),
            generation,
            request.current_slot,
            request.initial_epoch,
            role,
        )
        .map_err(map_error)?;
        result.epoch = session.epoch();
        result.phase = session.phase() as u8;
        result.handle = lock_sessions()?.insert(Arc::new(Mutex::new(session)))?;
        Ok(())
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Creates a process-local session over a transient identity. This entry
/// point deliberately bypasses the strict runtime lease, but it cannot accept
/// a durable identity and never exposes snapshot or recovery operations.
#[cfg(test)]
pub unsafe fn session_create_ephemeral(
    request: *const MlsSessionCreateRequestV1,
    result: *mut MlsSessionCreateResultV1,
) -> NativeResult {
    unsafe { session_create_ephemeral_with_clock(request, result, false) }
}

pub unsafe fn session_create_ephemeral_with_clock(
    request: *const MlsSessionCreateRequestV1,
    result: *mut MlsSessionCreateResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let request_ref = unsafe { request_ref(request)? };
    if !super::identity_handle_registry::is_transient(request_ref.local_identity_handle)? {
        return Err(NativeError::Unavailable);
    }
    unsafe { session_create_with_clock(request, result, enforce_clock) }
}

pub unsafe fn session_destroy(request: *const MlsSessionDestroyRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionDestroyRequestV1>(),
    )?;
    if request.handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        lock_sessions()?.destroy(request.handle)
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Returns the current epoch and phase while holding the same Rust-owned
/// session lock used by all mutating operations.  A missing provider or a
/// malformed request remains explicitly unavailable/invalid; no cached Dart
/// metadata is treated as authoritative.
pub unsafe fn session_status(
    request: *const MlsSessionStatusRequestV1,
    result: *mut MlsSessionStatusResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionStatusResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionStatusRequestV1>(),
    )?;
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        with_session(request.session_handle, |session| {
            result.epoch = session.epoch();
            result.phase = session.phase() as u8;
            Ok(())
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Validate and export a provider-generated KeyPackage.  Until an approved
/// provider is linked, this function intentionally returns `Unavailable`
/// after clearing all caller-visible output so no synthetic package can enter
/// the invitation or public-card paths.
pub unsafe fn session_key_package_export(
    request: *const MlsSessionKeyPackageExportRequestV1,
    result: *mut MlsSessionKeyPackageExportResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionKeyPackageExportResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionKeyPackageExportRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_KEY_PACKAGE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let (bytes, key_package_ref) = with_session(request.session_handle, |session| {
            session.export_key_package().map_err(map_error)
        })?;
        result.key_package_ref = key_package_ref;
        write_output(
            &bytes,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_KEY_PACKAGE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

pub unsafe fn session_bootstrap_prepare(
    request: *const MlsSessionBootstrapPrepareRequestV1,
    result: *mut MlsSessionBootstrapPrepareResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionBootstrapPrepareResultV1>(),
    )?;
    result.reset_payload();
    unsafe { clear_output_length(result.output_length)? };
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionBootstrapPrepareRequestV1>(),
    )?;
    unsafe {
        input_slice(
            request.peer_key_package,
            request.peer_key_package_len,
            MAX_KEY_PACKAGE_BYTES,
            false,
        )?;
        read_fixed::<16>(request.invitation_id)?;
        read_fixed::<KEY_PACKAGE_REF_BYTES>(request.key_package_ref)?;
    }
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        result.output,
        result.output_capacity,
        result.output_length,
        MAX_BOOTSTRAP_BUNDLE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let peer_key_package = unsafe {
            input_slice(
                request.peer_key_package,
                request.peer_key_package_len,
                MAX_KEY_PACKAGE_BYTES,
                false,
            )?
        };
        let invitation_id = unsafe { read_fixed::<16>(request.invitation_id)? };
        let key_package_ref =
            unsafe { read_fixed::<KEY_PACKAGE_REF_BYTES>(request.key_package_ref)? };
        let (bundle, digest, epoch) = with_session(request.session_handle, |session| {
            session
                .prepare_bootstrap(peer_key_package, invitation_id, key_package_ref)
                .map_err(map_error)
        })?;
        result.bundle_digest = digest;
        result.epoch = epoch;
        write_output(
            &bundle,
            result.output,
            result.output_capacity,
            result.output_length,
            MAX_BOOTSTRAP_BUNDLE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

pub unsafe fn session_bootstrap_join(
    request: *const MlsSessionBootstrapJoinRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionBootstrapJoinRequestV1>(),
    )?;
    unsafe {
        input_slice(
            request.bundle,
            request.bundle_len,
            MAX_BOOTSTRAP_BUNDLE_BYTES,
            false,
        )?
    };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let bundle = unsafe {
            input_slice(
                request.bundle,
                request.bundle_len,
                MAX_BOOTSTRAP_BUNDLE_BYTES,
                false,
            )?
        };
        with_session(request.session_handle, |session| {
            session.join_bootstrap(bundle).map_err(map_error)
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Prepares the recipient's exact encrypted BootstrapAck. The state remains
/// awaiting acknowledgement until the caller confirms durable enqueue.
pub unsafe fn session_bootstrap_ack_prepare(
    request: *const MlsSessionBootstrapAckPrepareRequestV1,
    result: *mut MlsSessionBootstrapAckPrepareResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionBootstrapAckPrepareResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionBootstrapAckPrepareRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_MLS_WIRE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let (wire, digest, epoch) = with_session(request.session_handle, |session| {
            session.prepare_bootstrap_ack().map_err(map_error)
        })?;
        result.epoch = epoch;
        result.digest = digest;
        write_output(
            &wire,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_MLS_WIRE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Confirms that the exact BootstrapAck ciphertext returned by prepare has
/// entered the durable outbox. A digest mismatch cannot advance the session.
pub unsafe fn session_bootstrap_ack_confirm(
    request: *const MlsSessionBootstrapAckConfirmRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionBootstrapAckConfirmRequestV1>(),
    )?;
    let digest = unsafe { read_fixed_nonzero::<32>(request.wire_digest)? };
    validate_session_handle(request.session_handle)?;
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    let _ = digest;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        with_session(request.session_handle, |session| {
            session
                .confirm_bootstrap_ack_enqueued(digest, request.update_slot)
                .map_err(map_error)
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Receives and authenticates an initiator-facing BootstrapAck ciphertext.
pub unsafe fn session_bootstrap_ack_receive(
    request: *const MlsSessionBootstrapAckReceiveRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionBootstrapAckReceiveRequestV1>(),
    )?;
    unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let wire =
            unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
        with_session(request.session_handle, |session| {
            session.receive_bootstrap_ack(wire).map_err(map_error)
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn session_send(request: *const MlsSessionSendRequestV1) -> NativeResult {
    unsafe { session_send_with_clock(request, false) }
}

pub unsafe fn session_send_with_clock(
    request: *const MlsSessionSendRequestV1,
    enforce_clock: bool,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionSendRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    unsafe {
        input_slice(
            request.plaintext,
            request.plaintext_len,
            MAX_APPLICATION_BYTES,
            false,
        )?
    };
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_MLS_WIRE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let plaintext = unsafe {
            input_slice(
                request.plaintext,
                request.plaintext_len,
                MAX_APPLICATION_BYTES,
                false,
            )?
        };
        let wire = with_session(request.session_handle, |session| {
            session
                .send_at(plaintext, request.current_slot)
                .map_err(map_error)
        })?;
        write_output(
            &wire,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_MLS_WIRE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

pub unsafe fn session_receive(request: *const MlsSessionReceiveRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionReceiveRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_APPLICATION_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let wire =
            unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
        let plaintext = with_session(request.session_handle, |session| {
            session.receive(wire).map_err(map_error)
        })?;
        write_output(
            &plaintext,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_APPLICATION_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn session_send_protected(
    request: *const MlsSessionSendProtectedRequestV1,
) -> NativeResult {
    unsafe { session_send_protected_with_clock(request, false) }
}

pub unsafe fn session_send_protected_with_clock(
    request: *const MlsSessionSendProtectedRequestV1,
    enforce_clock: bool,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionSendProtectedRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    if request.plaintext_handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_MLS_WIRE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let wire =
            protected_secret::with_credential_bytes(request.plaintext_handle, |plaintext| {
                if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
                    return Err(NativeError::InvalidLength);
                }
                with_session(request.session_handle, |session| {
                    session
                        .send_at(plaintext, request.current_slot)
                        .map_err(map_error)
                })
            })?;
        write_output(
            &wire,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_MLS_WIRE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

pub unsafe fn session_receive_protected(
    request: *const MlsSessionReceiveProtectedRequestV1,
    result: *mut MlsSessionReceiveProtectedResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionReceiveProtectedResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionReceiveProtectedRequestV1>(),
    )?;
    unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let wire =
            unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
        let reservation = protected_secret::ReservedCredential::reserve(MAX_APPLICATION_BYTES)?;
        let plaintext = with_session(request.session_handle, |session| {
            session.receive(wire).map_err(map_error)
        })?;
        if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
            freeze_session_after_boundary_failure(request.session_handle);
            return Err(NativeError::InvalidLength);
        }
        let plaintext_len = plaintext.len();
        let (handle, protection) = reservation.commit(&plaintext).inspect_err(|_| {
            freeze_session_after_boundary_failure(request.session_handle);
        })?;
        result.plaintext_handle = handle;
        result.plaintext_len = plaintext_len;
        result.protection = protection.code();
        Ok(())
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn freeze_session_after_boundary_failure(handle: u64) {
    let _ = with_session(handle, |session| {
        session.freeze_after_boundary_failure();
        Ok(())
    });
}

pub unsafe fn session_commit_prepare(
    request: *const MlsSessionCommitPrepareRequestV1,
    result: *mut MlsSessionCommitPrepareResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionCommitPrepareResultV1>(),
    )?;
    result.reset_payload();
    unsafe { clear_output_length(result.output_length)? };
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCommitPrepareRequestV1>(),
    )?;
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        result.output,
        result.output_capacity,
        result.output_length,
        MAX_MLS_WIRE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let (commit, digest, epoch) = with_session(request.session_handle, |session| {
            session.prepare_commit().map_err(map_error)
        })?;
        result.digest = digest;
        result.epoch = epoch;
        write_output(
            &commit,
            result.output,
            result.output_capacity,
            result.output_length,
            MAX_MLS_WIRE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Confirms durable enqueue of the exact local Commit returned by
/// [`session_commit_prepare`]. A caller-supplied replacement digest can never
/// advance the provider ratchet.
pub unsafe fn session_commit_confirm(
    request: *const MlsSessionCommitConfirmRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCommitConfirmRequestV1>(),
    )?;
    let digest = unsafe { read_fixed_nonzero::<32>(request.commit_digest)? };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        with_session(request.session_handle, |session| {
            session
                .confirm_commit_enqueued(digest, request.update_slot)
                .map_err(map_error)
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        let _ = digest;
        Err(NativeError::Unavailable)
    }
}

pub unsafe fn session_commit_receive(
    request: *const MlsSessionCommitReceiveRequestV1,
    result: *mut MlsSessionCommitReceiveResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionCommitReceiveResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCommitReceiveRequestV1>(),
    )?;
    unsafe {
        input_slice(
            request.commit,
            request.commit_len,
            MAX_MLS_WIRE_BYTES,
            false,
        )?
    };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let commit = unsafe {
            input_slice(
                request.commit,
                request.commit_len,
                MAX_MLS_WIRE_BYTES,
                false,
            )?
        };
        let (disposition, epoch) = with_session(request.session_handle, |session| {
            let disposition = session.receive_commit(commit).map_err(map_error)?;
            Ok((disposition, session.epoch()))
        })?;
        result.disposition = disposition;
        result.epoch = epoch;
        Ok(())
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

pub unsafe fn session_commit_ack(request: *const MlsSessionCommitAckRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCommitAckRequestV1>(),
    )?;
    let wire = unsafe { input_slice(request.wire, request.wire_len, MAX_MLS_WIRE_BYTES, false)? };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        with_session(request.session_handle, |session| {
            session.acknowledge_commit(wire).map_err(map_error)
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        let _ = wire;
        Err(NativeError::Unavailable)
    }
}

/// Prepares the receiver's exact encrypted CommitAck without activating the
/// receiver. The caller must durably enqueue the returned bytes and invoke
/// [`session_commit_ack_confirm`] with the matching digest.
pub unsafe fn session_commit_ack_prepare(
    request: *const MlsSessionCommitAckPrepareRequestV1,
    result: *mut MlsSessionCommitAckPrepareResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionCommitAckPrepareResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCommitAckPrepareRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    validate_session_handle(request.session_handle)?;
    validate_stateful_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_MLS_WIRE_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let (wire, digest, epoch) = with_session(request.session_handle, |session| {
            session.prepare_commit_ack().map_err(map_error)
        })?;
        result.epoch = epoch;
        result.digest = digest;
        write_output(
            &wire,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_MLS_WIRE_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

/// Confirms durable enqueue of the exact receiver-side CommitAck ciphertext.
pub unsafe fn session_commit_ack_confirm(
    request: *const MlsSessionCommitAckConfirmRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionCommitAckConfirmRequestV1>(),
    )?;
    let digest = unsafe { read_fixed_nonzero::<32>(request.wire_digest)? };
    validate_session_handle(request.session_handle)?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        with_session(request.session_handle, |session| {
            session
                .confirm_commit_ack_enqueued(digest, request.update_slot)
                .map_err(map_error)
        })
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        let _ = digest;
        Err(NativeError::Unavailable)
    }
}

pub unsafe fn session_snapshot_export(
    request: *const MlsSessionSnapshotExportRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionSnapshotExportRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    validate_session_handle(request.session_handle)?;
    validate_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_SESSION_SNAPSHOT_BYTES,
    )?;
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let snapshot = with_session(request.session_handle, |session| {
            session
                .snapshot()
                .map_err(map_error)?
                .encode()
                .map_err(map_error)
        })?;
        write_output(
            &snapshot,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_SESSION_SNAPSHOT_BYTES,
        )
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    Err(NativeError::Unavailable)
}

pub unsafe fn session_restore(
    request: *const MlsSessionRestoreRequestV1,
    result: *mut MlsSessionRestoreResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsSessionRestoreResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsSessionRestoreRequestV1>(),
    )?;
    if request.local_identity_handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    unsafe {
        input_slice(
            request.snapshot,
            request.snapshot_len,
            MAX_SESSION_SNAPSHOT_BYTES,
            false,
        )?;
        input_slice(
            request.trusted_receipt,
            request.trusted_receipt_len,
            MAX_CONTROL_BYTES,
            false,
        )?;
    }
    // A metadata snapshot does not contain the OpenMLS ratchet tree or
    // provider storage rows. Until a durable, device-bound receipt format is
    // linked, accepting it would silently create a forked session. Keep
    // restore explicitly unavailable even when the memory-only candidate is
    // compiled.
    Err(NativeError::Unavailable)
}

fn validate_create_request(request: &MlsSessionCreateRequestV1) -> NativeResult {
    if request.local_identity_handle == 0
        || request.reserved_bytes.iter().any(|byte| *byte != 0)
        || !matches!(
            request.role,
            SESSION_ROLE_INITIATOR | SESSION_ROLE_RECIPIENT
        )
        || request.initial_epoch == u64::MAX
    {
        return Err(NativeError::InvalidParameter);
    }
    unsafe {
        input_slice(
            request.peer_certificate,
            request.peer_certificate_len,
            MAX_DEVICE_CERTIFICATE_BYTES,
            false,
        )?;
        read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.peer_leaf_signature_public_key)?;
        read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.trusted_root_public_key)?;
        if request.predecessor_certificate_len > 0 {
            input_slice(
                request.predecessor_certificate,
                request.predecessor_certificate_len,
                MAX_DEVICE_CERTIFICATE_BYTES,
                false,
            )?;
        } else if !request.predecessor_certificate.is_null() {
            return Err(NativeError::InvalidParameter);
        }
        // The generation is part of the replay/rollback domain.  A zero
        // sentinel would allow two otherwise unrelated conversations to be
        // represented by the same scope, so reject it at the native boundary
        // before a provider can allocate any state.
        read_fixed_nonzero::<CONVERSATION_GENERATION_BYTES>(request.conversation_generation)?;
    }
    Ok(())
}

fn validate_header(
    struct_size: u32,
    abi_version: u32,
    reserved: u64,
    expected_size: usize,
) -> NativeResult {
    let expected = u32::try_from(expected_size).map_err(|_| NativeError::InvalidLength)?;
    if struct_size != expected {
        return Err(NativeError::InvalidLength);
    }
    if abi_version != SESSION_ABI_VERSION || reserved != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

unsafe fn request_ref<'a, T>(pointer: *const T) -> NativeResult<&'a T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the ABI caller promises a complete, aligned structure; the
    // null check above prevents dereferencing a null pointer.
    Ok(unsafe { &*pointer })
}

unsafe fn result_mut<'a, T>(pointer: *mut T) -> NativeResult<&'a mut T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the ABI caller promises writable storage for a complete result.
    Ok(unsafe { &mut *pointer })
}

unsafe fn input_slice<'a>(
    pointer: *const u8,
    length: usize,
    maximum: usize,
    allow_empty: bool,
) -> NativeResult<&'a [u8]> {
    if length > maximum || (!allow_empty && length == 0) {
        return Err(NativeError::InvalidLength);
    }
    if length == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: length and non-null pointer were checked above; ownership stays
    // with the caller for the duration of the synchronous FFI call.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

unsafe fn read_fixed<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut output = [0_u8; N];
    // SAFETY: the ABI contract requires at least N readable bytes for fixed
    // fields; these bytes are copied before the function returns.
    unsafe { output.copy_from_slice(slice::from_raw_parts(pointer, N)) };
    Ok(output)
}

unsafe fn read_fixed_nonzero<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    let value = unsafe { read_fixed::<N>(pointer)? };
    if value.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(value)
}

unsafe fn clear_output_length(pointer: *mut usize) -> NativeResult {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: pointer was checked non-null and points to caller-owned size_t.
    unsafe { pointer.write(0) };
    Ok(())
}

fn validate_output_region(
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    maximum: usize,
) -> NativeResult {
    if output_length.is_null() {
        return Err(NativeError::NullPointer);
    }
    if output_capacity > maximum {
        return Err(NativeError::InvalidLength);
    }
    if output_capacity > 0 && output.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

/// Validates an output region before an operation that can consume or
/// advance provider state.  Those operations cannot discover their exact
/// ciphertext/plaintext length without asking the provider to perform the
/// ratchet step, so accepting a short caller buffer would leave a mutation
/// with no usable result.  Requiring the already-established protocol budget
/// gives the ABI a deterministic preflight barrier; callers that need a
/// smaller allocation must use the higher-level bounded adapter, which owns
/// an exact retry ticket.
fn validate_stateful_output_region(
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    maximum: usize,
) -> NativeResult {
    validate_output_region(output, output_capacity, output_length, maximum)?;
    // In the default graph there is no provider state to protect and the
    // historical fail-closed result remains `Unavailable` after ordinary
    // shape validation.  The stricter capacity barrier is only meaningful
    // when the stateful provider is actually linked.
    #[cfg(feature = "secure-communication-openmls-provider")]
    if output_capacity < maximum {
        return Err(NativeError::BufferTooSmall);
    }
    Ok(())
}

/// Copies a provider result only after checking the caller's complete output
/// region. On a short buffer the required length is reported and no payload
/// bytes are written, matching the other native ABI adapters.
#[cfg(feature = "secure-communication-openmls-provider")]
fn write_output(
    bytes: &[u8],
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    maximum: usize,
) -> NativeResult {
    if output_length.is_null() {
        return Err(NativeError::NullPointer);
    }
    unsafe { output_length.write(0) };
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(NativeError::InvalidLength);
    }
    unsafe { output_length.write(bytes.len()) };
    if output_capacity < bytes.len() {
        return Err(NativeError::BufferTooSmall);
    }
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    unsafe { slice::from_raw_parts_mut(output, bytes.len()) }.copy_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
#[path = "session_ffi_tests.rs"]
mod tests;
