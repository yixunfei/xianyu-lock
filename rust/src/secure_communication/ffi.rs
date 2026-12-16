//! Versioned opaque ABI for the secure-communication preview boundary.
//!
//! Every operation uses an exact-size request structure. Structured outputs
//! carry the same ABI header, so a layout mismatch fails before secrets or
//! caller-owned buffers are touched.

use std::mem::size_of;
use std::slice;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;

#[cfg(test)]
use super::compute_key_package_ref;
use super::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_CAPSULE_BYTES, MAX_INVITATION_BYTES, MAX_KEY_PACKAGE_BYTES,
    MAX_TRANSPORT_OFFER_BYTES,
};
use super::{
    DeliveryCapsule, DeviceIdentity, IdentityRecoveryBlobV1, IdentityRecoveryKey,
    SecureCommunicationError, create_encoded_pairing_invitation,
    inspect_encoded_pairing_invitation, inspect_encoded_pairing_invitation_trusted,
    provision_first_device,
};
#[cfg(all(test, feature = "secure-communication-openmls-provider"))]
use super::{IdentityVaultKey, RootIdentityVault};

pub const ABI_VERSION: u32 = 1;
pub const CAPABILITY_IDENTITY: u64 = 1 << 0;
pub const CAPABILITY_INVITATION: u64 = 1 << 1;
pub const CAPABILITY_CAPSULE_INSPECTION: u64 = 1 << 2;
/// A real, audited OpenMLS provider plus the product session adapter.  The
/// bit is deliberately not included in `CAPABILITIES` until that provider is
/// linked into the release graph.
pub const CAPABILITY_MLS_SESSION: u64 = 1 << 3;
/// Encrypted, crash-durable state publication backed by an approved platform
/// store and rollback anchor.  Memory-only stores must never set this bit.
pub const CAPABILITY_DURABLE_PERSISTENCE: u64 = 1 << 4;
/// Detects database rollback while the external platform anchor is retained.
/// Read `cvt_secure_communication_rollback_scope` for the actual scope; this
/// bit does not promise freshness after a coordinated application restore.
pub const CAPABILITY_ROLLBACK_PROTECTION: u64 = 1 << 5;
pub const CAPABILITY_PROTECTED_SURFACE: u64 = 1 << 6;
pub const CAPABILITY_LAN_QUIC: u64 = 1 << 7;
pub const CAPABILITY_BLE_GATT: u64 = 1 << 8;
pub const CAPABILITY_RELAY: u64 = 1 << 9;
pub const CAPABILITY_MAILBOX: u64 = 1 << 10;
pub const CAPABILITY_PUBLIC_CARD_LIFECYCLE: u64 = 1 << 11;
pub const CAPABILITY_STEGO_CARRIER: u64 = 1 << 12;
pub const CAPABILITY_ENCRYPTED_STORAGE: u64 = 1 << 13;
/// An encrypted identity recovery package can only be used when its wrapping
/// key is supplied by a reviewed platform binding. The default product graph
/// deliberately leaves this bit disabled.
pub const CAPABILITY_IDENTITY_RECOVERY: u64 = 1 << 14;
pub const CAPABILITY_DEVICE_KEY_BINDING: u64 = 1 << 15;
/// Rust-owned credential handles can be consumed by MLS send and produced by
/// MLS receive without copying application plaintext through Dart memory.
pub const CAPABILITY_PROTECTED_MESSAGE_IO: u64 = 1 << 16;
/// Every capability bit understood by this ABI, including capabilities that
/// remain disabled in the default product build. Consumers use this mask to
/// reject future/unknown bits before making an admission decision.
pub const KNOWN_CAPABILITIES: u64 = CAPABILITY_IDENTITY
    | CAPABILITY_INVITATION
    | CAPABILITY_CAPSULE_INSPECTION
    | CAPABILITY_MLS_SESSION
    | CAPABILITY_DURABLE_PERSISTENCE
    | CAPABILITY_ROLLBACK_PROTECTION
    | CAPABILITY_PROTECTED_SURFACE
    | CAPABILITY_LAN_QUIC
    | CAPABILITY_BLE_GATT
    | CAPABILITY_RELAY
    | CAPABILITY_MAILBOX
    | CAPABILITY_PUBLIC_CARD_LIFECYCLE
    | CAPABILITY_STEGO_CARRIER
    | CAPABILITY_ENCRYPTED_STORAGE
    | CAPABILITY_IDENTITY_RECOVERY
    | CAPABILITY_DEVICE_KEY_BINDING
    | CAPABILITY_PROTECTED_MESSAGE_IO;
// Compile-time candidate features are not product security evidence. These
// bits stay closed until the runtime gate can prove the complete strict_v1
// platform, persistence, recovery and protected-surface requirements.
pub const CAPABILITIES: u64 =
    CAPABILITY_IDENTITY | CAPABILITY_INVITATION | CAPABILITY_CAPSULE_INSPECTION;

pub const INVITATION_ENVELOPE_SIGNATURE_VERIFIED: u32 = 1 << 0;
pub const INVITATION_CERTIFICATE_SIGNATURE_VERIFIED: u32 = 1 << 1;
pub const INVITATION_VALIDITY_WINDOW_VERIFIED: u32 = 1 << 2;
pub const INVITATION_CERTIFICATE_LINEAGE_COMPLETE: u32 = 1 << 3;
pub const INVITATION_MLS_LEAF_KEY_BOUND: u32 = 1 << 4;
/// Set only when a future admission path has checked the certificate against
/// a locally persisted trust anchor.  The Phase 0.2 structural verifier never
/// sets this bit, so a preview result cannot be mistaken for trusted contact
/// admission.
pub const INVITATION_TRUST_ANCHOR_VERIFIED: u32 = 1 << 5;
pub const KNOWN_INVITATION_VERIFICATION_FLAGS: u32 = INVITATION_ENVELOPE_SIGNATURE_VERIFIED
    | INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
    | INVITATION_VALIDITY_WINDOW_VERIFIED
    | INVITATION_CERTIFICATE_LINEAGE_COMPLETE
    | INVITATION_MLS_LEAF_KEY_BOUND
    | INVITATION_TRUST_ANCHOR_VERIFIED;

pub const fn known_capabilities() -> u64 {
    KNOWN_CAPABILITIES
}

pub const fn known_invitation_verification_flags() -> u32 {
    KNOWN_INVITATION_VERIFICATION_FLAGS
}

/// Recovery is an aggregate capability: an encrypted blob is not useful
/// without the platform-bound wrapping key and rollback/device binding that
/// protects it. Keep this predicate in the Rust ABI module so every exported
/// entry point applies the same fail-closed rule.
pub fn identity_recovery_capability_available() -> bool {
    let required = CAPABILITY_IDENTITY_RECOVERY
        | CAPABILITY_DEVICE_KEY_BINDING
        | CAPABILITY_ROLLBACK_PROTECTION;
    super::runtime_capabilities::snapshot() & required == required
}

const MAX_INVITATION_HANDLES: usize = 64;
const PUBLIC_KEY_BYTES: usize = 32;
const CERTIFICATE_BYTES: usize = 512;
const INVITATION_ID_BYTES: usize = 16;
const RECOVERY_KEY_BYTES: usize = 32;
pub(crate) const MAX_RECOVERY_BLOB_BYTES: usize = 4096;

#[derive(Clone)]
enum PrivateInvitation {
    /// Legacy preview invitations are deliberately process-local. They are
    /// retained for the structural identity API, which has no durable store
    /// to bind to.
    Transient { encoded: Zeroizing<Vec<u8>> },
    /// Invitations created from a durable identity are represented only by
    /// their persisted id. The encrypted bytes are reloaded from the durable
    /// aggregate for each operation and never retained in this handle table.
    Durable {
        identity_handle: u64,
        invitation_id: [u8; INVITATION_ID_BYTES],
    },
}

static INVITATIONS: OnceLock<Mutex<HandleTable<PrivateInvitation>>> = OnceLock::new();

#[repr(C)]
pub struct IdentityCreateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub not_before_slot: u64,
    pub not_after_slot: u64,
}

#[repr(C)]
pub struct IdentityCreateResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
}

#[repr(C)]
pub struct IdentityDestroyRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
}

#[repr(C)]
pub struct IdentityExportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct IdentityRecoveryExportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub recovery_key: *const u8,
    pub recovery_key_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct IdentityRecoveryImportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub recovery_key: *const u8,
    pub recovery_key_len: usize,
    pub blob: *const u8,
    pub blob_len: usize,
}

#[repr(C)]
pub struct IdentityRecoveryImportResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
}

#[repr(C)]
pub struct InvitationCreateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub key_package_ref: *const u8,
    pub key_package: *const u8,
    pub key_package_len: usize,
    pub created_slot: u64,
    pub expires_slot: u64,
    pub capabilities: u64,
    pub transport_offer: *const u8,
    pub transport_offer_len: usize,
}

#[repr(C)]
pub struct InvitationCreateResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
}

#[repr(C)]
pub struct InvitationVerifyRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub invitation_handle: u64,
    pub current_slot: u64,
}

/// Explicit trusted-admission request. The caller must provide a root key
/// already loaded from its local trust store and the MLS leaf key obtained from
/// the provider. The peer-supplied certificate is never allowed to self-promote
/// either value.
#[repr(C)]
pub struct InvitationTrustedVerifyRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub invitation_handle: u64,
    pub current_slot: u64,
    pub trusted_root_public_key: *const u8,
    pub predecessor_certificate: *const u8,
    pub predecessor_certificate_len: usize,
    pub expected_mls_leaf_signature_public_key: *const u8,
}

#[repr(C)]
pub struct InvitationVerificationResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub certificate_serial: u64,
    pub invitation_id: [u8; INVITATION_ID_BYTES],
    pub key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    pub root_public_key: [u8; PUBLIC_KEY_BYTES],
    pub certificate_hash: [u8; 32],
    pub predecessor_hash: [u8; 32],
    pub mls_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    pub key_package_hash: [u8; 32],
    pub suite_id: u16,
    pub reserved_u16: u16,
    pub verification_flags: u32,
}

#[repr(C)]
pub struct InvitationDestroyRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
}

#[repr(C)]
pub struct CapsuleInspectRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub input: *const u8,
    pub input_length: usize,
}

#[repr(C)]
pub struct CapsuleInspectionResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub encoded_bytes: u64,
    pub bucket_id: u8,
    pub reserved_bytes: [u8; 7],
}

impl IdentityCreateResultV1 {
    fn reset_payload(&mut self) {
        self.handle = 0;
    }
}

impl InvitationCreateResultV1 {
    fn reset_payload(&mut self) {
        self.handle = 0;
    }
}

impl InvitationVerificationResultV1 {
    fn reset_payload(&mut self) {
        self.certificate_serial = 0;
        self.invitation_id = [0; INVITATION_ID_BYTES];
        self.key_package_ref = [0; KEY_PACKAGE_REF_BYTES];
        self.root_public_key = [0; PUBLIC_KEY_BYTES];
        self.certificate_hash = [0; 32];
        self.predecessor_hash = [0; 32];
        self.mls_leaf_signature_public_key = [0; PUBLIC_KEY_BYTES];
        self.key_package_hash = [0; 32];
        self.suite_id = 0;
        self.reserved_u16 = 0;
        self.verification_flags = 0;
    }
}

impl CapsuleInspectionResultV1 {
    fn reset_payload(&mut self) {
        self.encoded_bytes = 0;
        self.bucket_id = 0;
        self.reserved_bytes = [0; 7];
    }
}

fn get_identity_device(handle: u64) -> NativeResult<Arc<DeviceIdentity>> {
    super::identity_handle_registry::get_device(handle)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn register_persistent_identity_handle() -> NativeResult<u64> {
    super::identity_handle_registry::reserve_persistent()
}

pub(crate) fn destroy_registered_identity_handle(handle: u64) -> NativeResult {
    super::identity_handle_registry::destroy(handle)
}

/// Returns a Rust-owned identity reference for provider-backed session
/// creation. The registry lock is released before any MLS work begins; the
/// `Arc` keeps the identity alive without exposing signing material through
/// the FFI boundary.
#[cfg(feature = "secure-communication-openmls-provider")]
pub(crate) fn get_identity_for_session(handle: u64) -> NativeResult<Arc<DeviceIdentity>> {
    get_identity_device(handle)
}

/// Inserts a fully provisioned identity for provider-bound unit tests.  The
/// production ABI intentionally exposes only `identity_create` and encrypted
/// recovery import; sharing a root vault between two test endpoints must not
/// become an accidental public capability.
#[cfg(all(test, feature = "secure-communication-openmls-provider"))]
pub(crate) fn insert_test_identity(
    vault_key: IdentityVaultKey,
    root_vault: RootIdentityVault,
    device: DeviceIdentity,
) -> NativeResult<u64> {
    super::identity_handle_registry::insert_transient(vault_key, root_vault, device)
}

fn invitations() -> &'static Mutex<HandleTable<PrivateInvitation>> {
    INVITATIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_INVITATION_HANDLES)))
}

fn lock_invitations() -> NativeResult<MutexGuard<'static, HandleTable<PrivateInvitation>>> {
    invitations()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn import_private_invitation(
    encoded: Zeroizing<Vec<u8>>,
    slot: u64,
) -> NativeResult<u64> {
    crate::secure_communication::DurableInvitationFacts::inspect(&encoded, slot)
        .map_err(map_error)?;
    lock_invitations()?.insert(Arc::new(PrivateInvitation::Transient { encoded }))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn clone_private_invitation(handle: u64) -> NativeResult<Zeroizing<Vec<u8>>> {
    let invitation = lock_invitations()?.get(handle)?;
    match invitation.as_ref() {
        PrivateInvitation::Transient { encoded } => Ok(Zeroizing::new(encoded.to_vec())),
        PrivateInvitation::Durable {
            identity_handle,
            invitation_id,
        } => super::durable_identity_ffi::load_invitation_if_managed(
            *identity_handle,
            invitation_id,
        )?
        .ok_or(NativeError::InvalidHandle),
    }
}

fn invitation_bytes_at(handle: u64, current_slot: u64) -> NativeResult<Zeroizing<Vec<u8>>> {
    let invitation = lock_invitations()?.get(handle)?;
    match invitation.as_ref() {
        PrivateInvitation::Transient { encoded } => Ok(Zeroizing::new(encoded.to_vec())),
        PrivateInvitation::Durable {
            identity_handle,
            invitation_id,
        } => super::durable_identity_ffi::recover_invitation_if_managed(
            *identity_handle,
            invitation_id,
            current_slot,
        )?
        .ok_or(NativeError::InvalidHandle),
    }
}

/// Exports an encrypted recovery blob. The recovery key is copied into
/// zeroizing Rust storage for the duration of the call and is never retained
/// by the identity registry.
pub unsafe fn identity_recovery_export(
    request: *const IdentityRecoveryExportRequestV1,
) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header::<IdentityRecoveryExportRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.output_length.is_null() {
        return Err(NativeError::NullPointer);
    }
    unsafe { request.output_length.write(0) };

    // The legacy blob ABI is only valid for process-local identities.  A
    // durable identity is recovered through its device-bound directory and
    // platform key; exporting that handle through this caller-key API would
    // either fail with a misleading InvalidHandle or create a portable copy
    // that strict_v1 must never admit.
    if super::durable_identity_ffi::is_managed(request.identity_handle)? {
        return Err(NativeError::Unavailable);
    }

    let recovery_key = unsafe {
        read_fixed_len::<RECOVERY_KEY_BYTES>(request.recovery_key, request.recovery_key_len)
    }?;
    let recovery_key = IdentityRecoveryKey::from_bytes(recovery_key).map_err(map_error)?;
    let (device, root_vault, vault_key) =
        super::identity_handle_registry::get_components(request.identity_handle)?;
    let blob = IdentityRecoveryBlobV1::create(&recovery_key, &vault_key, &root_vault, &device)
        .map_err(map_error)?;
    let encoded = blob.encode().map_err(map_error)?;
    write_bytes(
        &encoded,
        request.output,
        request.output_capacity,
        request.output_length,
        MAX_RECOVERY_BLOB_BYTES,
    )
}

/// Imports an encrypted recovery blob into a fresh generation-protected
/// identity handle. No transient invitation or previous handle is restored.
pub unsafe fn identity_recovery_import(
    request: *const IdentityRecoveryImportRequestV1,
    result: *mut IdentityRecoveryImportResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<IdentityRecoveryImportResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.handle = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<IdentityRecoveryImportRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let recovery_key = unsafe {
        read_fixed_len::<RECOVERY_KEY_BYTES>(request.recovery_key, request.recovery_key_len)
    }?;
    let blob = unsafe {
        input_slice(
            request.blob,
            request.blob_len,
            MAX_RECOVERY_BLOB_BYTES,
            false,
        )
    }?;
    let recovery_key = IdentityRecoveryKey::from_bytes(recovery_key).map_err(map_error)?;
    let blob = IdentityRecoveryBlobV1::decode(blob).map_err(map_error)?;
    let (vault_key, root_vault, device) = blob.restore(&recovery_key).map_err(map_error)?;
    result.handle =
        super::identity_handle_registry::insert_transient(vault_key, root_vault, device)?;
    Ok(())
}

/// # Safety
///
/// Both pointers must reference their complete ABI structures for this call.
pub unsafe fn identity_create(
    request: *const IdentityCreateRequestV1,
    result: *mut IdentityCreateResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<IdentityCreateResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header::<IdentityCreateRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let (vault_key, root_vault, device) =
        provision_first_device(request.not_before_slot, request.not_after_slot)
            .map_err(map_error)?;
    result.handle =
        super::identity_handle_registry::insert_transient(vault_key, root_vault, device)?;
    Ok(())
}

/// # Safety
///
/// `request` must reference a complete ABI request structure for this call.
pub unsafe fn identity_destroy(request: *const IdentityDestroyRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header::<IdentityDestroyRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if super::durable_identity_ffi::destroy_if_managed(request.handle)? {
        return Ok(());
    }
    destroy_registered_identity_handle(request.handle)
}

/// # Safety
///
/// The request and all non-null output regions must remain valid for this call.
pub unsafe fn identity_export_certificate(request: *const IdentityExportRequestV1) -> NativeResult {
    let request = unsafe { validated_export_request(request)? };
    let identity = get_identity_device(request.handle)?;
    write_bytes(
        &identity.certificate().encode().map_err(map_error)?,
        request.output,
        request.output_capacity,
        request.output_length,
        CERTIFICATE_BYTES,
    )
}

/// # Safety
///
/// The request and all non-null output regions must remain valid for this call.
pub unsafe fn identity_export_root_public_key(
    request: *const IdentityExportRequestV1,
) -> NativeResult {
    let request = unsafe { validated_export_request(request)? };
    let identity = get_identity_device(request.handle)?;
    write_bytes(
        &identity.root_public_key(),
        request.output,
        request.output_capacity,
        request.output_length,
        PUBLIC_KEY_BYTES,
    )
}

/// # Safety
///
/// The request and all referenced input/output regions must remain valid for
/// the duration of this call.
pub unsafe fn invitation_create(
    request: *const InvitationCreateRequestV1,
    result: *mut InvitationCreateResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<InvitationCreateResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header::<InvitationCreateRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let key_package_ref = read_fixed::<KEY_PACKAGE_REF_BYTES>(request.key_package_ref)?;
    let key_package = unsafe {
        input_slice(
            request.key_package,
            request.key_package_len,
            MAX_KEY_PACKAGE_BYTES,
            false,
        )
    }?;
    let transport_offer = unsafe {
        input_slice(
            request.transport_offer,
            request.transport_offer_len,
            MAX_TRANSPORT_OFFER_BYTES,
            true,
        )
    }?;
    let identity = get_identity_device(request.identity_handle)?;
    let encoded = create_encoded_pairing_invitation(
        &identity,
        key_package_ref,
        key_package,
        request.created_slot,
        request.expires_slot,
        request.capabilities,
        transport_offer,
    )
    .map_err(map_error)?;
    if encoded.len() > MAX_INVITATION_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // The invitation handle table and the durable pairing aggregate form one
    // publication boundary for durable identities. Preflight the bounded
    // handle table while holding its lock, then persist before inserting the
    // opaque reference so a full/exhausted table cannot leave a durable
    // invitation with no returned handle.
    let mut invitations = lock_invitations()?;
    if !invitations.can_insert() {
        return Err(NativeError::InvalidLength);
    }
    let durable = super::durable_identity_ffi::store_local_invitation_if_managed(
        request.identity_handle,
        &encoded,
        request.created_slot,
    )?;
    let value = match durable {
        Some(invitation_id) => PrivateInvitation::Durable {
            identity_handle: request.identity_handle,
            invitation_id,
        },
        None => PrivateInvitation::Transient { encoded },
    };
    result.handle = invitations.insert(Arc::new(value))?;
    Ok(())
}

/// # Safety
///
/// Both pointers and the request input region must remain valid for this call.
/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn invitation_verify(
    request: *const InvitationVerifyRequestV1,
    result: *mut InvitationVerificationResultV1,
) -> NativeResult {
    unsafe { invitation_verify_with_clock(request, result, false) }
}

pub unsafe fn invitation_verify_with_clock(
    request: *const InvitationVerifyRequestV1,
    result: *mut InvitationVerificationResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<InvitationVerificationResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    validate_header::<InvitationVerifyRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let encoded = invitation_bytes_at(request.invitation_handle, request.current_slot)?;
    let inspection =
        inspect_encoded_pairing_invitation(&encoded, request.current_slot).map_err(map_error)?;
    let certificate = inspection.certificate;
    let lineage_complete =
        certificate.serial == 1 && certificate.predecessor_hash.iter().all(|byte| *byte == 0);
    result.certificate_serial = certificate.serial;
    result.invitation_id = inspection.invitation_id;
    result.key_package_ref = inspection.key_package_ref;
    result.root_public_key = certificate.root_public_key;
    result.certificate_hash = certificate.canonical_hash().map_err(map_error)?;
    result.predecessor_hash = certificate.predecessor_hash;
    result.mls_leaf_signature_public_key = certificate.mls_leaf_signature_public_key;
    result.key_package_hash = inspection.key_package_hash;
    result.suite_id = certificate.suite_id;
    result.reserved_u16 = 0;
    // Structural verification never self-promotes trust or an MLS leaf
    // binding.  Those facts are supplied only by an approved provider/trust
    // store admission path.  Do not mask the bits after construction: doing
    // so made it too easy for a future caller to assume this verifier had
    // actually checked them.
    result.verification_flags = INVITATION_ENVELOPE_SIGNATURE_VERIFIED
        | INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
        | INVITATION_VALIDITY_WINDOW_VERIFIED
        | if lineage_complete {
            INVITATION_CERTIFICATE_LINEAGE_COMPLETE
        } else {
            0
        };
    Ok(())
}

/// Performs trusted invitation admission and returns all activation facts.
/// Structural preview remains available through [`invitation_verify`], but it
/// intentionally cannot set the trust-anchor or MLS-leaf bits.
/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn invitation_verify_trusted(
    request: *const InvitationTrustedVerifyRequestV1,
    result: *mut InvitationVerificationResultV1,
) -> NativeResult {
    unsafe { invitation_verify_trusted_with_clock(request, result, false) }
}

pub unsafe fn invitation_verify_trusted_with_clock(
    request: *const InvitationTrustedVerifyRequestV1,
    result: *mut InvitationVerificationResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<InvitationVerificationResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    validate_header::<InvitationTrustedVerifyRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let trusted_root = read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.trusted_root_public_key)?;
    let expected_leaf =
        read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.expected_mls_leaf_signature_public_key)?;
    let predecessor = unsafe {
        if request.predecessor_certificate_len == 0 {
            if !request.predecessor_certificate.is_null() {
                return Err(NativeError::InvalidParameter);
            }
            None
        } else {
            Some(input_slice(
                request.predecessor_certificate,
                request.predecessor_certificate_len,
                CERTIFICATE_BYTES,
                false,
            )?)
        }
    };
    let encoded = invitation_bytes_at(request.invitation_handle, request.current_slot)?;
    let inspection = inspect_encoded_pairing_invitation_trusted(
        &encoded,
        request.current_slot,
        trusted_root,
        predecessor,
        expected_leaf,
    )
    .map_err(map_error)?;
    result.certificate_serial = inspection.certificate.serial;
    result.invitation_id = inspection.invitation_id;
    result.key_package_ref = inspection.key_package_ref;
    result.root_public_key = inspection.certificate.root_public_key;
    result.certificate_hash = inspection.certificate.canonical_hash().map_err(map_error)?;
    result.predecessor_hash = inspection.certificate.predecessor_hash;
    result.mls_leaf_signature_public_key = inspection.certificate.mls_leaf_signature_public_key;
    result.key_package_hash = inspection.key_package_hash;
    result.suite_id = inspection.certificate.suite_id;
    result.reserved_u16 = 0;
    result.verification_flags = INVITATION_ENVELOPE_SIGNATURE_VERIFIED
        | INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
        | INVITATION_VALIDITY_WINDOW_VERIFIED
        | INVITATION_CERTIFICATE_LINEAGE_COMPLETE
        | INVITATION_MLS_LEAF_KEY_BOUND
        | INVITATION_TRUST_ANCHOR_VERIFIED;
    Ok(())
}

/// # Safety
///
/// `request` must reference a complete ABI request structure for this call.
pub unsafe fn invitation_destroy(request: *const InvitationDestroyRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header::<InvitationDestroyRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    lock_invitations()?.destroy(request.handle)
}

/// # Safety
///
/// Both pointers and the request input region must remain valid for this call.
pub unsafe fn capsule_inspect(
    request: *const CapsuleInspectRequestV1,
    result: *mut CapsuleInspectionResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<CapsuleInspectionResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header::<CapsuleInspectRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let input = unsafe {
        input_slice(
            request.input,
            request.input_length,
            MAX_CAPSULE_BYTES,
            false,
        )
    }?;
    let capsule = DeliveryCapsule::parse(input).map_err(map_error)?;
    result.encoded_bytes =
        u64::try_from(capsule.bytes().len()).map_err(|_| NativeError::InvalidLength)?;
    result.bucket_id = capsule.bucket_id();
    result.reserved_bytes = [0; 7];
    Ok(())
}

fn validate_header<T>(struct_size: u32, abi_version: u32, reserved: u64) -> NativeResult {
    let expected_size = u32::try_from(size_of::<T>()).map_err(|_| NativeError::InvalidLength)?;
    if struct_size != expected_size {
        return Err(NativeError::InvalidLength);
    }
    if abi_version != ABI_VERSION || reserved != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

unsafe fn validated_export_request<'a>(
    request: *const IdentityExportRequestV1,
) -> NativeResult<&'a IdentityExportRequestV1> {
    let request = unsafe { request_ref(request)? };
    validate_header::<IdentityExportRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.output_length.is_null() {
        return Err(NativeError::NullPointer);
    }
    // Clear a caller's previous length before any handle lookup or encoding
    // work. A failed export must never leave stale output metadata usable.
    unsafe { request.output_length.write(0) };
    Ok(request)
}

unsafe fn request_ref<'a, T>(pointer: *const T) -> NativeResult<&'a T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(unsafe { &*pointer })
}

unsafe fn result_mut<'a, T>(pointer: *mut T) -> NativeResult<&'a mut T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(unsafe { &mut *pointer })
}

fn write_bytes(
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
    if bytes.len() > maximum {
        return Err(NativeError::InvalidLength);
    }
    unsafe { output_length.write(bytes.len()) };
    if output_capacity < bytes.len() {
        return Err(NativeError::BufferTooSmall);
    }
    if !bytes.is_empty() && output.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !bytes.is_empty() {
        unsafe { slice::from_raw_parts_mut(output, bytes.len()) }.copy_from_slice(bytes);
    }
    Ok(())
}

pub(crate) unsafe fn input_slice<'a>(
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
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

pub(crate) unsafe fn read_fixed_len<const N: usize>(
    pointer: *const u8,
    length: usize,
) -> NativeResult<[u8; N]> {
    if length != N {
        return Err(NativeError::InvalidLength);
    }
    read_fixed(pointer)
}

fn read_fixed_nonzero<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    let value = read_fixed::<N>(pointer)?;
    if value.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(value)
}

fn read_fixed<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut output = [0_u8; N];
    unsafe { output.copy_from_slice(slice::from_raw_parts(pointer, N)) };
    Ok(output)
}

pub(crate) fn map_error(error: SecureCommunicationError) -> NativeError {
    match error {
        SecureCommunicationError::InvalidLength => NativeError::InvalidLength,
        SecureCommunicationError::InvalidParameter
        | SecureCommunicationError::NonCanonical
        | SecureCommunicationError::UnsupportedVersion
        | SecureCommunicationError::UnsupportedSuite
        | SecureCommunicationError::UnsupportedValue => NativeError::InvalidParameter,
        SecureCommunicationError::Expired => NativeError::CommunicationExpired,
        SecureCommunicationError::ReplayDetected => NativeError::CommunicationReplay,
        SecureCommunicationError::SignatureInvalid
        | SecureCommunicationError::AuthenticationFailed => NativeError::AuthenticationFailed,
        SecureCommunicationError::CapacityExceeded => NativeError::InvalidLength,
        SecureCommunicationError::Conflict => NativeError::Conflict,
        SecureCommunicationError::NotFound => NativeError::NotFound,
        SecureCommunicationError::RollbackDetected => NativeError::RollbackDetected,
        SecureCommunicationError::StorageCorrupt => NativeError::StorageCorrupt,
        // Preserve the capability distinction across the ABI.  Mapping this
        // through the generic crypto branch would make an uninstalled
        // provider look like a cryptographic failure and could cause a
        // caller to retry or downgrade incorrectly.
        SecureCommunicationError::Unavailable => NativeError::Unavailable,
        _ => NativeError::CryptoFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header<T>() -> (u32, u32, u64) {
        (size_of::<T>() as u32, ABI_VERSION, 0)
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn identity_recovery_abi_layout_is_fixed_for_64_bit_hosts() {
        assert_eq!(size_of::<IdentityRecoveryExportRequestV1>(), 64);
        assert_eq!(size_of::<IdentityRecoveryImportRequestV1>(), 48);
        assert_eq!(size_of::<IdentityRecoveryImportResultV1>(), 24);
    }

    #[test]
    fn identity_and_invitation_abi_return_explicit_verification_facts() {
        let (struct_size, abi_version, reserved) = header::<IdentityCreateRequestV1>();
        let request = IdentityCreateRequestV1 {
            struct_size,
            abi_version,
            reserved,
            not_before_slot: 1,
            not_after_slot: 100,
        };
        let (struct_size, abi_version, reserved) = header::<IdentityCreateResultV1>();
        let mut result = IdentityCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: 0,
        };
        unsafe { identity_create(&request, &mut result) }.unwrap();
        let invitation = create_test_invitation(result.handle);
        let verification = verify_test_invitation(invitation).unwrap();
        assert_ne!(verification.invitation_id, [0; INVITATION_ID_BYTES]);
        assert_ne!(verification.certificate_hash, [0; 32]);
        assert_ne!(verification.key_package_hash, [0; 32]);
        assert_ne!(
            verification.verification_flags & INVITATION_CERTIFICATE_LINEAGE_COMPLETE,
            0
        );
        assert_eq!(
            verification.verification_flags & INVITATION_MLS_LEAF_KEY_BOUND,
            0
        );
        destroy_test_invitation(invitation);
        assert_eq!(
            verify_test_invitation(invitation).err(),
            Some(NativeError::InvalidHandle)
        );
        destroy_test_identity(result.handle);
    }

    #[test]
    fn abi_headers_reject_wrong_size_version_and_reserved_fields() {
        let (struct_size, abi_version, reserved) = header::<IdentityCreateRequestV1>();
        let mut request = IdentityCreateRequestV1 {
            struct_size: struct_size - 1,
            abi_version,
            reserved,
            not_before_slot: 1,
            not_after_slot: 2,
        };
        let (struct_size, abi_version, reserved) = header::<IdentityCreateResultV1>();
        let mut result = IdentityCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: 0,
        };
        assert_eq!(
            unsafe { identity_create(&request, &mut result) },
            Err(NativeError::InvalidLength)
        );
        request.struct_size = size_of::<IdentityCreateRequestV1>() as u32;
        request.abi_version = ABI_VERSION - 1;
        assert_eq!(
            unsafe { identity_create(&request, &mut result) },
            Err(NativeError::InvalidParameter)
        );
        request.abi_version = ABI_VERSION;
        request.reserved = 1;
        assert_eq!(
            unsafe { identity_create(&request, &mut result) },
            Err(NativeError::InvalidParameter)
        );
    }

    #[test]
    fn output_buffer_reports_required_length_without_partial_copy() {
        let bytes = b"abc";
        let mut output = [0_u8; 2];
        let mut length = 0_usize;
        assert_eq!(
            write_bytes(bytes, output.as_mut_ptr(), output.len(), &mut length, 8),
            Err(NativeError::BufferTooSmall)
        );
        assert_eq!(length, 3);
        assert_eq!(output, [0, 0]);
    }

    #[test]
    fn unavailable_core_errors_keep_the_explicit_native_code() {
        assert_eq!(
            map_error(SecureCommunicationError::Unavailable),
            NativeError::Unavailable
        );
        assert_ne!(
            map_error(SecureCommunicationError::Unavailable),
            NativeError::CryptoFailure
        );
    }

    #[test]
    fn structured_results_are_cleared_before_any_fallible_operation() {
        let (struct_size, abi_version, reserved) = header::<IdentityCreateRequestV1>();
        let request = IdentityCreateRequestV1 {
            struct_size,
            abi_version,
            reserved,
            not_before_slot: 9,
            not_after_slot: 9,
        };
        let (struct_size, abi_version, reserved) = header::<IdentityCreateResultV1>();
        let mut identity_result = IdentityCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: u64::MAX,
        };
        assert_eq!(
            unsafe { identity_create(&request, &mut identity_result) },
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(identity_result.handle, 0);

        let (struct_size, abi_version, reserved) = header::<InvitationCreateRequestV1>();
        let key_package = b"package";
        let key_package_ref = compute_key_package_ref(key_package).unwrap();
        let request = InvitationCreateRequestV1 {
            struct_size,
            abi_version,
            reserved,
            identity_handle: u64::MAX,
            key_package_ref: key_package_ref.as_ptr(),
            key_package: key_package.as_ptr(),
            key_package_len: key_package.len(),
            created_slot: 1,
            expires_slot: 2,
            capabilities: 0,
            transport_offer: std::ptr::null(),
            transport_offer_len: 0,
        };
        let (struct_size, abi_version, reserved) = header::<InvitationCreateResultV1>();
        let mut invitation_result = InvitationCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: u64::MAX,
        };
        assert_eq!(
            unsafe { invitation_create(&request, &mut invitation_result) },
            Err(NativeError::InvalidHandle)
        );
        assert_eq!(invitation_result.handle, 0);

        let (struct_size, abi_version, reserved) = header::<InvitationVerifyRequestV1>();
        let request = InvitationVerifyRequestV1 {
            struct_size,
            abi_version,
            reserved,
            invitation_handle: u64::MAX,
            current_slot: 1,
        };
        let (struct_size, abi_version, reserved) = header::<InvitationVerificationResultV1>();
        let mut verification = InvitationVerificationResultV1 {
            struct_size,
            abi_version,
            reserved,
            certificate_serial: u64::MAX,
            invitation_id: [1; INVITATION_ID_BYTES],
            key_package_ref: [2; KEY_PACKAGE_REF_BYTES],
            root_public_key: [3; PUBLIC_KEY_BYTES],
            certificate_hash: [4; 32],
            predecessor_hash: [5; 32],
            mls_leaf_signature_public_key: [6; PUBLIC_KEY_BYTES],
            key_package_hash: [7; 32],
            suite_id: u16::MAX,
            reserved_u16: u16::MAX,
            verification_flags: u32::MAX,
        };
        assert_eq!(
            unsafe { invitation_verify(&request, &mut verification) },
            Err(NativeError::InvalidHandle)
        );
        assert_eq!(verification.certificate_serial, 0);
        assert_eq!(verification.invitation_id, [0; INVITATION_ID_BYTES]);
        assert_eq!(verification.key_package_ref, [0; KEY_PACKAGE_REF_BYTES]);
        assert_eq!(verification.root_public_key, [0; PUBLIC_KEY_BYTES]);
        assert_eq!(verification.certificate_hash, [0; 32]);
        assert_eq!(verification.predecessor_hash, [0; 32]);
        assert_eq!(
            verification.mls_leaf_signature_public_key,
            [0; PUBLIC_KEY_BYTES]
        );
        assert_eq!(verification.key_package_hash, [0; 32]);
        assert_eq!(verification.suite_id, 0);
        assert_eq!(verification.reserved_u16, 0);
        assert_eq!(verification.verification_flags, 0);

        let (struct_size, abi_version, reserved) = header::<CapsuleInspectRequestV1>();
        let request = CapsuleInspectRequestV1 {
            struct_size,
            abi_version,
            reserved,
            input: std::ptr::null(),
            input_length: 1,
        };
        let (struct_size, abi_version, reserved) = header::<CapsuleInspectionResultV1>();
        let mut inspection = CapsuleInspectionResultV1 {
            struct_size,
            abi_version,
            reserved,
            encoded_bytes: u64::MAX,
            bucket_id: u8::MAX,
            reserved_bytes: [u8::MAX; 7],
        };
        assert_eq!(
            unsafe { capsule_inspect(&request, &mut inspection) },
            Err(NativeError::NullPointer)
        );
        assert_eq!(inspection.encoded_bytes, 0);
        assert_eq!(inspection.bucket_id, 0);
        assert_eq!(inspection.reserved_bytes, [0; 7]);
    }

    #[test]
    fn export_failure_clears_output_length() {
        let (struct_size, abi_version, reserved) = header::<IdentityExportRequestV1>();
        let mut output = [0_u8; 8];
        let mut output_length = usize::MAX;
        let request = IdentityExportRequestV1 {
            struct_size,
            abi_version,
            reserved,
            handle: u64::MAX,
            output: output.as_mut_ptr(),
            output_capacity: output.len(),
            output_length: &mut output_length,
        };
        assert_eq!(
            unsafe { identity_export_root_public_key(&request) },
            Err(NativeError::InvalidHandle)
        );
        assert_eq!(output_length, 0);
    }

    #[test]
    fn exported_identity_recovery_symbols_are_gated_before_pointer_access() {
        assert_eq!(
            CAPABILITIES & (CAPABILITY_IDENTITY_RECOVERY | CAPABILITY_DEVICE_KEY_BINDING),
            0
        );
        assert!(!identity_recovery_capability_available());

        // The exported wrapper must fail closed without dereferencing either
        // pointer. This protects direct C callers that do not go through the
        // Dart capability probe.
        assert_eq!(
            unsafe { crate::cvt_secure_communication_identity_recovery_export(std::ptr::null()) },
            NativeError::Unavailable.code()
        );
        assert_eq!(
            unsafe {
                crate::cvt_secure_communication_identity_recovery_import(
                    std::ptr::null(),
                    std::ptr::null_mut(),
                )
            },
            NativeError::Unavailable.code()
        );
    }

    #[test]
    fn identity_recovery_abi_round_trips_without_restoring_transient_handles() {
        let (struct_size, abi_version, reserved) = header::<IdentityCreateRequestV1>();
        let create_request = IdentityCreateRequestV1 {
            struct_size,
            abi_version,
            reserved,
            not_before_slot: 1,
            not_after_slot: 100,
        };
        let (struct_size, abi_version, reserved) = header::<IdentityCreateResultV1>();
        let mut create_result = IdentityCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: 0,
        };
        unsafe { identity_create(&create_request, &mut create_result) }.unwrap();

        let recovery_key = [0x91_u8; RECOVERY_KEY_BYTES];
        let mut blob_bytes = [0_u8; MAX_RECOVERY_BLOB_BYTES];
        let mut blob_length = usize::MAX;
        let (struct_size, abi_version, reserved) = header::<IdentityRecoveryExportRequestV1>();
        let export_request = IdentityRecoveryExportRequestV1 {
            struct_size,
            abi_version,
            reserved,
            identity_handle: create_result.handle,
            recovery_key: recovery_key.as_ptr(),
            recovery_key_len: recovery_key.len(),
            output: blob_bytes.as_mut_ptr(),
            output_capacity: blob_bytes.len(),
            output_length: &mut blob_length,
        };
        unsafe { identity_recovery_export(&export_request) }.unwrap();
        assert!(blob_length > 0);

        let (struct_size, abi_version, reserved) = header::<IdentityRecoveryImportRequestV1>();
        let import_request = IdentityRecoveryImportRequestV1 {
            struct_size,
            abi_version,
            reserved,
            recovery_key: recovery_key.as_ptr(),
            recovery_key_len: recovery_key.len(),
            blob: blob_bytes.as_ptr(),
            blob_len: blob_length,
        };
        let (struct_size, abi_version, reserved) = header::<IdentityRecoveryImportResultV1>();
        let mut import_result = IdentityRecoveryImportResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: 0,
        };
        unsafe { identity_recovery_import(&import_request, &mut import_result) }.unwrap();
        assert_ne!(import_result.handle, 0);
        assert_ne!(import_result.handle, create_result.handle);

        let mut certificate = [0_u8; CERTIFICATE_BYTES];
        let mut certificate_length = 0_usize;
        let (struct_size, abi_version, reserved) = header::<IdentityExportRequestV1>();
        let export_certificate = IdentityExportRequestV1 {
            struct_size,
            abi_version,
            reserved,
            handle: import_result.handle,
            output: certificate.as_mut_ptr(),
            output_capacity: certificate.len(),
            output_length: &mut certificate_length,
        };
        unsafe { identity_export_certificate(&export_certificate) }.unwrap();
        assert!(certificate_length > 0);
        destroy_test_identity(create_result.handle);
        destroy_test_identity(import_result.handle);
    }

    #[test]
    fn trusted_invitation_admission_sets_root_and_leaf_facts_only_after_matching_inputs() {
        let (struct_size, abi_version, reserved) = header::<IdentityCreateRequestV1>();
        let request = IdentityCreateRequestV1 {
            struct_size,
            abi_version,
            reserved,
            not_before_slot: 1,
            not_after_slot: 100,
        };
        let (struct_size, abi_version, reserved) = header::<IdentityCreateResultV1>();
        let mut identity_result = IdentityCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: 0,
        };
        unsafe { identity_create(&request, &mut identity_result) }.unwrap();
        let invitation = create_test_invitation(identity_result.handle);
        let device = get_identity_device(identity_result.handle).unwrap();
        let root = device.root_public_key();
        let leaf = device.mls_leaf_public_key();
        let (struct_size, abi_version, reserved) = header::<InvitationTrustedVerifyRequestV1>();
        let request = InvitationTrustedVerifyRequestV1 {
            struct_size,
            abi_version,
            reserved,
            invitation_handle: invitation,
            current_slot: 2,
            trusted_root_public_key: root.as_ptr(),
            predecessor_certificate: std::ptr::null(),
            predecessor_certificate_len: 0,
            expected_mls_leaf_signature_public_key: leaf.as_ptr(),
        };
        let (struct_size, abi_version, reserved) = header::<InvitationVerificationResultV1>();
        let mut result = InvitationVerificationResultV1 {
            struct_size,
            abi_version,
            reserved,
            certificate_serial: 0,
            invitation_id: [0; INVITATION_ID_BYTES],
            key_package_ref: [0; KEY_PACKAGE_REF_BYTES],
            root_public_key: [0; PUBLIC_KEY_BYTES],
            certificate_hash: [0; 32],
            predecessor_hash: [0; 32],
            mls_leaf_signature_public_key: [0; PUBLIC_KEY_BYTES],
            key_package_hash: [0; 32],
            suite_id: 0,
            reserved_u16: 0,
            verification_flags: 0,
        };
        unsafe { invitation_verify_trusted(&request, &mut result) }.unwrap();
        assert_eq!(
            result.verification_flags,
            KNOWN_INVITATION_VERIFICATION_FLAGS
        );

        let mut wrong_leaf = leaf;
        wrong_leaf[0] ^= 1;
        let wrong_request = InvitationTrustedVerifyRequestV1 {
            expected_mls_leaf_signature_public_key: wrong_leaf.as_ptr(),
            ..request
        };
        assert_eq!(
            unsafe { invitation_verify_trusted(&wrong_request, &mut result) },
            Err(NativeError::AuthenticationFailed)
        );
        assert_eq!(result.verification_flags, 0);
        destroy_test_invitation(invitation);
        destroy_test_identity(identity_result.handle);
    }

    fn create_test_invitation(identity_handle: u64) -> u64 {
        let key_ref = compute_key_package_ref(b"package").unwrap();
        let (struct_size, abi_version, reserved) = header::<InvitationCreateRequestV1>();
        let request = InvitationCreateRequestV1 {
            struct_size,
            abi_version,
            reserved,
            identity_handle,
            key_package_ref: key_ref.as_ptr(),
            key_package: b"package".as_ptr(),
            key_package_len: 7,
            created_slot: 2,
            expires_slot: 50,
            capabilities: 0,
            transport_offer: std::ptr::null(),
            transport_offer_len: 0,
        };
        let (struct_size, abi_version, reserved) = header::<InvitationCreateResultV1>();
        let mut result = InvitationCreateResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: 0,
        };
        unsafe { invitation_create(&request, &mut result) }.unwrap();
        result.handle
    }

    fn verify_test_invitation(
        invitation_handle: u64,
    ) -> NativeResult<InvitationVerificationResultV1> {
        let (struct_size, abi_version, reserved) = header::<InvitationVerifyRequestV1>();
        let request = InvitationVerifyRequestV1 {
            struct_size,
            abi_version,
            reserved,
            invitation_handle,
            current_slot: 2,
        };
        let (struct_size, abi_version, reserved) = header::<InvitationVerificationResultV1>();
        let mut result = InvitationVerificationResultV1 {
            struct_size,
            abi_version,
            reserved,
            certificate_serial: 0,
            invitation_id: [0; INVITATION_ID_BYTES],
            key_package_ref: [0; KEY_PACKAGE_REF_BYTES],
            root_public_key: [0; PUBLIC_KEY_BYTES],
            certificate_hash: [0; 32],
            predecessor_hash: [0; 32],
            mls_leaf_signature_public_key: [0; PUBLIC_KEY_BYTES],
            key_package_hash: [0; 32],
            suite_id: 0,
            reserved_u16: 0,
            verification_flags: 0,
        };
        unsafe { invitation_verify(&request, &mut result) }?;
        Ok(result)
    }

    fn destroy_test_identity(handle: u64) {
        let (struct_size, abi_version, reserved) = header::<IdentityDestroyRequestV1>();
        let request = IdentityDestroyRequestV1 {
            struct_size,
            abi_version,
            reserved,
            handle,
        };
        unsafe { identity_destroy(&request) }.unwrap();
    }

    fn destroy_test_invitation(handle: u64) {
        let (struct_size, abi_version, reserved) = header::<InvitationDestroyRequestV1>();
        let request = InvitationDestroyRequestV1 {
            struct_size,
            abi_version,
            reserved,
            handle,
        };
        unsafe { invitation_destroy(&request) }.unwrap();
    }
}
