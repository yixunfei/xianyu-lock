//! Opaque C ABI for the device-bound durable identity registry.
//!
//! Create is exclusive, recover never creates, and every successful call
//! returns a fresh process-local identity handle. The handle can be passed to
//! the existing invitation and MLS job APIs; those paths re-check the external
//! rollback anchor before cloning the Rust-owned signing identity.

use std::mem::size_of;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(super) mod portable_recovery;

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
use std::collections::HashMap;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
use std::path::PathBuf;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
use std::slice;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::error::{NativeError, NativeResult};
use crate::secure_communication::DeviceIdentity;

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
use crate::secure_communication::{
    DurableInvitationDirection, DurableInvitationFacts, PairingTrustMethod, TrustedPeerBinding,
    TrustedPeerContext,
};

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
use super::durable_identity_store::{
    NativeDurableIdentityError, NativeDurableIdentityRegistry, create_native_durable_identity,
    import_native_durable_identity, recover_native_durable_identity,
    revalidate_native_durable_identity, rotate_native_durable_identity,
};

pub const ABI_VERSION: u32 = 1;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub const MAX_IDENTITY_DIRECTORY_BYTES: usize = 4096;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
const MAX_OPEN_IDENTITIES: usize = 64;

#[repr(C)]
pub struct DurableIdentityCreateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub directory_path: *const u8,
    pub directory_path_len: usize,
    pub not_before_slot: u64,
    pub not_after_slot: u64,
}

#[repr(C)]
pub struct DurableIdentityRecoverRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub directory_path: *const u8,
    pub directory_path_len: usize,
}

#[repr(C)]
pub struct DurableIdentityImportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub directory_path: *const u8,
    pub directory_path_len: usize,
    pub portable_recovery_key: *const u8,
    pub portable_recovery_key_len: usize,
    pub portable_blob: *const u8,
    pub portable_blob_len: usize,
}

#[repr(C)]
pub struct DurableIdentityRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
}

#[repr(C)]
pub struct DurableIdentityRotateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub not_before_slot: u64,
    pub not_after_slot: u64,
}

#[repr(C)]
pub struct DurableIdentityResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub recovery_generation: u64,
    pub certificate_serial: u64,
    pub root_public_key: [u8; 32],
    pub mls_leaf_signature_public_key: [u8; 32],
    pub certificate_hash: [u8; 32],
}

impl DurableIdentityResultV1 {
    fn reset_payload(&mut self) {
        self.identity_handle = 0;
        self.recovery_generation = 0;
        self.certificate_serial = 0;
        self.root_public_key = [0; 32];
        self.mls_leaf_signature_public_key = [0; 32];
        self.certificate_hash = [0; 32];
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_durable_identity_abi_version() -> u32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
/// Exclusively creates the installation identity. Existing committed state
/// returns `NativeError::Conflict` and is never opened or replaced.
///
/// # Safety
///
/// Both structures and the UTF-8 path region must be valid, initialized,
/// complete, non-overlapping, and live for the duration of this call.
pub unsafe extern "C" fn cvt_secure_communication_durable_identity_create(
    request: *const DurableIdentityCreateRequestV1,
    result: *mut DurableIdentityResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        product_identity(result, true, || create(request, result))
    })
}

#[unsafe(no_mangle)]
/// Recovers an existing installation identity. Missing state returns
/// `NativeError::NotFound`; this operation never creates a replacement.
///
/// # Safety
///
/// Both structures and the UTF-8 path region must be valid, initialized,
/// complete, non-overlapping, and live for the duration of this call.
pub unsafe extern "C" fn cvt_secure_communication_durable_identity_recover(
    request: *const DurableIdentityRecoverRequestV1,
    result: *mut DurableIdentityResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        product_identity(result, true, || recover(request, result))
    })
}

#[unsafe(no_mangle)]
/// Imports an authenticated portable recovery blob into a fresh device-bound
/// durable registry. Existing durable state is never replaced.
///
/// # Safety
///
/// All pointers and byte regions must remain valid for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_durable_identity_import(
    request: *const DurableIdentityImportRequestV1,
    result: *mut DurableIdentityResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        product_identity(result, true, || import(request, result))
    })
}

///
/// # Safety
///
/// Both pointers must reference complete, initialized, non-overlapping ABI v1
/// structures for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_identity_inspect(
    request: *const DurableIdentityRequestV1,
    result: *mut DurableIdentityResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        product_identity(result, true, || inspect(request, result))
    })
}

#[unsafe(no_mangle)]
/// Root-signs and atomically publishes the next device/MLS-leaf credential.
/// The old in-memory identity and external anchor remain active on failure.
///
/// # Safety
///
/// Both pointers must reference complete, initialized, non-overlapping ABI v1
/// structures for the duration of this call.
pub unsafe extern "C" fn cvt_secure_communication_durable_identity_rotate(
    request: *const DurableIdentityRotateRequestV1,
    result: *mut DurableIdentityResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        product_identity(result, false, || rotate(request, result))?;
        // A successful rotation preserves the handle, but invalidates every
        // operation and confirmation admitted under the previous identity.
        super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
        Ok(())
    })
}

#[unsafe(no_mangle)]
/// Closes a durable identity handle and releases its process-lifetime file
/// lock. A repeated close returns `NativeError::InvalidHandle`.
///
/// # Safety
///
/// `request` must reference a complete, initialized ABI v1 structure for the
/// duration of this call.
pub unsafe extern "C" fn cvt_secure_communication_durable_identity_close(
    request: *const DurableIdentityRequestV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { close(request) })
}

pub(crate) unsafe fn create(
    request: *const DurableIdentityCreateRequestV1,
    result: *mut DurableIdentityResultV1,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { request_ref(request)? };
    validate_header::<DurableIdentityCreateRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let directory =
            unsafe { parse_directory(request.directory_path, request.directory_path_len)? };
        let registry = create_native_durable_identity(
            &directory,
            request.not_before_slot,
            request.not_after_slot,
        )
        .map_err(map_identity_error)?;
        register_open_identity(registry, result)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

unsafe fn product_identity(
    output: *mut DurableIdentityResultV1,
    reopened: bool,
    operation: impl FnOnce() -> NativeResult,
) -> NativeResult {
    unsafe { validated_result(output)? };
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::LOCAL_STORAGE)?;
    let result = operation();
    if result.is_err() {
        super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
        return result;
    }
    let verified = lease.revalidate().and_then(|()| {
        #[cfg(all(
            feature = "secure-communication-durable-provider",
            not(target_os = "linux")
        ))]
        if reopened {
            let handle = unsafe { (*output).identity_handle };
            revalidate_identity(handle)?;
            return super::runtime_capabilities::identity_reopened(lease);
        }
        Ok(())
    });
    if verified.is_err() {
        let output = unsafe { &mut *output };
        let _ = destroy_if_managed(output.identity_handle);
        output.reset_payload();
        return Err(NativeError::RecoveryRequired);
    }
    let _ = reopened;
    Ok(())
}

pub(crate) unsafe fn recover(
    request: *const DurableIdentityRecoverRequestV1,
    result: *mut DurableIdentityResultV1,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { request_ref(request)? };
    validate_header::<DurableIdentityRecoverRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let directory =
            unsafe { parse_directory(request.directory_path, request.directory_path_len)? };
        let registry = recover_native_durable_identity(&directory).map_err(map_identity_error)?;
        register_open_identity(registry, result)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

pub(crate) unsafe fn import(
    request: *const DurableIdentityImportRequestV1,
    result: *mut DurableIdentityResultV1,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { request_ref(request)? };
    validate_header::<DurableIdentityImportRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let directory =
            unsafe { parse_directory(request.directory_path, request.directory_path_len)? };
        let portable_key = unsafe {
            crate::secure_communication::ffi::read_fixed_len::<32>(
                request.portable_recovery_key,
                request.portable_recovery_key_len,
            )?
        };
        let blob = unsafe {
            crate::secure_communication::ffi::input_slice(
                request.portable_blob,
                request.portable_blob_len,
                crate::secure_communication::ffi::MAX_RECOVERY_BLOB_BYTES,
                false,
            )?
        };
        let portable_key =
            crate::secure_communication::IdentityRecoveryKey::from_bytes(portable_key)
                .map_err(map_core_error)?;
        let registry = import_native_durable_identity(&directory, &portable_key, blob)
            .map_err(map_identity_error)?;
        register_open_identity(registry, result)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = (request, result);
        Err(NativeError::Unavailable)
    }
}

pub(crate) unsafe fn inspect(
    request: *const DurableIdentityRequestV1,
    result: *mut DurableIdentityResultV1,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { validated_identity_request(request)? };
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let entry = get_managed(request.identity_handle)?;
        fill_verified_result(request.identity_handle, &entry, result)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

pub(crate) unsafe fn rotate(
    request: *const DurableIdentityRotateRequestV1,
    result: *mut DurableIdentityResultV1,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { request_ref(request)? };
    validate_header::<DurableIdentityRotateRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.identity_handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let entry = get_managed(request.identity_handle)?;
        let mut registry = lock_registry(&entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
        rotate_native_durable_identity(
            &mut registry,
            request.not_before_slot,
            request.not_after_slot,
        )
        .map_err(map_identity_error)?;
        let facts = identity_facts(&registry)?;
        write_facts(request.identity_handle, facts, result);
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

pub(crate) unsafe fn close(request: *const DurableIdentityRequestV1) -> NativeResult {
    let request = unsafe { validated_identity_request(request)? };
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        if destroy_if_managed(request.identity_handle)? {
            return Ok(());
        }
        Err(NativeError::InvalidHandle)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        Err(NativeError::Unavailable)
    }
}

/// Returns a verified Rust-owned identity when `handle` belongs to this
/// registry. `None` lets the legacy transient registry resolve its own handle.
pub(crate) fn get_verified_device(handle: u64) -> NativeResult<Option<Arc<DeviceIdentity>>> {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let Some(entry) = find_managed(handle)? else {
            return Ok(None);
        };
        let mut registry = lock_registry(&entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
        Ok(Some(Arc::new(registry.device().clone())))
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = handle;
        Ok(None)
    }
}

/// Persists a locally-created invitation when `identity_handle` belongs to an
/// opened durable identity.  A `None` result means the handle belongs to the
/// legacy transient registry and the caller may retain its previous
/// process-local representation.  The helper is intentionally available
/// without the OpenMLS feature: durable invitation bytes are validated by the
/// core pairing codec before publication, while trusted admission remains an
/// opt-in provider operation.
pub(crate) fn store_local_invitation_if_managed(
    identity_handle: u64,
    encoded: &[u8],
    current_slot: u64,
) -> NativeResult<Option<[u8; 16]>> {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let Some(entry) = find_managed(identity_handle)? else {
            return Ok(None);
        };
        let mut registry = lock_registry(&entry)?;
        let (facts, _) = registry
            .store_local_invitation(encoded, current_slot)
            .map_err(map_core_error)?;
        Ok(Some(facts.invitation_id()))
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = (identity_handle, encoded, current_slot);
        Ok(None)
    }
}

/// Loads a durable invitation by its persisted id when `identity_handle` is a
/// managed durable identity.  No validity-window check is performed here;
/// callers that expose or consume the bytes must perform the operation-time
/// check through [`recover_durable_invitation`].
#[allow(dead_code)]
pub(crate) fn load_invitation_if_managed(
    identity_handle: u64,
    invitation_id: &[u8; 16],
) -> NativeResult<Option<Zeroizing<Vec<u8>>>> {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let Some(entry) = find_managed(identity_handle)? else {
            return Ok(None);
        };
        let mut registry = lock_registry(&entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
        let encoded = registry
            .load_invitation(invitation_id)
            .map_err(map_core_error)?;
        Ok(Some(encoded))
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = (identity_handle, invitation_id);
        Ok(None)
    }
}

/// Returns a durable invitation after checking its current validity window.
/// This is the recovery path used by the legacy structural verifier when a
/// durable invitation handle is still open in the current process.
pub(crate) fn recover_invitation_if_managed(
    identity_handle: u64,
    invitation_id: &[u8; 16],
    current_slot: u64,
) -> NativeResult<Option<Zeroizing<Vec<u8>>>> {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        let Some(entry) = find_managed(identity_handle)? else {
            return Ok(None);
        };
        let mut registry = lock_registry(&entry)?;
        let encoded = registry
            .recover_invitation(invitation_id, current_slot)
            .map_err(map_core_error)?;
        Ok(Some(encoded))
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = (identity_handle, invitation_id, current_slot);
        Ok(None)
    }
}

/// A worker-owned reference to one durable identity. Acquiring the lease keeps
/// the identity store and its process lock alive even if the originating FFI
/// identity handle is closed after the job has been queued.
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) struct NativeDurableIdentityLease {
    entry: Arc<ManagedIdentity>,
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
impl NativeDurableIdentityLease {
    pub(crate) fn verify_anchor(&self) -> NativeResult {
        let mut registry = lock_registry(&self.entry)?;
        registry.verify_anchor().map_err(map_core_error)
    }

    pub(crate) fn with_verified_device<T>(
        &self,
        callback: impl FnOnce(Arc<DeviceIdentity>) -> NativeResult<T>,
    ) -> NativeResult<T> {
        let mut registry = lock_registry(&self.entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
        let result = callback(Arc::new(registry.device().clone()));
        drop(registry);
        result
    }

    pub(crate) fn with_verified_registry<T>(
        &self,
        callback: impl FnOnce(
            &mut NativeDurableIdentityRegistry,
            Arc<DeviceIdentity>,
        ) -> NativeResult<T>,
    ) -> NativeResult<T> {
        let mut registry = lock_registry(&self.entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
        let identity = Arc::new(registry.device().clone());
        callback(&mut registry, identity)
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn acquire_durable_identity(
    identity_handle: u64,
) -> NativeResult<NativeDurableIdentityLease> {
    let entry = get_managed(identity_handle)?;
    {
        let mut registry = lock_registry(&entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
    }
    Ok(NativeDurableIdentityLease { entry })
}

/// A worker-owned reference to one durable admission. Acquiring the lease
/// keeps the identity store and its process lock alive even if the originating
/// FFI identity handle is closed after the job has been queued.
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) struct NativeDurableAdmissionLease {
    entry: Arc<ManagedIdentity>,
    identity_handle: u64,
    admission_id: [u8; 16],
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
impl NativeDurableAdmissionLease {
    pub(crate) fn identity_handle(&self) -> u64 {
        self.identity_handle
    }

    pub(crate) fn with_verified<T>(
        &self,
        current_slot: u64,
        callback: impl FnOnce(Arc<DeviceIdentity>, TrustedPeerContext, u64) -> NativeResult<T>,
    ) -> NativeResult<T> {
        self.with_verified_registry(current_slot, |_, identity, context, generation| {
            callback(identity, context, generation)
        })
    }

    pub(crate) fn with_verified_registry<T>(
        &self,
        current_slot: u64,
        callback: impl FnOnce(
            &mut NativeDurableIdentityRegistry,
            Arc<DeviceIdentity>,
            TrustedPeerContext,
            u64,
        ) -> NativeResult<T>,
    ) -> NativeResult<T> {
        let mut registry = lock_registry(&self.entry)?;
        registry.verify_anchor().map_err(map_core_error)?;
        let context = registry
            .trusted_peer_context(&self.admission_id, current_slot)
            .map_err(map_core_error)?;
        let identity = Arc::new(registry.device().clone());
        let generation = registry.generation();
        let result = callback(&mut registry, identity, context, generation);
        drop(registry);
        result
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn read_workflow(
    identity_handle: u64,
    index: usize,
    expected_generation: u64,
) -> NativeResult<(
    u64,
    Option<crate::secure_communication::DurableWorkflowEntry>,
)> {
    let entry = get_managed(identity_handle)?;
    let mut registry = lock_registry(&entry)?;
    let value = registry
        .workflow_at(index, expected_generation)
        .map_err(map_core_error)?;
    Ok((registry.generation(), value))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn store_durable_invitation(
    identity_handle: u64,
    encoded: &[u8],
    direction: DurableInvitationDirection,
    current_slot: u64,
) -> NativeResult<(DurableInvitationFacts, u64)> {
    let entry = get_managed(identity_handle)?;
    let mut registry = lock_registry(&entry)?;
    let (facts, _) = match direction {
        DurableInvitationDirection::Local => registry.store_local_invitation(encoded, current_slot),
        DurableInvitationDirection::Peer => registry.store_peer_invitation(encoded, current_slot),
    }
    .map_err(map_core_error)?;
    Ok((facts, registry.generation()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn recover_durable_invitation(
    identity_handle: u64,
    invitation_id: &[u8; 16],
    current_slot: u64,
) -> NativeResult<(DurableInvitationFacts, u64)> {
    let entry = get_managed(identity_handle)?;
    let mut registry = lock_registry(&entry)?;
    let encoded = registry
        .recover_invitation(invitation_id, current_slot)
        .map_err(map_core_error)?;
    let facts = DurableInvitationFacts::inspect(&encoded, current_slot).map_err(map_core_error)?;
    Ok((facts, registry.generation()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn admit_durable_peer(
    identity_handle: u64,
    invitation_id: [u8; 16],
    current_slot: u64,
    trust_method: PairingTrustMethod,
    confirmation: &crate::secure_communication::PairingConfirmation,
    confirmation_handle: u64,
) -> NativeResult<(TrustedPeerBinding, u64)> {
    let entry = get_managed(identity_handle)?;
    let mut registry = lock_registry(&entry)?;
    super::pairing_ceremony::consume(
        confirmation_handle,
        identity_handle,
        invitation_id,
        confirmation,
    )?;
    let (binding, _) = registry
        .admit_peer_confirmed(invitation_id, current_slot, trust_method, confirmation)
        .map_err(map_core_error)?;
    Ok((binding, registry.generation()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn acquire_durable_admission(
    identity_handle: u64,
    admission_id: [u8; 16],
    current_slot: u64,
) -> NativeResult<NativeDurableAdmissionLease> {
    let entry = get_managed(identity_handle)?;
    {
        let mut registry = lock_registry(&entry)?;
        registry
            .trusted_peer_context(&admission_id, current_slot)
            .map_err(map_core_error)?;
    }
    Ok(NativeDurableAdmissionLease {
        entry,
        identity_handle,
        admission_id,
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
struct ManagedIdentity {
    registry: Mutex<NativeDurableIdentityRegistry>,
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
static OPEN_IDENTITIES: OnceLock<Mutex<HashMap<u64, Arc<ManagedIdentity>>>> = OnceLock::new();

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn register_open_identity(
    mut registry: NativeDurableIdentityRegistry,
    result: &mut DurableIdentityResultV1,
) -> NativeResult {
    registry.verify_anchor().map_err(map_core_error)?;
    let facts = identity_facts(&registry)?;
    let handle = super::ffi::register_persistent_identity_handle()?;
    let entry = Arc::new(ManagedIdentity {
        registry: Mutex::new(registry),
    });
    let insertion = insert_managed(handle, entry);
    if let Err(error) = insertion {
        let _ = super::ffi::destroy_registered_identity_handle(handle);
        return Err(error);
    }
    write_facts(handle, facts, result);
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn fill_verified_result(
    handle: u64,
    entry: &ManagedIdentity,
    result: &mut DurableIdentityResultV1,
) -> NativeResult {
    let registry = lock_registry(entry)?;
    let facts = identity_facts(&registry)?;
    write_facts(handle, facts, result);
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn revalidate_identity(handle: u64) -> NativeResult {
    let entry = get_managed(handle)?;
    let _registry = lock_registry(&entry)?;
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn revalidate_open_identities() -> NativeResult<Vec<Arc<DeviceIdentity>>> {
    // Release the handle-table lock before disk/key I/O or taking a registry
    // lock. Close/rotation revoke the probe token before it can publish.
    let entries: Vec<_> = lock_open_identities()?.values().cloned().collect();
    let mut devices = Vec::with_capacity(entries.len());
    for entry in entries {
        let registry = lock_registry(&entry)?;
        devices.push(Arc::new(registry.device().clone()));
    }
    Ok(devices)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn write_facts(handle: u64, facts: IdentityFacts, result: &mut DurableIdentityResultV1) {
    result.identity_handle = handle;
    result.recovery_generation = facts.recovery_generation;
    result.certificate_serial = facts.certificate_serial;
    result.root_public_key = facts.root_public_key;
    result.mls_leaf_signature_public_key = facts.mls_leaf_signature_public_key;
    result.certificate_hash = facts.certificate_hash;
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
struct IdentityFacts {
    recovery_generation: u64,
    certificate_serial: u64,
    root_public_key: [u8; 32],
    mls_leaf_signature_public_key: [u8; 32],
    certificate_hash: [u8; 32],
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn identity_facts(registry: &NativeDurableIdentityRegistry) -> NativeResult<IdentityFacts> {
    Ok(IdentityFacts {
        recovery_generation: registry.generation(),
        certificate_serial: registry.certificate().serial,
        root_public_key: registry.root_public_key(),
        mls_leaf_signature_public_key: registry.device().mls_leaf_public_key(),
        certificate_hash: registry
            .certificate()
            .canonical_hash()
            .map_err(map_core_error)?,
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn open_identities() -> &'static Mutex<HashMap<u64, Arc<ManagedIdentity>>> {
    OPEN_IDENTITIES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn lock_open_identities() -> NativeResult<MutexGuard<'static, HashMap<u64, Arc<ManagedIdentity>>>> {
    open_identities()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn insert_managed(handle: u64, entry: Arc<ManagedIdentity>) -> NativeResult {
    let mut identities = lock_open_identities()?;
    if identities.len() >= MAX_OPEN_IDENTITIES || identities.contains_key(&handle) {
        return Err(NativeError::InvalidLength);
    }
    identities.insert(handle, entry);
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn find_managed(handle: u64) -> NativeResult<Option<Arc<ManagedIdentity>>> {
    Ok(lock_open_identities()?.get(&handle).cloned())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn get_managed(handle: u64) -> NativeResult<Arc<ManagedIdentity>> {
    find_managed(handle)?.ok_or(NativeError::InvalidHandle)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn pairing_setup(
    handle: u64,
    value: Option<&super::PendingPairingSetup>,
    slot: u64,
    clear: bool,
) -> NativeResult<Option<super::PendingPairingSetup>> {
    let entry = get_managed(handle)?;
    let mut registry = lock_registry(&entry)?;
    if let Some(value) = value {
        if clear {
            registry
                .clear_pairing_setup(value)
                .map_err(map_core_error)?;
        } else {
            registry
                .save_pairing_setup(value, slot)
                .map_err(map_core_error)?;
        }
    }
    registry.read_pairing_setup().map_err(map_core_error)
}

/// Reports whether a handle belongs to the device-bound durable registry.
///
/// This distinction is intentionally kept inside the native boundary.  A
/// durable handle must never be interpreted as a transient identity merely
/// because both use the same opaque integer namespace.
pub(crate) fn is_managed(handle: u64) -> NativeResult<bool> {
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    ))]
    {
        Ok(find_managed(handle)?.is_some())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = handle;
        Ok(false)
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn destroy_if_managed(handle: u64) -> NativeResult<bool> {
    let mut identities = lock_open_identities()?;
    let Some(entry) = identities.get(&handle).cloned() else {
        return Ok(false);
    };

    // Destroy the generation-protected marker first.  If that operation is
    // indeterminate or fails, retain the map entry so the durable registry is
    // still reachable and a caller can retry instead of leaving a leaked
    // marker with an untracked file lock.
    super::ffi::destroy_registered_identity_handle(handle)?;
    let removed = identities.remove(&handle);
    debug_assert!(removed.is_some());
    drop(identities);
    drop(removed);
    drop(entry);
    super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
    Ok(true)
}

#[cfg(not(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
)))]
pub(crate) fn destroy_if_managed(handle: u64) -> NativeResult<bool> {
    let _ = handle;
    Ok(false)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn lock_registry(
    entry: &ManagedIdentity,
) -> NativeResult<std::sync::MutexGuard<'_, NativeDurableIdentityRegistry>> {
    let mut registry = entry
        .registry
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    // Every managed access reauthenticates disk and current platform keys;
    // a still-live capability lease is not evidence that these stayed intact.
    if let Err(error) = revalidate_native_durable_identity(&mut registry) {
        super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
        return Err(map_identity_error(error));
    }
    Ok(registry)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
unsafe fn parse_directory(pointer: *const u8, length: usize) -> NativeResult<PathBuf> {
    if length == 0 || length > MAX_IDENTITY_DIRECTORY_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let bytes = unsafe { slice::from_raw_parts(pointer, length) };
    let value = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    if value.as_bytes().contains(&0) {
        return Err(NativeError::InvalidParameter);
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(NativeError::InvalidParameter);
    }
    Ok(path)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
fn map_identity_error(error: NativeDurableIdentityError) -> NativeError {
    match error {
        NativeDurableIdentityError::DeviceKeyUnavailable => NativeError::Unavailable,
        NativeDurableIdentityError::DeviceKeyRejected => NativeError::AuthenticationFailed,
        NativeDurableIdentityError::KeyDerivationFailed => NativeError::CryptoFailure,
        NativeDurableIdentityError::Identity(error) => map_core_error(error),
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn map_core_error(
    error: cipher_vault_secure_comm_core::secure_communication::SecureCommunicationError,
) -> NativeError {
    use cipher_vault_secure_comm_core::secure_communication::SecureCommunicationError;

    match error {
        SecureCommunicationError::Conflict => NativeError::Conflict,
        SecureCommunicationError::NotFound => NativeError::NotFound,
        SecureCommunicationError::RollbackDetected => NativeError::RollbackDetected,
        SecureCommunicationError::StorageCorrupt => NativeError::StorageCorrupt,
        other => super::ffi::map_error(other),
    }
}

unsafe fn validated_result<'a>(
    result: *mut DurableIdentityResultV1,
) -> NativeResult<&'a mut DurableIdentityResultV1> {
    let result = unsafe { result_mut(result)? };
    validate_header::<DurableIdentityResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    Ok(result)
}

unsafe fn validated_identity_request<'a>(
    request: *const DurableIdentityRequestV1,
) -> NativeResult<&'a DurableIdentityRequestV1> {
    let request = unsafe { request_ref(request)? };
    validate_header::<DurableIdentityRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.identity_handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    Ok(request)
}

fn validate_header<T>(struct_size: u32, abi_version: u32, reserved: u64) -> NativeResult {
    let expected = u32::try_from(size_of::<T>()).map_err(|_| NativeError::InvalidLength)?;
    if struct_size != expected {
        return Err(NativeError::InvalidLength);
    }
    if abi_version != ABI_VERSION || reserved != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn abi_v1_layout_is_fixed_for_64_bit_hosts() {
        assert_eq!(size_of::<DurableIdentityCreateRequestV1>(), 48);
        assert_eq!(size_of::<DurableIdentityRecoverRequestV1>(), 32);
        assert_eq!(size_of::<DurableIdentityRequestV1>(), 24);
        assert_eq!(size_of::<DurableIdentityRotateRequestV1>(), 40);
        assert_eq!(size_of::<DurableIdentityResultV1>(), 136);
        assert_eq!(
            std::mem::offset_of!(DurableIdentityCreateRequestV1, directory_path),
            16
        );
        assert_eq!(
            std::mem::offset_of!(DurableIdentityResultV1, root_public_key),
            40
        );
    }

    #[test]
    fn unavailable_build_resets_result_before_refusing_operation() {
        #[cfg(not(all(
            feature = "secure-communication-durable-provider",
            not(target_os = "linux")
        )))]
        {
            let request = DurableIdentityRecoverRequestV1 {
                struct_size: size_of::<DurableIdentityRecoverRequestV1>() as u32,
                abi_version: ABI_VERSION,
                reserved: 0,
                directory_path: std::ptr::null(),
                directory_path_len: 0,
            };
            let mut result = DurableIdentityResultV1 {
                struct_size: size_of::<DurableIdentityResultV1>() as u32,
                abi_version: ABI_VERSION,
                reserved: 0,
                identity_handle: u64::MAX,
                recovery_generation: u64::MAX,
                certificate_serial: u64::MAX,
                root_public_key: [1; 32],
                mls_leaf_signature_public_key: [2; 32],
                certificate_hash: [3; 32],
            };
            assert_eq!(
                unsafe { recover(&request, &mut result) },
                Err(NativeError::Unavailable)
            );
            assert_eq!(result.identity_handle, 0);
            assert_eq!(result.recovery_generation, 0);
            assert_eq!(result.root_public_key, [0; 32]);
        }
    }
}
