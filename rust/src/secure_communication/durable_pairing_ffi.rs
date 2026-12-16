//! Opaque C ABI for durable private invitations and trusted peer admissions.
//!
//! Process handles contain only a durable identity handle plus a persisted
//! invitation/admission id. Every operation reopens the encrypted aggregate
//! through the identity registry and verifies its external rollback anchor.

use std::mem::size_of;

use crate::error::{NativeError, NativeResult};

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
use {
    super::durable_identity_ffi::{self, NativeDurableAdmissionLease},
    super::ffi::{
        INVITATION_CERTIFICATE_LINEAGE_COMPLETE, INVITATION_CERTIFICATE_SIGNATURE_VERIFIED,
        INVITATION_ENVELOPE_SIGNATURE_VERIFIED, INVITATION_MLS_LEAF_KEY_BOUND,
        INVITATION_TRUST_ANCHOR_VERIFIED, INVITATION_VALIDITY_WINDOW_VERIFIED,
    },
    crate::handle_table::HandleTable,
    crate::secure_communication::{
        DeviceCertificateV1, DurableInvitationDirection, DurableInvitationFacts,
        PairingTrustMethod, TrustedPeerBinding,
    },
    std::collections::HashMap,
    std::sync::{Arc, Mutex, MutexGuard, OnceLock},
};

pub const DURABLE_PAIRING_ABI_VERSION: u32 = 1;
pub const DIRECTION_LOCAL: u8 = 1;
pub const DIRECTION_PEER: u8 = 2;
pub const TRUST_QR_FULL_MATCH: u8 = 1;
pub const TRUST_SAFETY_CODE_CONFIRMED: u8 = 2;
pub const HANDLE_KIND_INVITATION: u8 = 1;
pub const HANDLE_KIND_ADMISSION: u8 = 2;

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
const MAX_PAIRING_HANDLES: usize = 64;

#[repr(C)]
pub struct DurableInvitationBindRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub invitation_handle: u64,
    pub current_slot: u64,
    pub direction: u8,
    pub reserved_bytes: [u8; 7],
}

#[repr(C)]
pub struct DurableInvitationRecoverRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub current_slot: u64,
    pub invitation_id: [u8; 16],
}

#[repr(C)]
pub struct DurablePeerAdmitRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub invitation_handle: u64,
    pub current_slot: u64,
    pub trust_method: u8,
    pub reserved_bytes: [u8; 7],
    pub expected_identity_generation: u64,
    pub confirmed_peer_root: [u8; 32],
    pub confirmed_invitation_digest: [u8; 32],
    pub confirmation_handle: u64,
}

#[repr(C)]
pub struct DurableAdmissionRecoverRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub current_slot: u64,
    pub admission_id: [u8; 16],
}

#[repr(C)]
pub struct DurablePairingInspectRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub pairing_handle: u64,
    pub current_slot: u64,
}

#[repr(C)]
pub struct DurablePairingDestroyRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub pairing_handle: u64,
}

#[repr(C)]
pub struct DurablePairingResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub pairing_handle: u64,
    pub identity_generation: u64,
    pub certificate_serial: u64,
    pub invitation_id: [u8; 16],
    pub admission_id: [u8; 16],
    pub key_package_ref: [u8; 32],
    pub key_package_hash: [u8; 32],
    pub root_public_key: [u8; 32],
    pub certificate_hash: [u8; 32],
    pub mls_leaf_signature_public_key: [u8; 32],
    pub suite_id: u16,
    pub trust_method: u8,
    pub handle_kind: u8,
    pub verification_flags: u32,
    pub invitation_digest: [u8; 32],
    /// Canonical digest of the local authenticated admission. Directional:
    /// the remote admission has a different digest. Direct operation 10
    /// supplies common session correlation metadata for rendezvous.
    pub binding_digest: [u8; 32],
}

impl DurablePairingResultV1 {
    fn reset_payload(&mut self) {
        self.pairing_handle = 0;
        self.identity_generation = 0;
        self.certificate_serial = 0;
        self.invitation_id = [0; 16];
        self.admission_id = [0; 16];
        self.key_package_ref = [0; 32];
        self.key_package_hash = [0; 32];
        self.root_public_key = [0; 32];
        self.certificate_hash = [0; 32];
        self.mls_leaf_signature_public_key = [0; 32];
        self.suite_id = 0;
        self.trust_method = 0;
        self.handle_kind = 0;
        self.verification_flags = 0;
        self.invitation_digest = [0; 32];
        self.binding_digest = [0; 32];
    }
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn bind_invitation(
    request: *const DurableInvitationBindRequestV1,
    result: *mut DurablePairingResultV1,
) -> NativeResult {
    unsafe { bind_invitation_with_clock(request, result, false) }
}

pub unsafe fn bind_invitation_with_clock(
    request: *const DurableInvitationBindRequestV1,
    result: *mut DurablePairingResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { validated_request(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        require_handle(request.identity_handle)?;
        require_handle(request.invitation_handle)?;
        if request.reserved_bytes != [0; 7] {
            return Err(NativeError::InvalidParameter);
        }
        let direction = parse_direction(request.direction)?;
        let encoded = super::ffi::clone_private_invitation(request.invitation_handle)?;
        let (facts, generation) = durable_identity_ffi::store_durable_invitation(
            request.identity_handle,
            &encoded,
            direction,
            request.current_slot,
        )?;
        let handle = register(PairingHandleKey::Invitation {
            identity_handle: request.identity_handle,
            invitation_id: facts.invitation_id(),
        })?;
        fill_invitation_result(result, handle, generation, &facts);
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

pub unsafe fn recover_invitation_with_clock(
    request: *const DurableInvitationRecoverRequestV1,
    result: *mut DurablePairingResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { validated_request(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        require_handle(request.identity_handle)?;
        require_nonzero(&request.invitation_id)?;
        let (facts, generation) = durable_identity_ffi::recover_durable_invitation(
            request.identity_handle,
            &request.invitation_id,
            request.current_slot,
        )?;
        let handle = register(PairingHandleKey::Invitation {
            identity_handle: request.identity_handle,
            invitation_id: request.invitation_id,
        })?;
        fill_invitation_result(result, handle, generation, &facts);
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn admit_peer(
    request: *const DurablePeerAdmitRequestV1,
    result: *mut DurablePairingResultV1,
) -> NativeResult {
    unsafe { admit_peer_with_clock(request, result, false) }
}

pub unsafe fn admit_peer_with_clock(
    request: *const DurablePeerAdmitRequestV1,
    result: *mut DurablePairingResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { validated_request(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        require_handle(request.invitation_handle)?;
        if request.reserved_bytes != [0; 7] {
            return Err(NativeError::InvalidParameter);
        }
        let trust_method = parse_trust_method(request.trust_method)?;
        if trust_method != PairingTrustMethod::SafetyCodeConfirmed {
            return Err(NativeError::Unavailable);
        }
        let PairingHandleKey::Invitation {
            identity_handle,
            invitation_id,
        } = get_key(request.invitation_handle)?
        else {
            return Err(NativeError::InvalidHandle);
        };
        let (binding, generation) = durable_identity_ffi::admit_durable_peer(
            identity_handle,
            invitation_id,
            request.current_slot,
            trust_method,
            &crate::secure_communication::PairingConfirmation {
                identity_generation: request.expected_identity_generation,
                peer_root_public_key: request.confirmed_peer_root,
                invitation_digest: request.confirmed_invitation_digest,
            },
            request.confirmation_handle,
        )?;
        let handle = register(PairingHandleKey::Admission {
            identity_handle,
            admission_id: binding.admission_id(),
        })?;
        fill_admission_result(result, handle, generation, &binding)?;
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn recover_admission(
    request: *const DurableAdmissionRecoverRequestV1,
    result: *mut DurablePairingResultV1,
) -> NativeResult {
    unsafe { recover_admission_with_clock(request, result, false) }
}

pub unsafe fn recover_admission_with_clock(
    request: *const DurableAdmissionRecoverRequestV1,
    result: *mut DurablePairingResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { validated_request(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        require_handle(request.identity_handle)?;
        require_nonzero(&request.admission_id)?;
        let lease = durable_identity_ffi::acquire_durable_admission(
            request.identity_handle,
            request.admission_id,
            request.current_slot,
        )?;
        let (binding, generation) = inspect_lease(&lease, request.current_slot)?;
        let handle = register(PairingHandleKey::Admission {
            identity_handle: request.identity_handle,
            admission_id: request.admission_id,
        })?;
        fill_admission_result(result, handle, generation, &binding)?;
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

/// Internal protocol/probe entry; product C exports select the system clock.
#[cfg(test)]
pub unsafe fn inspect(
    request: *const DurablePairingInspectRequestV1,
    result: *mut DurablePairingResultV1,
) -> NativeResult {
    unsafe { inspect_with_clock(request, result, false) }
}

pub unsafe fn inspect_with_clock(
    request: *const DurablePairingInspectRequestV1,
    result: *mut DurablePairingResultV1,
    enforce_clock: bool,
) -> NativeResult {
    let result = unsafe { validated_result(result)? };
    let request = unsafe { validated_request(request)? };
    if enforce_clock {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        require_handle(request.pairing_handle)?;
        match get_key(request.pairing_handle)? {
            PairingHandleKey::Invitation {
                identity_handle,
                invitation_id,
            } => {
                let (facts, generation) = durable_identity_ffi::recover_durable_invitation(
                    identity_handle,
                    &invitation_id,
                    request.current_slot,
                )?;
                fill_invitation_result(result, request.pairing_handle, generation, &facts);
            }
            PairingHandleKey::Admission {
                identity_handle,
                admission_id,
            } => {
                let lease = durable_identity_ffi::acquire_durable_admission(
                    identity_handle,
                    admission_id,
                    request.current_slot,
                )?;
                let (binding, generation) = inspect_lease(&lease, request.current_slot)?;
                fill_admission_result(result, request.pairing_handle, generation, &binding)?;
            }
        }
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        let _ = result;
        Err(NativeError::Unavailable)
    }
}

pub unsafe fn destroy(request: *const DurablePairingDestroyRequestV1) -> NativeResult {
    let request = unsafe { validated_request(request)? };
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        require_handle(request.pairing_handle)?;
        destroy_handle(request.pairing_handle)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = request;
        Err(NativeError::Unavailable)
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) fn acquire_admission_lease(
    pairing_handle: u64,
    current_slot: u64,
) -> NativeResult<NativeDurableAdmissionLease> {
    let PairingHandleKey::Admission {
        identity_handle,
        admission_id,
    } = get_key(pairing_handle)?
    else {
        return Err(NativeError::InvalidHandle);
    };
    durable_identity_ffi::acquire_durable_admission(identity_handle, admission_id, current_slot)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum PairingHandleKey {
    Invitation {
        identity_handle: u64,
        invitation_id: [u8; 16],
    },
    Admission {
        identity_handle: u64,
        admission_id: [u8; 16],
    },
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
struct PairingHandleRegistry {
    handles: HandleTable<PairingHandleKey>,
    by_key: HashMap<PairingHandleKey, u64>,
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
impl PairingHandleRegistry {
    fn new() -> Self {
        Self {
            handles: HandleTable::new(MAX_PAIRING_HANDLES),
            by_key: HashMap::new(),
        }
    }

    fn register(&mut self, key: PairingHandleKey) -> NativeResult<u64> {
        if let Some(handle) = self.by_key.get(&key).copied()
            && self.handles.get(handle).is_ok()
        {
            return Ok(handle);
        }
        let handle = self.handles.insert(Arc::new(key))?;
        self.by_key.insert(key, handle);
        Ok(handle)
    }

    fn get(&self, handle: u64) -> NativeResult<PairingHandleKey> {
        self.handles.get(handle).map(|key| *key)
    }

    fn destroy(&mut self, handle: u64) -> NativeResult {
        match self.handles.get(handle) {
            Ok(key) => {
                self.by_key.remove(key.as_ref());
                self.handles.destroy(handle)
            }
            Err(NativeError::InvalidHandle) => self.handles.destroy(handle),
            Err(error) => Err(error),
        }
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
static PAIRING_HANDLES: OnceLock<Mutex<PairingHandleRegistry>> = OnceLock::new();

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn handle_registry() -> &'static Mutex<PairingHandleRegistry> {
    PAIRING_HANDLES.get_or_init(|| Mutex::new(PairingHandleRegistry::new()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn lock_handles() -> NativeResult<MutexGuard<'static, PairingHandleRegistry>> {
    handle_registry()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn register(key: PairingHandleKey) -> NativeResult<u64> {
    lock_handles()?.register(key)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn get_key(handle: u64) -> NativeResult<PairingHandleKey> {
    lock_handles()?.get(handle)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux"),
    any(target_os = "android", target_os = "windows", test)
))]
pub(crate) fn invitation_key(handle: u64) -> NativeResult<(u64, [u8; 16])> {
    match get_key(handle)? {
        PairingHandleKey::Invitation {
            identity_handle,
            invitation_id,
        } => Ok((identity_handle, invitation_id)),
        _ => Err(NativeError::InvalidHandle),
    }
}

/// Idempotent release; there is deliberately no C entry point to mint a proof.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_pairing_confirmation_destroy(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| {
        #[cfg(all(
            feature = "secure-communication-durable-provider",
            feature = "secure-communication-openmls-provider",
            not(target_os = "linux")
        ))]
        {
            super::pairing_ceremony::destroy(handle)
        }
        #[cfg(not(all(
            feature = "secure-communication-durable-provider",
            feature = "secure-communication-openmls-provider",
            not(target_os = "linux")
        )))]
        {
            let _ = handle;
            Err(NativeError::Unavailable)
        }
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn destroy_handle(handle: u64) -> NativeResult {
    lock_handles()?.destroy(handle)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn inspect_lease(
    lease: &NativeDurableAdmissionLease,
    current_slot: u64,
) -> NativeResult<(TrustedPeerBinding, u64)> {
    lease.with_verified(current_slot, |_, context, generation| {
        Ok((context.binding().clone(), generation))
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn fill_invitation_result(
    result: &mut DurablePairingResultV1,
    handle: u64,
    generation: u64,
    facts: &DurableInvitationFacts,
) {
    result.pairing_handle = handle;
    result.identity_generation = generation;
    result.certificate_serial = facts.certificate_serial();
    result.invitation_id = facts.invitation_id();
    result.invitation_digest = facts.invitation_digest();
    result.key_package_ref = facts.key_package_ref();
    result.key_package_hash = facts.key_package_hash();
    result.root_public_key = facts.root_public_key();
    result.certificate_hash = facts.certificate_hash();
    result.mls_leaf_signature_public_key = facts.leaf_signature_public_key();
    result.suite_id = facts.suite_id();
    result.handle_kind = HANDLE_KIND_INVITATION;
    result.verification_flags = INVITATION_ENVELOPE_SIGNATURE_VERIFIED
        | INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
        | INVITATION_VALIDITY_WINDOW_VERIFIED
        | if facts.certificate_serial() == 1 && facts.predecessor_hash() == [0; 32] {
            INVITATION_CERTIFICATE_LINEAGE_COMPLETE
        } else {
            0
        };
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn fill_admission_result(
    result: &mut DurablePairingResultV1,
    handle: u64,
    generation: u64,
    binding: &TrustedPeerBinding,
) -> NativeResult {
    let certificate = DeviceCertificateV1::decode(binding.certificate())
        .map_err(durable_identity_ffi::map_core_error)?;
    result.pairing_handle = handle;
    result.identity_generation = generation;
    result.certificate_serial = certificate.serial;
    result.invitation_id = binding.invitation_id();
    result.admission_id = binding.admission_id();
    result.key_package_ref = binding.key_package_ref();
    result.key_package_hash = binding.key_package_hash();
    result.root_public_key = binding.peer_root_public_key();
    result.certificate_hash = binding
        .certificate_hash()
        .map_err(durable_identity_ffi::map_core_error)?;
    result.mls_leaf_signature_public_key = binding.leaf_signature_public_key();
    result.suite_id = certificate.suite_id;
    result.trust_method = binding.trust_method() as u8;
    result.handle_kind = HANDLE_KIND_ADMISSION;
    result.verification_flags = INVITATION_ENVELOPE_SIGNATURE_VERIFIED
        | INVITATION_CERTIFICATE_SIGNATURE_VERIFIED
        | INVITATION_VALIDITY_WINDOW_VERIFIED
        | INVITATION_CERTIFICATE_LINEAGE_COMPLETE
        | INVITATION_MLS_LEAF_KEY_BOUND
        | INVITATION_TRUST_ANCHOR_VERIFIED;
    result.binding_digest = binding
        .binding_digest()
        .map_err(durable_identity_ffi::map_core_error)?;
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn parse_direction(value: u8) -> NativeResult<DurableInvitationDirection> {
    match value {
        DIRECTION_LOCAL => Ok(DurableInvitationDirection::Local),
        DIRECTION_PEER => Ok(DurableInvitationDirection::Peer),
        _ => Err(NativeError::InvalidParameter),
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn parse_trust_method(value: u8) -> NativeResult<PairingTrustMethod> {
    match value {
        TRUST_QR_FULL_MATCH => Ok(PairingTrustMethod::QrFullMatch),
        TRUST_SAFETY_CODE_CONFIRMED => Ok(PairingTrustMethod::SafetyCodeConfirmed),
        _ => Err(NativeError::InvalidParameter),
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_handle(handle: u64) -> NativeResult {
    if handle == 0 {
        Err(NativeError::InvalidHandle)
    } else {
        Ok(())
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_nonzero<const N: usize>(value: &[u8; N]) -> NativeResult {
    if value.iter().all(|byte| *byte == 0) {
        Err(NativeError::InvalidParameter)
    } else {
        Ok(())
    }
}

unsafe fn validated_result<'a>(
    result: *mut DurablePairingResultV1,
) -> NativeResult<&'a mut DurablePairingResultV1> {
    let result = unsafe { result_mut(result)? };
    validate_header::<DurablePairingResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.reset_payload();
    Ok(result)
}

unsafe fn validated_request<'a, T>(request: *const T) -> NativeResult<&'a T>
where
    T: AbiHeader,
{
    let request = unsafe { request_ref(request)? };
    validate_header::<T>(
        request.struct_size(),
        request.abi_version(),
        request.reserved(),
    )?;
    Ok(request)
}

trait AbiHeader {
    fn struct_size(&self) -> u32;
    fn abi_version(&self) -> u32;
    fn reserved(&self) -> u64;
}

macro_rules! impl_abi_header {
    ($($name:ty),+ $(,)?) => {
        $(
            impl AbiHeader for $name {
                fn struct_size(&self) -> u32 { self.struct_size }
                fn abi_version(&self) -> u32 { self.abi_version }
                fn reserved(&self) -> u64 { self.reserved }
            }
        )+
    };
}

impl_abi_header!(
    DurableInvitationBindRequestV1,
    DurableInvitationRecoverRequestV1,
    DurablePeerAdmitRequestV1,
    DurableAdmissionRecoverRequestV1,
    DurablePairingInspectRequestV1,
    DurablePairingDestroyRequestV1,
);

fn validate_header<T>(struct_size: u32, abi_version: u32, reserved: u64) -> NativeResult {
    let expected = u32::try_from(size_of::<T>()).map_err(|_| NativeError::InvalidLength)?;
    if struct_size != expected {
        return Err(NativeError::InvalidLength);
    }
    if abi_version != DURABLE_PAIRING_ABI_VERSION || reserved != 0 {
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
        assert_eq!(size_of::<DurableInvitationBindRequestV1>(), 48);
        assert_eq!(size_of::<DurableInvitationRecoverRequestV1>(), 48);
        assert_eq!(size_of::<DurablePeerAdmitRequestV1>(), 120);
        assert_eq!(size_of::<DurableAdmissionRecoverRequestV1>(), 48);
        assert_eq!(size_of::<DurablePairingInspectRequestV1>(), 32);
        assert_eq!(size_of::<DurablePairingDestroyRequestV1>(), 24);
        assert_eq!(size_of::<DurablePairingResultV1>(), 304);
    }
}
