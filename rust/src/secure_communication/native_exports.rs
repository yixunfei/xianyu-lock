//! C exports for the secure communication domain.

use crate::error::NativeError;
use crate::{ffi_support, secure_communication, zero_memory};

/// Secure communication has an independent ABI gate because the MLS
/// provider and platform transports are intentionally shipped separately
/// from the legacy crypto primitive ABI.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_abi_version() -> u32 {
    secure_communication::ffi::ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_capabilities() -> u64 {
    secure_communication::runtime_capabilities::snapshot()
}

/// Returns the complete capability bit mask understood by this ABI. Bits in
/// this mask may still be disabled in the product capability snapshot; the
/// distinction lets clients reject unknown future bits without treating a
/// known-but-unavailable feature as usable.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_known_capabilities() -> u64 {
    secure_communication::ffi::known_capabilities()
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_known_invitation_verification_flags() -> u32 {
    secure_communication::ffi::known_invitation_verification_flags()
}

/// Native-runner-only checkpoint host ABI. This version is intentionally
/// independent from the Dart-facing secure communication ABI and capabilities.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_checkpoint_host_abi_version() -> u32 {
    secure_communication::checkpoint_host::ABI_VERSION
}

#[unsafe(no_mangle)]
/// Registers the process-lifetime native checkpoint callback.
///
/// # Safety
///
/// `request` and `result` must be non-null, properly aligned, initialized,
/// complete, and non-overlapping checkpoint-host ABI v1 structures. Both
/// callbacks and their context must remain valid for the process lifetime.
/// Callbacks must be thread-safe, must not unwind, and may only use byte
/// pointers during the callback invocation.
pub unsafe extern "C" fn cvt_secure_communication_checkpoint_host_register(
    request: *const secure_communication::checkpoint_host::HostRegistrationV1,
    result: *mut secure_communication::checkpoint_host::HostRegistrationResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::checkpoint_host::register_host(request, result)
    })
}

#[unsafe(no_mangle)]
/// Creates a bounded operation that copies the exact CAS inputs into Rust.
///
/// # Safety
///
/// The request, result, and all request byte regions must remain valid for this
/// call. The writable result must not overlap the request or any input region.
/// The returned handle does not borrow caller-owned memory.
pub unsafe extern "C" fn cvt_secure_communication_checkpoint_operation_create(
    request: *const secure_communication::checkpoint_host::WriteOperationCreateRequestV1,
    result: *mut secure_communication::checkpoint_host::OperationCreateResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::checkpoint_host::create_operation(request, result)
    })
}

#[unsafe(no_mangle)]
/// Consumes one operation before invoking the registered native callback.
///
/// # Safety
///
/// Both pointers must reference complete, properly aligned, initialized,
/// non-overlapping checkpoint-host ABI v1 structures.
pub unsafe extern "C" fn cvt_secure_communication_checkpoint_operation_execute(
    request: *const secure_communication::checkpoint_host::OperationRequestV1,
    result: *mut secure_communication::checkpoint_host::WriteOperationExecuteResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::checkpoint_host::execute_operation(request, result)
    })
}

#[unsafe(no_mangle)]
/// Creates a bounded one-shot operation for an exact trusted journal read.
///
/// # Safety
///
/// The request, result, and storage-key region must remain valid and
/// non-overlapping for this call. The returned handle owns a copied key.
pub unsafe extern "C" fn cvt_secure_communication_checkpoint_read_operation_create(
    request: *const secure_communication::checkpoint_host::ReadOperationCreateRequestV1,
    result: *mut secure_communication::checkpoint_host::OperationCreateResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::checkpoint_host::create_read_operation(request, result)
    })
}

#[unsafe(no_mangle)]
/// Consumes one read operation before invoking the registered native callback.
///
/// # Safety
///
/// The request and result must reference complete, initialized,
/// non-overlapping ABI v1 structures. The output region must be writable for
/// the declared capacity and must not overlap either structure.
pub unsafe extern "C" fn cvt_secure_communication_checkpoint_read_operation_execute(
    request: *const secure_communication::checkpoint_host::ReadOperationExecuteRequestV1,
    result: *mut secure_communication::checkpoint_host::ReadOperationExecuteResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::checkpoint_host::execute_read_operation(request, result)
    })
}

#[unsafe(no_mangle)]
/// Destroys an operation that has not been executed.
///
/// # Safety
///
/// `request` must reference a complete, properly aligned, initialized
/// checkpoint-host ABI v1 structure.
pub unsafe extern "C" fn cvt_secure_communication_checkpoint_operation_destroy(
    request: *const secure_communication::checkpoint_host::OperationRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::checkpoint_host::destroy_operation(request)
    })
}

#[unsafe(no_mangle)]
/// Overwrites a caller-owned secure-communication buffer with volatile zero
/// writes. The symbol is kept in this ABI namespace so the feature does not
/// depend on an unrelated VeraCrypt binding.
///
/// # Safety
///
/// When `data_len` is non-zero, `data` must reference a writable allocation of
/// at least `data_len` bytes that remains valid for the duration of this call.
pub unsafe extern "C" fn cvt_secure_communication_zero(data: *mut u8, data_len: usize) -> i32 {
    ffi_support::catch_result(|| zero_memory(data, data_len))
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers must reference complete ABI v1 structures for this call.
pub unsafe extern "C" fn cvt_secure_communication_identity_create(
    request: *const secure_communication::ffi::IdentityCreateRequestV1,
    result: *mut secure_communication::ffi::IdentityCreateResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::identity_create(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` must reference a complete ABI v1 structure for this call.
pub unsafe extern "C" fn cvt_secure_communication_identity_destroy(
    request: *const secure_communication::ffi::IdentityDestroyRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe { secure_communication::ffi::identity_destroy(request) })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// The request and its output regions must remain valid for this call.
pub unsafe extern "C" fn cvt_secure_communication_identity_export_certificate(
    request: *const secure_communication::ffi::IdentityExportRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::identity_export_certificate(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// The request and its output regions must remain valid for this call.
pub unsafe extern "C" fn cvt_secure_communication_identity_export_root_public_key(
    request: *const secure_communication::ffi::IdentityExportRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::identity_export_root_public_key(request)
    })
}

#[unsafe(no_mangle)]
/// Exports an encrypted identity recovery blob using a platform-supplied
/// wrapping key. The default capability snapshot does not advertise this
/// operation until the key is bound to approved secure storage.
///
/// # Safety
///
/// The request and all referenced regions must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_identity_recovery_export(
    request: *const secure_communication::ffi::IdentityRecoveryExportRequestV1,
) -> i32 {
    ffi_support::catch_result(|| {
        // Keep the capability gate at the exported boundary.  A caller must
        // not be able to bypass Dart admission (or a future platform adapter)
        // by invoking the Rust symbol directly while the wrapping-key and
        // device-binding provider is absent.
        if !secure_communication::ffi::identity_recovery_capability_available() {
            return Err(NativeError::Unavailable);
        }
        unsafe { secure_communication::ffi::identity_recovery_export(request) }
    })
}

#[unsafe(no_mangle)]
/// Imports an encrypted identity recovery blob and returns a fresh identity
/// handle. Transient invitation handles are intentionally never restored.
///
/// # Safety
///
/// Both structures and all referenced input regions must remain valid for the
/// duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_identity_recovery_import(
    request: *const secure_communication::ffi::IdentityRecoveryImportRequestV1,
    result: *mut secure_communication::ffi::IdentityRecoveryImportResultV1,
) -> i32 {
    ffi_support::catch_result(|| {
        if !secure_communication::ffi::identity_recovery_capability_available() {
            return Err(NativeError::Unavailable);
        }
        unsafe { secure_communication::ffi::identity_recovery_import(request, result) }
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// The request and all referenced regions must remain valid for this call.
pub unsafe extern "C" fn cvt_secure_communication_invitation_create(
    request: *const secure_communication::ffi::InvitationCreateRequestV1,
    result: *mut secure_communication::ffi::InvitationCreateResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::invitation_create(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both structures and the request input region must remain valid for this call.
pub unsafe extern "C" fn cvt_secure_communication_invitation_verify(
    request: *const secure_communication::ffi::InvitationVerifyRequestV1,
    result: *mut secure_communication::ffi::InvitationVerificationResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::invitation_verify_with_clock(request, result, true)
    })
}

#[unsafe(no_mangle)]
/// Performs explicit trusted invitation admission. The root and leaf inputs
/// must come from reviewed local/platform stores; peer-provided bytes cannot
/// self-promote these facts.
///
/// # Safety
///
/// Both structures and every referenced input region must remain valid for
/// the duration of the synchronous call.
pub unsafe extern "C" fn cvt_secure_communication_invitation_verify_trusted(
    request: *const secure_communication::ffi::InvitationTrustedVerifyRequestV1,
    result: *mut secure_communication::ffi::InvitationVerificationResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::invitation_verify_trusted_with_clock(request, result, true)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` must reference a complete ABI v1 structure for this call.
pub unsafe extern "C" fn cvt_secure_communication_invitation_destroy(
    request: *const secure_communication::ffi::InvitationDestroyRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe { secure_communication::ffi::invitation_destroy(request) })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both structures and the request input region must remain valid for this call.
pub unsafe extern "C" fn cvt_secure_communication_capsule_inspect(
    request: *const secure_communication::ffi::CapsuleInspectRequestV1,
    result: *mut secure_communication::ffi::CapsuleInspectionResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::ffi::capsule_inspect(request, result)
    })
}

/// Returns whether the product binary contains an approved OpenMLS session
/// provider.  The default build is deliberately unavailable; callers must
/// use the capability query before attempting any session operation.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_mls_provider_available() -> u8 {
    if secure_communication::session_ffi::provider_available()
        && secure_communication::runtime_capabilities::snapshot()
            & secure_communication::ffi::CAPABILITY_MLS_SESSION
            != 0
    {
        1
    } else {
        0
    }
}

/// Returns whether the binary contains the bounded OpenMLS memory provider.
/// This is a software capability only; it does not imply device-key binding,
/// durable storage, rollback protection, or protected I/O.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_software_ephemeral_available() -> u8 {
    if secure_communication::session_ffi::provider_available() {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers must reference complete session ABI v1 structures.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_create(
    request: *const secure_communication::session_ffi::MlsSessionCreateRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionCreateResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        // Transient sessions have no durable transaction boundary.
        secure_communication::runtime_contract::reject_transient_session()?;
        secure_communication::session_ffi::session_create_with_clock(request, result, true)
    })
}

#[unsafe(no_mangle)]
/// Creates an explicitly selected software-ephemeral session. The native
/// boundary rejects durable identity handles before any OpenMLS state is
/// allocated.
///
/// # Safety
///
/// `request` and `result` must reference complete session ABI v1 structures.
pub unsafe extern "C" fn cvt_secure_communication_mls_ephemeral_session_create(
    request: *const secure_communication::session_ffi::MlsSessionCreateRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionCreateResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_create_ephemeral_with_clock(request, result, true)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` must reference a complete session ABI v1 structure.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_destroy(
    request: *const secure_communication::session_ffi::MlsSessionDestroyRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_destroy(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers must reference complete, writable session ABI v1 storage for
/// the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_status(
    request: *const secure_communication::session_ffi::MlsSessionStatusRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionStatusResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_status(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and the caller-owned output region must reference complete,
/// writable session ABI v1 storage for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_key_package_export(
    request: *const secure_communication::session_ffi::MlsSessionKeyPackageExportRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionKeyPackageExportResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_key_package_export(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and all referenced buffers must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_bootstrap_prepare(
    request: *const secure_communication::session_ffi::MlsSessionBootstrapPrepareRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionBootstrapPrepareResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_bootstrap_prepare(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and its input buffer must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_bootstrap_join(
    request: *const secure_communication::session_ffi::MlsSessionBootstrapJoinRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_bootstrap_join(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and the caller-owned output region must remain valid for the
/// duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_bootstrap_ack_prepare(
    request: *const secure_communication::session_ffi::MlsSessionBootstrapAckPrepareRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionBootstrapAckPrepareResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_bootstrap_ack_prepare(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and its digest pointer must reference valid session ABI storage
/// for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_bootstrap_ack_confirm(
    request: *const secure_communication::session_ffi::MlsSessionBootstrapAckConfirmRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_bootstrap_ack_confirm(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and its wire input must remain valid for the duration of the
/// call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_bootstrap_ack_receive(
    request: *const secure_communication::session_ffi::MlsSessionBootstrapAckReceiveRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_bootstrap_ack_receive(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and all input/output regions must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_send(
    request: *const secure_communication::session_ffi::MlsSessionSendRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_send_with_clock(request, true)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and all input/output regions must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_receive(
    request: *const secure_communication::session_ffi::MlsSessionReceiveRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_receive(request)
    })
}

#[unsafe(no_mangle)]
/// Encrypts a Rust-owned protected credential without exposing plaintext to
/// the Dart heap.
///
/// # Safety
///
/// `request` and its output regions must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_send_protected(
    request: *const secure_communication::session_ffi::MlsSessionSendProtectedRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_send_protected_with_clock(request, true)
    })
}

#[unsafe(no_mangle)]
/// Decrypts an MLS message into a newly owned protected credential handle.
///
/// # Safety
///
/// `request`, `result`, and all request regions must remain valid, initialized,
/// complete, and non-overlapping for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_receive_protected(
    request: *const secure_communication::session_ffi::MlsSessionReceiveProtectedRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionReceiveProtectedResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_receive_protected(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers must reference complete session ABI v1 structures.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_commit_prepare(
    request: *const secure_communication::session_ffi::MlsSessionCommitPrepareRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionCommitPrepareResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_commit_prepare(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` must reference a complete session ABI v1 structure and a
/// readable 32-byte digest for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_commit_confirm(
    request: *const secure_communication::session_ffi::MlsSessionCommitConfirmRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_commit_confirm(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and the commit input must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_commit_receive(
    request: *const secure_communication::session_ffi::MlsSessionCommitReceiveRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionCommitReceiveResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_commit_receive(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and its wire input must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_commit_ack(
    request: *const secure_communication::session_ffi::MlsSessionCommitAckRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_commit_ack(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and the caller-owned output region must remain valid for the
/// duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_commit_ack_prepare(
    request: *const secure_communication::session_ffi::MlsSessionCommitAckPrepareRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionCommitAckPrepareResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_commit_ack_prepare(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` must reference a complete session ABI v1 structure and a
/// readable 32-byte digest for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_commit_ack_confirm(
    request: *const secure_communication::session_ffi::MlsSessionCommitAckConfirmRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_commit_ack_confirm(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `request` and its output region must remain valid for the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_snapshot_export(
    request: *const secure_communication::session_ffi::MlsSessionSnapshotExportRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_snapshot_export(request)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and all referenced input buffers must remain valid for the
/// call.
pub unsafe extern "C" fn cvt_secure_communication_mls_session_restore(
    request: *const secure_communication::session_ffi::MlsSessionRestoreRequestV1,
    result: *mut secure_communication::session_ffi::MlsSessionRestoreResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::session_ffi::session_restore(request, result)
    })
}

/// Returns the bounded size of the complete candidate OpenMLS provider
/// snapshot envelope.  This is an allocation hint only; it does not advertise
/// crash durability or enable the product capability bit.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_mls_provider_snapshot_max_bytes() -> u64 {
    secure_communication::provider_snapshot_ffi::maximum_snapshot_bytes() as u64
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and every referenced region must remain valid and
/// non-overlapping for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_provider_snapshot_export(
    request: *const secure_communication::provider_snapshot_ffi::MlsProviderSnapshotExportRequestV1,
    result: *mut secure_communication::provider_snapshot_ffi::MlsProviderSnapshotExportResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::provider_snapshot_ffi::export(request, result)
    })
}

#[unsafe(no_mangle)]
/// # Safety
///
/// Both pointers and every referenced region must remain valid and
/// non-overlapping for the duration of the call.
pub unsafe extern "C" fn cvt_secure_communication_mls_provider_snapshot_restore(
    request: *const secure_communication::provider_snapshot_ffi::MlsProviderSnapshotRestoreRequestV1,
    result: *mut secure_communication::provider_snapshot_ffi::MlsProviderSnapshotRestoreResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        // Transient sessions have no durable transaction boundary.
        secure_communication::runtime_contract::reject_transient_session()?;
        secure_communication::provider_snapshot_ffi::restore(request, result)
    })
}

/// Returns the ABI version for the durable pairing handle registry. The
/// registry remains candidate-only; Linux and builds without both durable
/// storage and OpenMLS return `Unavailable` from every operation.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_durable_pairing_abi_version() -> u32 {
    secure_communication::durable_pairing_ffi::DURABLE_PAIRING_ABI_VERSION
}

/// Persists a Rust-owned private invitation and returns only bounded facts and
/// an opaque pairing handle. The invitation bytes never enter the Dart heap.
///
/// # Safety
/// `request` and `result` must be aligned, initialized, non-overlapping ABI
/// structures; `result` must remain exclusively writable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_pairing_invitation_bind(
    request: *const secure_communication::durable_pairing_ffi::DurableInvitationBindRequestV1,
    result: *mut secure_communication::durable_pairing_ffi::DurablePairingResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::runtime_capabilities::authorize(
            secure_communication::runtime_contract::STRICT_CORE,
        )?;
        secure_communication::durable_pairing_ffi::bind_invitation_with_clock(request, result, true)
    })
}

/// Recovers a previously persisted invitation by id without creating a new
/// object when the durable record is missing.
///
/// # Safety
/// `request` and `result` must be aligned, initialized, non-overlapping ABI
/// structures; `result` must remain exclusively writable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_pairing_invitation_recover(
    request: *const secure_communication::durable_pairing_ffi::DurableInvitationRecoverRequestV1,
    result: *mut secure_communication::durable_pairing_ffi::DurablePairingResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::runtime_capabilities::authorize(
            secure_communication::runtime_contract::STRICT_CORE,
        )?;
        secure_communication::durable_pairing_ffi::recover_invitation_with_clock(request, result, true)
    })
}

/// Performs trusted peer admission from the persisted invitation and returns
/// a durable opaque admission handle.
///
/// # Safety
/// The caller must complete the stated trusted verification ceremony. Both
/// pointers must reference initialized, aligned, non-overlapping ABI structs,
/// and `result` must be exclusively writable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_pairing_peer_admit(
    request: *const secure_communication::durable_pairing_ffi::DurablePeerAdmitRequestV1,
    result: *mut secure_communication::durable_pairing_ffi::DurablePairingResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::runtime_capabilities::authorize(
            secure_communication::runtime_contract::STRICT_CORE,
        )?;
        secure_communication::durable_pairing_ffi::admit_peer_with_clock(request, result, true)
    })
}

/// Recovers a previously admitted peer by its persisted admission id.
///
/// # Safety
/// `request` and `result` must be aligned, initialized, non-overlapping ABI
/// structures; `result` must remain exclusively writable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_pairing_admission_recover(
    request: *const secure_communication::durable_pairing_ffi::DurableAdmissionRecoverRequestV1,
    result: *mut secure_communication::durable_pairing_ffi::DurablePairingResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::runtime_capabilities::authorize(
            secure_communication::runtime_contract::STRICT_CORE,
        )?;
        secure_communication::durable_pairing_ffi::recover_admission_with_clock(request, result, true)
    })
}

/// Revalidates a pairing handle against the encrypted registry and rollback
/// anchor, returning bounded public facts only.
///
/// # Safety
/// `request` and `result` must be aligned, initialized, non-overlapping ABI
/// structures; `result` must remain exclusively writable for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_pairing_inspect(
    request: *const secure_communication::durable_pairing_ffi::DurablePairingInspectRequestV1,
    result: *mut secure_communication::durable_pairing_ffi::DurablePairingResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::runtime_capabilities::authorize(
            secure_communication::runtime_contract::STRICT_CORE,
        )?;
        secure_communication::durable_pairing_ffi::inspect_with_clock(request, result, true)
    })
}

/// Destroys one process-local pairing handle. Durable invitation/admission
/// records themselves are retained and can be recovered explicitly.
///
/// # Safety
/// `request` must reference an initialized, aligned pairing-destroy ABI struct
/// that remains readable for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_pairing_destroy(
    request: *const secure_communication::durable_pairing_ffi::DurablePairingDestroyRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::durable_pairing_ffi::destroy(request)
    })
}

/// Returns the version of the bounded durable-job ABI.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_durable_job_abi_version() -> u32 {
    secure_communication::durable_job::abi::DURABLE_JOB_ABI_VERSION
}

/// Starts one bounded native durable session job. The job registry copies all
/// request inputs before returning, so no Dart-owned buffer is borrowed by the
/// worker after this call. Local KeyPackage publication requires a zero
/// admission handle; peer operations require durable admission. Cargo builds
/// without the provider features and Linux return `Unavailable`. Linking the
/// features does not enable any product capability.
///
/// # Safety
///
/// `request` and `result` must reference complete, initialized, non-overlapping
/// durable-job V1 layouts using the current job ABI version. Every non-null request region must remain
/// readable for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_job_start(
    request: *const secure_communication::durable_job::abi::DurableJobStartRequestV1,
    result: *mut secure_communication::durable_job::abi::DurableJobStartResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::durable_job::ffi::start_admitted(request, result)
    })
}

/// Polls a durable job without consuming its result.
///
/// # Safety
///
/// Both pointers must reference complete, initialized, non-overlapping
/// durable-job V1 layouts using the current job ABI version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_job_poll(
    request: *const secure_communication::durable_job::abi::DurableJobRequestV1,
    result: *mut secure_communication::durable_job::abi::DurableJobPollResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::durable_job::ffi::poll(request, result)
    })
}

/// Requests cancellation at the native job linearization point.
///
/// # Safety
///
/// Both pointers must reference complete, initialized, non-overlapping
/// durable-job V1 layouts using the current job ABI version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_job_cancel(
    request: *const secure_communication::durable_job::abi::DurableJobRequestV1,
    result: *mut secure_communication::durable_job::abi::DurableJobCancelResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::durable_job::ffi::cancel(request, result)
    })
}

/// Transfers one bounded job result to caller-owned output storage. A result
/// can be taken exactly once; protected message ownership is transferred in
/// the result structure and never copied as plaintext bytes.
///
/// # Safety
///
/// Both structures and the optional output region must be complete,
/// initialized, writable, non-overlapping V1 layouts using the current job ABI version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_job_take_result(
    request: *const secure_communication::durable_job::abi::DurableJobTakeResultRequestV1,
    result: *mut secure_communication::durable_job::abi::DurableJobTakeResultV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::durable_job::ffi::take_result(request, result)
    })
}

/// Destroys a durable job handle. Destruction is idempotent until the handle
/// slot is reused. This requests cancellation and releases the registry's
/// reference; a worker past the commit barrier may still finish its transaction.
///
/// # Safety
///
/// `request` must reference a complete, initialized durable-job V1 layout
/// using the current job ABI version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_job_destroy(
    request: *const secure_communication::durable_job::abi::DurableJobRequestV1,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        secure_communication::durable_job::ffi::destroy(request)
    })
}
