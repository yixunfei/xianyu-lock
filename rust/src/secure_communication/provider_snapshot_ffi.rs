//! Candidate-only FFI for complete OpenMLS provider snapshots.
//!
//! The ordinary session snapshot ABI intentionally carries metadata only. A
//! metadata snapshot cannot restore an OpenMLS ratchet tree or private storage
//! rows, so accepting it after a crash would create a fork. This additive ABI
//! keeps the complete encrypted provider snapshot in a separately bounded
//! envelope and requires an independently durable metadata/receipt pair on
//! restore. It is compiled in the OpenMLS candidate graph only; the default
//! product still returns `Unavailable` after validating request shape.

use std::mem::size_of;
use std::slice;

#[cfg(feature = "secure-communication-openmls-provider")]
use sha2::{Digest, Sha256};

use crate::error::{NativeError, NativeResult};

use super::ffi::ABI_VERSION;
use super::limits::{
    MAX_CONTROL_BYTES, MAX_DEVICE_CERTIFICATE_BYTES, MAX_SESSION_SNAPSHOT_BYTES, PUBLIC_KEY_BYTES,
};
use super::session_ffi::{self, SESSION_ROLE_INITIATOR, SESSION_ROLE_RECIPIENT};

#[cfg(feature = "secure-communication-openmls-provider")]
use super::ffi::get_identity_for_session;
use super::ffi::map_error;
#[cfg(feature = "secure-communication-openmls-provider")]
use cipher_vault_secure_comm_core::secure_communication::DeviceCertificateV1;
#[cfg(feature = "secure-communication-openmls-provider")]
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::MAX_PROVIDER_SNAPSHOT_BYTES;
#[cfg(feature = "secure-communication-openmls-provider")]
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::{
    OpenMlsSession, SessionRole,
};
use cipher_vault_secure_comm_core::secure_communication::{
    MlsSessionSnapshot, StorageCommitReceipt,
};

/// This ABI is additive to the metadata session ABI. It intentionally shares
/// the product secure-communication ABI version while using distinct structs
/// and symbols so a caller cannot accidentally pass a 256-byte snapshot where
/// an encrypted provider envelope is required.
pub const PROVIDER_SNAPSHOT_ABI_VERSION: u32 = ABI_VERSION;

#[repr(C)]
pub struct MlsProviderSnapshotExportRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub session_handle: u64,
    pub trusted_receipt: *const u8,
    pub trusted_receipt_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct MlsProviderSnapshotExportResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub epoch: u64,
    pub phase: u8,
    pub reserved_bytes: [u8; 7],
    pub snapshot_digest: [u8; 32],
}

#[repr(C)]
pub struct MlsProviderSnapshotRestoreRequestV1 {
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
    pub current_slot: u64,
    pub role: u8,
    pub reserved_bytes: [u8; 7],
    pub expected_metadata: *const u8,
    pub expected_metadata_len: usize,
    pub trusted_receipt: *const u8,
    pub trusted_receipt_len: usize,
    pub snapshot: *const u8,
    pub snapshot_len: usize,
}

#[repr(C)]
pub struct MlsProviderSnapshotRestoreResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub handle: u64,
    pub epoch: u64,
    pub phase: u8,
    pub reserved_bytes: [u8; 7],
}

impl MlsProviderSnapshotExportResultV1 {
    pub fn reset_payload(&mut self) {
        self.epoch = 0;
        self.phase = 0;
        self.reserved_bytes = [0; 7];
        self.snapshot_digest = [0; 32];
    }
}

impl MlsProviderSnapshotRestoreResultV1 {
    pub fn reset_payload(&mut self) {
        self.handle = 0;
        self.epoch = 0;
        self.phase = 0;
        self.reserved_bytes = [0; 7];
    }
}

/// Returns the maximum encrypted provider envelope accepted by the candidate
/// boundary. The default product exposes the value for ABI allocation tests,
/// but does not advertise the capability.
pub const fn maximum_snapshot_bytes() -> usize {
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        MAX_PROVIDER_SNAPSHOT_BYTES
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        // Keep this equal to the candidate's documented budget without
        // pulling the provider module into the default dependency graph.
        8 * 1024 * 1024
    }
}

/// Exports the complete encrypted provider state after validating an
/// independently durable aggregate receipt.
pub unsafe fn export(
    request: *const MlsProviderSnapshotExportRequestV1,
    result: *mut MlsProviderSnapshotExportResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsProviderSnapshotExportResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsProviderSnapshotExportRequestV1>(),
    )?;
    unsafe { clear_output_length(request.output_length)? };
    let receipt_bytes = unsafe {
        input_slice(
            request.trusted_receipt,
            request.trusted_receipt_len,
            MAX_CONTROL_BYTES,
            false,
        )?
    };
    let receipt = decode_receipt(receipt_bytes)?;
    session_ffi::validate_session_handle(request.session_handle)?;
    validate_output_region(
        request.output,
        request.output_capacity,
        request.output_length,
        maximum_snapshot_bytes(),
    )?;

    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let (snapshot, epoch, phase) =
            session_ffi::with_session(request.session_handle, |session| {
                let snapshot = session
                    .export_provider_snapshot(&receipt)
                    .map_err(map_error)?;
                Ok((snapshot, session.epoch(), session.phase() as u8))
            })?;
        let bytes = snapshot.as_bytes();
        write_output(
            bytes,
            request.output,
            request.output_capacity,
            request.output_length,
            MAX_PROVIDER_SNAPSHOT_BYTES,
        )?;
        result.epoch = epoch;
        result.phase = phase;
        result.snapshot_digest = digest(bytes);
        Ok(())
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        let _ = receipt;
        Err(NativeError::Unavailable)
    }
}

/// Restores a complete candidate provider only when the caller supplies the
/// exact peer credential context and separately durable metadata/receipt.
pub unsafe fn restore(
    request: *const MlsProviderSnapshotRestoreRequestV1,
    result: *mut MlsProviderSnapshotRestoreResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<MlsProviderSnapshotRestoreResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<MlsProviderSnapshotRestoreRequestV1>(),
    )?;
    validate_restore_shape(request)?;
    let peer_certificate = unsafe {
        input_slice(
            request.peer_certificate,
            request.peer_certificate_len,
            MAX_DEVICE_CERTIFICATE_BYTES,
            false,
        )?
    };
    let peer_leaf =
        unsafe { read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.peer_leaf_signature_public_key)? };
    let trusted_root =
        unsafe { read_fixed_nonzero::<PUBLIC_KEY_BYTES>(request.trusted_root_public_key)? };
    let predecessor_bytes = unsafe {
        if request.predecessor_certificate_len == 0 {
            if !request.predecessor_certificate.is_null() {
                return Err(NativeError::InvalidParameter);
            }
            None
        } else {
            Some(input_slice(
                request.predecessor_certificate,
                request.predecessor_certificate_len,
                MAX_DEVICE_CERTIFICATE_BYTES,
                false,
            )?)
        }
    };
    let metadata_bytes = unsafe {
        input_slice(
            request.expected_metadata,
            request.expected_metadata_len,
            MAX_SESSION_SNAPSHOT_BYTES,
            false,
        )?
    };
    let receipt_bytes = unsafe {
        input_slice(
            request.trusted_receipt,
            request.trusted_receipt_len,
            MAX_CONTROL_BYTES,
            false,
        )?
    };
    let snapshot_bytes = unsafe {
        input_slice(
            request.snapshot,
            request.snapshot_len,
            maximum_snapshot_bytes(),
            false,
        )?
    };
    let metadata = decode_metadata(metadata_bytes)?;
    let receipt = decode_receipt(receipt_bytes)?;

    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let predecessor = predecessor_bytes
            .map(DeviceCertificateV1::decode)
            .transpose()
            .map_err(map_error)?;
        let identity = get_identity_for_session(request.local_identity_handle)?;
        let role = match request.role {
            SESSION_ROLE_INITIATOR => SessionRole::Initiator,
            SESSION_ROLE_RECIPIENT => SessionRole::Recipient,
            _ => return Err(NativeError::InvalidParameter),
        };
        let session = OpenMlsSession::restore_provider_snapshot(
            identity,
            peer_certificate,
            peer_leaf,
            trusted_root,
            predecessor.as_ref(),
            request.current_slot,
            role,
            &metadata,
            &receipt,
            snapshot_bytes,
        )
        .map_err(map_error)?;
        result.epoch = session.epoch();
        result.phase = session.phase() as u8;
        result.handle = session_ffi::insert_session(session)?;
        Ok(())
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        let _ = (
            peer_certificate,
            peer_leaf,
            trusted_root,
            predecessor_bytes,
            metadata,
            receipt,
            snapshot_bytes,
        );
        Err(NativeError::Unavailable)
    }
}

fn validate_restore_shape(request: &MlsProviderSnapshotRestoreRequestV1) -> NativeResult {
    if request.local_identity_handle == 0
        || request.current_slot == u64::MAX
        || !matches!(
            request.role,
            SESSION_ROLE_INITIATOR | SESSION_ROLE_RECIPIENT
        )
        || request.reserved_bytes.iter().any(|byte| *byte != 0)
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn decode_metadata(bytes: &[u8]) -> NativeResult<MlsSessionSnapshot> {
    let metadata = MlsSessionSnapshot::decode(bytes).map_err(map_error)?;
    if metadata.encode().map_err(map_error)? != bytes {
        return Err(NativeError::InvalidParameter);
    }
    if metadata
        .conversation_generation()
        .iter()
        .all(|byte| *byte == 0)
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(metadata)
}

fn decode_receipt(bytes: &[u8]) -> NativeResult<StorageCommitReceipt> {
    let receipt = StorageCommitReceipt::decode(bytes).map_err(map_error)?;
    if receipt.encode().map_err(map_error)? != bytes {
        return Err(NativeError::InvalidParameter);
    }
    Ok(receipt)
}

#[cfg(feature = "secure-communication-openmls-provider")]
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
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
    if abi_version != PROVIDER_SNAPSHOT_ABI_VERSION || reserved != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

unsafe fn request_ref<'a, T>(pointer: *const T) -> NativeResult<&'a T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the ABI caller promises a complete, aligned request structure.
    Ok(unsafe { &*pointer })
}

unsafe fn result_mut<'a, T>(pointer: *mut T) -> NativeResult<&'a mut T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the ABI caller promises writable result storage.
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
    // SAFETY: the caller owns a readable region of the declared length for
    // the duration of this synchronous invocation.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

unsafe fn read_fixed<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut output = [0_u8; N];
    // SAFETY: the fixed-width field is part of the caller's complete request.
    unsafe { output.copy_from_slice(slice::from_raw_parts(pointer, N)) };
    Ok(output)
}

unsafe fn read_fixed_nonzero<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    let output = unsafe { read_fixed::<N>(pointer)? };
    if output.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(output)
}

unsafe fn clear_output_length(pointer: *mut usize) -> NativeResult {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: pointer is non-null and points to caller-owned size storage.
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

#[cfg(feature = "secure-communication-openmls-provider")]
fn write_output(
    bytes: &[u8],
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    maximum: usize,
) -> NativeResult {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: output_length was validated by the caller-facing preflight.
    unsafe { output_length.write(bytes.len()) };
    if output_capacity < bytes.len() {
        return Err(NativeError::BufferTooSmall);
    }
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: output is non-null and has at least bytes.len() writable bytes.
    unsafe { slice::from_raw_parts_mut(output, bytes.len()) }.copy_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header<T>() -> (u32, u32, u64) {
        (size_of::<T>() as u32, PROVIDER_SNAPSHOT_ABI_VERSION, 0)
    }

    #[test]
    fn candidate_snapshot_abi_layout_is_stable_on_64_bit_hosts() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<MlsProviderSnapshotExportRequestV1>(), 64);
            assert_eq!(size_of::<MlsProviderSnapshotExportResultV1>(), 64);
            assert_eq!(size_of::<MlsProviderSnapshotRestoreResultV1>(), 40);
        }
    }

    #[test]
    fn export_clears_result_and_length_before_provider_gate() {
        let receipt = [0_u8; 1];
        let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotExportRequestV1>();
        let mut length = usize::MAX;
        let request = MlsProviderSnapshotExportRequestV1 {
            struct_size,
            abi_version,
            reserved,
            session_handle: 0,
            trusted_receipt: receipt.as_ptr(),
            trusted_receipt_len: receipt.len(),
            output: std::ptr::null_mut(),
            output_capacity: 0,
            output_length: &mut length,
        };
        let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotExportResultV1>();
        let mut result = MlsProviderSnapshotExportResultV1 {
            struct_size,
            abi_version,
            reserved,
            epoch: u64::MAX,
            phase: u8::MAX,
            reserved_bytes: [u8::MAX; 7],
            snapshot_digest: [u8::MAX; 32],
        };
        assert_eq!(
            unsafe { export(&request, &mut result) },
            Err(NativeError::InvalidLength)
        );
        assert_eq!(length, 0);
        assert_eq!(result.epoch, 0);
        assert_eq!(result.phase, 0);
        assert_eq!(result.snapshot_digest, [0; 32]);
    }

    #[test]
    fn restore_rejects_zero_generation_metadata_before_provider_gate() {
        // The metadata decoder itself owns the canonical format. Supplying a
        // one-byte placeholder must fail before any identity lookup.
        let metadata = [0_u8; 1];
        let receipt = [0_u8; 1];
        let snapshot = [1_u8; 1];
        let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotRestoreRequestV1>();
        let request = MlsProviderSnapshotRestoreRequestV1 {
            struct_size,
            abi_version,
            reserved,
            local_identity_handle: 0,
            peer_certificate: std::ptr::null(),
            peer_certificate_len: 0,
            peer_leaf_signature_public_key: std::ptr::null(),
            trusted_root_public_key: std::ptr::null(),
            predecessor_certificate: std::ptr::null(),
            predecessor_certificate_len: 0,
            current_slot: 0,
            role: SESSION_ROLE_INITIATOR,
            reserved_bytes: [0; 7],
            expected_metadata: metadata.as_ptr(),
            expected_metadata_len: metadata.len(),
            trusted_receipt: receipt.as_ptr(),
            trusted_receipt_len: receipt.len(),
            snapshot: snapshot.as_ptr(),
            snapshot_len: snapshot.len(),
        };
        let (struct_size, abi_version, reserved) = header::<MlsProviderSnapshotRestoreResultV1>();
        let mut result = MlsProviderSnapshotRestoreResultV1 {
            struct_size,
            abi_version,
            reserved,
            handle: u64::MAX,
            epoch: u64::MAX,
            phase: u8::MAX,
            reserved_bytes: [u8::MAX; 7],
        };
        assert_eq!(
            unsafe { restore(&request, &mut result) },
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(result.handle, 0);
        assert_eq!(result.epoch, 0);
        assert_eq!(result.phase, 0);
    }
}
