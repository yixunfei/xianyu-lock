use std::mem::size_of;

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
use std::slice;

use crate::error::{NativeError, NativeResult};

use super::abi::*;

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
use {
    super::executor,
    super::model::{JobOperation, OperationPayload, OwnedProtectedInput, TakeAttempt, TakenResult},
    crate::protected_secret,
    crate::secure_communication::durable_identity_ffi,
    crate::secure_communication::durable_pairing_ffi,
    crate::secure_communication::limits::{
        CONVERSATION_GENERATION_BYTES, MAX_APPLICATION_BYTES, MAX_BOOTSTRAP_BUNDLE_BYTES,
        MAX_MLS_WIRE_BYTES,
    },
    crate::secure_communication::openmls_provider::SessionRole,
    std::path::PathBuf,
};

#[cfg(test)]
pub unsafe fn start(
    request: *const DurableJobStartRequestV1,
    result: *mut DurableJobStartResultV1,
) -> NativeResult {
    unsafe { start_inner(request, result, false) }
}

/// Product exports always acquire a lease; internal candidate callers cannot
/// mint runtime evidence and are deliberately kept separate.
pub unsafe fn start_admitted(
    request: *const DurableJobStartRequestV1,
    result: *mut DurableJobStartResultV1,
) -> NativeResult {
    unsafe { start_inner(request, result, true) }
}

unsafe fn start_inner(
    request: *const DurableJobStartRequestV1,
    result: *mut DurableJobStartResultV1,
    product: bool,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<DurableJobStartResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<DurableJobStartRequestV1>(),
    )?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        let lease = if product {
            Some(
                crate::secure_communication::runtime_capabilities::authorize(
                    crate::secure_communication::runtime_contract::STRICT_CORE,
                )?,
            )
        } else {
            None
        };
        if product {
            crate::secure_communication::clock_guard::validate_slot(request.current_slot)?;
        }
        let mut operation = unsafe { parse_operation(request)? };
        operation.runtime_lease = lease;
        result.job_handle = executor::submit(operation)?;
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = product;
        Err(NativeError::Unavailable)
    }
}

pub unsafe fn poll(
    request: *const DurableJobRequestV1,
    result: *mut DurableJobPollResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<DurableJobPollResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_request_header(request)?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        validate_job_handle(request.job_handle)?;
        let snapshot = executor::get(request.job_handle)?.snapshot()?;
        result.operation = snapshot.operation;
        result.status = snapshot.status;
        result.phase = snapshot.phase;
        result.error_code = snapshot.error_code;
        result.result_flags = snapshot.result_flags;
        result.result_bytes = snapshot.result_bytes;
        result.commit_outcome = snapshot.commit_outcome;
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

pub unsafe fn cancel(
    request: *const DurableJobRequestV1,
    result: *mut DurableJobCancelResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<DurableJobCancelResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_request_header(request)?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        validate_job_handle(request.job_handle)?;
        result.disposition = executor::get(request.job_handle)?.cancel()?;
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

pub unsafe fn take_result(
    request: *const DurableJobTakeResultRequestV1,
    result: *mut DurableJobTakeResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header(
        result.struct_size,
        result.abi_version,
        result.reserved,
        size_of::<DurableJobTakeResultV1>(),
    )?;
    result.reset_payload();
    let request = unsafe { request_ref(request)? };
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<DurableJobTakeResultRequestV1>(),
    )?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        validate_take_request(request)?;
        unsafe { request.output_length.write(0) };
        let mut empty = [];
        let output = if request.output_capacity == 0 {
            &mut empty[..]
        } else {
            unsafe { slice::from_raw_parts_mut(request.output, request.output_capacity) }
        };
        match executor::get(request.job_handle)?.take_result(output)? {
            TakeAttempt::BufferTooSmall(required) => {
                unsafe { request.output_length.write(required) };
                Err(NativeError::BufferTooSmall)
            }
            TakeAttempt::Taken(taken) => {
                unsafe { request.output_length.write(taken.output_length) };
                write_taken_result(result, taken);
                Ok(())
            }
        }
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

pub unsafe fn destroy(request: *const DurableJobRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_request_header(request)?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        validate_job_handle(request.job_handle)?;
        executor::destroy(request.job_handle)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn parse_operation(request: &DurableJobStartRequestV1) -> NativeResult<JobOperation> {
    let kind = OperationKind::from_u32(request.operation).ok_or(NativeError::InvalidParameter)?;
    if request.reserved_bytes != [0; 3] || request.local_identity_handle == 0 {
        return Err(NativeError::InvalidParameter);
    }
    let role = parse_role(request.role)?;
    let requires_id = kind.journals_result() || kind.reads_command();
    if requires_id == (request.command_id == [0; 16]) {
        return Err(NativeError::InvalidParameter);
    }
    validate_role(kind, role)?;
    let database_path = unsafe { parse_database_path(request)? };
    let identity_lease =
        durable_identity_ffi::acquire_durable_identity(request.local_identity_handle)?;
    let admission_lease = if kind == OperationKind::RecipientKeyPackage {
        if request.admission_handle != 0 {
            return Err(NativeError::InvalidHandle);
        }
        None
    } else {
        let lease = durable_pairing_ffi::acquire_admission_lease(
            request.admission_handle,
            request.current_slot,
        )?;
        if lease.identity_handle() != request.local_identity_handle {
            return Err(NativeError::InvalidHandle);
        }
        Some(lease)
    };
    let generation = unsafe {
        read_fixed_nonzero::<CONVERSATION_GENERATION_BYTES>(request.conversation_generation)?
    };
    let payload = unsafe { parse_payload(kind, request)? };
    Ok(JobOperation {
        runtime_lease: None,
        command_id: request.command_id,
        kind,
        database_path,
        identity_lease,
        admission_lease,
        conversation_generation: generation,
        role,
        current_slot: request.current_slot,
        update_slot: request.update_slot,
        initial_epoch: request.initial_epoch,
        payload,
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn parse_database_path(request: &DurableJobStartRequestV1) -> NativeResult<PathBuf> {
    let bytes = unsafe {
        input_slice(
            request.database_path,
            request.database_path_len,
            MAX_DATABASE_PATH_BYTES,
            false,
        )?
    };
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
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn parse_payload(
    kind: OperationKind,
    request: &DurableJobStartRequestV1,
) -> NativeResult<OperationPayload> {
    match kind {
        OperationKind::RecipientKeyPackage => {
            require_creation_slots(request)?;
            require_no_input(request)?;
            Ok(OperationPayload::None)
        }
        OperationKind::InitiatorBootstrap => {
            require_creation_slots(request)?;
            require_no_input(request)?;
            Ok(OperationPayload::Bootstrap)
        }
        OperationKind::RecipientJoin => unsafe {
            parse_wire_payload(request, MAX_BOOTSTRAP_BUNDLE_BYTES, true)
        },
        OperationKind::InitiatorBootstrapAck
        | OperationKind::ApplicationReceive
        | OperationKind::CommitReceive
        | OperationKind::UpdateRequestReceive => unsafe {
            parse_wire_payload(
                request,
                MAX_MLS_WIRE_BYTES,
                matches!(
                    kind,
                    OperationKind::CommitReceive | OperationKind::UpdateRequestReceive
                ),
            )
        },
        OperationKind::CommitAck => unsafe {
            parse_wire_payload(request, MAX_MLS_WIRE_BYTES, false)
        },
        OperationKind::ApplicationSend => parse_protected_send(request),
        OperationKind::CommitPrepare => {
            require_runtime_slots(request, true)?;
            require_no_input(request)?;
            Ok(OperationPayload::None)
        }
        OperationKind::SnapshotExport | OperationKind::UpdateRequestSend => {
            require_runtime_slots(request, false)?;
            require_no_input(request)?;
            Ok(OperationPayload::None)
        }
        OperationKind::CommandResultRead | OperationKind::InboxResultRead => unsafe {
            parse_command_payload(kind, request)
        },
        OperationKind::SnapshotRestore => {
            require_runtime_slots(request, false)?;
            require_no_auxiliary_inputs(request)?;
            require_no_plaintext(request)?;
            let token = unsafe {
                input_slice(
                    request.input,
                    request.input_len,
                    RECOVERY_TOKEN_BYTES,
                    false,
                )?
            };
            if token.len() != RECOVERY_TOKEN_BYTES {
                return Err(NativeError::InvalidLength);
            }
            Ok(OperationPayload::Wire(token.to_vec()))
        }
        OperationKind::OutboxRead | OperationKind::OutboxList => {
            require_runtime_slots(request, false)?;
            require_no_auxiliary_inputs(request)?;
            require_no_plaintext(request)?;
            let bytes = unsafe { input_slice(request.input, request.input_len, 8, false)? };
            let sequence =
                u64::from_be_bytes(bytes.try_into().map_err(|_| NativeError::InvalidLength)?);
            if sequence > i64::MAX as u64 {
                return Err(NativeError::InvalidParameter);
            }
            Ok(OperationPayload::Wire(bytes.to_vec()))
        }
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn parse_command_payload(
    kind: OperationKind,
    request: &DurableJobStartRequestV1,
) -> NativeResult<OperationPayload> {
    require_runtime_slots(request, false)?;
    require_no_auxiliary_inputs(request)?;
    require_no_plaintext(request)?;
    let exact = kind == OperationKind::InboxResultRead;
    let length = if exact { 36 } else { 4 };
    let bytes = unsafe { input_slice(request.input, request.input_len, length, false)? };
    if bytes.len() != length {
        return Err(NativeError::InvalidLength);
    }
    let original = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    let operation = OperationKind::from_u32(original).ok_or(NativeError::InvalidParameter)?;
    if exact {
        if !matches!(
            original,
            OP_RECIPIENT_JOIN
                | OP_INITIATOR_BOOTSTRAP_ACK
                | OP_APPLICATION_RECEIVE
                | OP_COMMIT_RECEIVE
                | OP_COMMIT_ACK
                | OP_UPDATE_REQUEST_RECEIVE
        ) || bytes[4..].iter().all(|b| *b == 0)
        {
            return Err(NativeError::InvalidParameter);
        }
        validate_role(operation, parse_role(request.role)?)?;
    } else if !operation.journals_result() {
        return Err(NativeError::InvalidParameter);
    }
    Ok(OperationPayload::Wire(bytes.to_vec()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn parse_wire_payload(
    request: &DurableJobStartRequestV1,
    maximum: usize,
    requires_update_slot: bool,
) -> NativeResult<OperationPayload> {
    require_runtime_slots(request, requires_update_slot)?;
    require_no_auxiliary_inputs(request)?;
    require_no_plaintext(request)?;
    let wire = unsafe { input_slice(request.input, request.input_len, maximum, false)? };
    Ok(OperationPayload::Wire(wire.to_vec()))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn parse_protected_send(request: &DurableJobStartRequestV1) -> NativeResult<OperationPayload> {
    require_runtime_slots(request, false)?;
    require_no_byte_input(request)?;
    require_no_auxiliary_inputs(request)?;
    if request.plaintext_handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    let mut duplicated = 0_u64;
    let mut protection = 0_u8;
    protected_secret::duplicate(request.plaintext_handle, &mut duplicated, &mut protection)?;
    let owned = OwnedProtectedInput::new(duplicated)?;
    if protection != crate::secure_memory::MemoryProtection::Locked as u8 {
        return Err(NativeError::Unavailable);
    }
    protected_secret::with_credential_bytes(owned.handle(), |plaintext| {
        if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
            return Err(NativeError::InvalidLength);
        }
        Ok(())
    })?;
    Ok(OperationPayload::ProtectedSend { plaintext: owned })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn parse_role(value: u8) -> NativeResult<SessionRole> {
    match value {
        1 => Ok(SessionRole::Initiator),
        2 => Ok(SessionRole::Recipient),
        _ => Err(NativeError::InvalidParameter),
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn validate_role(kind: OperationKind, role: SessionRole) -> NativeResult {
    let valid = match kind {
        OperationKind::RecipientKeyPackage | OperationKind::RecipientJoin => role.is_recipient(),
        OperationKind::InitiatorBootstrap | OperationKind::InitiatorBootstrapAck => {
            role.is_initiator()
        }
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(NativeError::InvalidParameter)
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_creation_slots(request: &DurableJobStartRequestV1) -> NativeResult {
    if request.update_slot != 0 || request.initial_epoch == 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_runtime_slots(
    request: &DurableJobStartRequestV1,
    requires_update_slot: bool,
) -> NativeResult {
    if request.initial_epoch != 0
        || (requires_update_slot && request.update_slot < request.current_slot)
        || (!requires_update_slot && request.update_slot != 0)
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_no_input(request: &DurableJobStartRequestV1) -> NativeResult {
    require_no_byte_input(request)?;
    require_no_auxiliary_inputs(request)?;
    require_no_plaintext(request)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_no_byte_input(request: &DurableJobStartRequestV1) -> NativeResult {
    if request.input_len != 0 || !request.input.is_null() {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_no_auxiliary_inputs(request: &DurableJobStartRequestV1) -> NativeResult {
    let _ = request;
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn require_no_plaintext(request: &DurableJobStartRequestV1) -> NativeResult {
    if request.plaintext_handle != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn validate_take_request(request: &DurableJobTakeResultRequestV1) -> NativeResult {
    validate_job_handle(request.job_handle)?;
    if request.output_length.is_null() {
        return Err(NativeError::NullPointer);
    }
    if request.output_capacity > MAX_JOB_OUTPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if request.output_capacity > 0 && request.output.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn validate_job_handle(handle: u64) -> NativeResult {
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
fn write_taken_result(result: &mut DurableJobTakeResultV1, taken: TakenResult) {
    result.operation = taken.operation;
    result.result_flags = taken.metadata.flags;
    result.receipt = taken.metadata.receipt;
    result.primary_object_id = taken.metadata.primary_object_id;
    result.secondary_object_id = taken.metadata.secondary_object_id;
    result.protocol_digest = taken.metadata.protocol_digest;
    result.key_package_ref = taken.metadata.key_package_ref;
    result.epoch = taken.metadata.epoch;
    result.protected_message_handle = taken.protected_message_handle;
    result.protected_message_length = taken.protected_message_length;
    result.protected_message_protection = taken.protected_message_protection;
    result.session_phase = taken.metadata.session_phase;
}

fn validate_request_header(request: &DurableJobRequestV1) -> NativeResult {
    validate_header(
        request.struct_size,
        request.abi_version,
        request.reserved,
        size_of::<DurableJobRequestV1>(),
    )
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
    if abi_version != DURABLE_JOB_ABI_VERSION || reserved != 0 {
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

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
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
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn read_fixed_nonzero<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut output = [0_u8; N];
    unsafe { output.copy_from_slice(slice::from_raw_parts(pointer, N)) };
    if output.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_abi_version_matches_the_struct_validation_version() {
        assert_eq!(
            crate::cvt_secure_communication_durable_job_abi_version(),
            DURABLE_JOB_ABI_VERSION
        );
    }

    #[test]
    fn prior_job_contract_is_rejected_before_reading_operation_inputs() {
        assert_eq!(
            validate_header(24, 5, 0, 24),
            Err(NativeError::InvalidParameter)
        );
    }

    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    #[test]
    fn unavailable_start_validates_only_outer_headers_and_clears_handle() {
        let request = DurableJobStartRequestV1 {
            struct_size: size_of::<DurableJobStartRequestV1>() as u32,
            abi_version: DURABLE_JOB_ABI_VERSION,
            reserved: 0,
            operation: OP_RECIPIENT_KEY_PACKAGE,
            role: 2,
            reserved_bytes: [0; 3],
            local_identity_handle: 0,
            admission_handle: 0,
            database_path: std::ptr::null(),
            database_path_len: usize::MAX,
            conversation_generation: std::ptr::null(),
            current_slot: 0,
            update_slot: 0,
            initial_epoch: 0,
            input: std::ptr::null(),
            input_len: usize::MAX,
            plaintext_handle: 0,
            command_id: [0; 16],
        };
        let mut result = DurableJobStartResultV1 {
            struct_size: size_of::<DurableJobStartResultV1>() as u32,
            abi_version: DURABLE_JOB_ABI_VERSION,
            reserved: 0,
            job_handle: u64::MAX,
        };
        assert_eq!(
            unsafe { start(&request, &mut result) },
            Err(NativeError::Unavailable)
        );
        assert_eq!(result.job_handle, 0);
    }

    #[test]
    fn invalid_outer_header_fails_before_unavailable_gate() {
        let request = DurableJobRequestV1 {
            struct_size: 0,
            abi_version: DURABLE_JOB_ABI_VERSION,
            reserved: 0,
            job_handle: u64::MAX,
        };
        let mut result = DurableJobPollResultV1 {
            struct_size: size_of::<DurableJobPollResultV1>() as u32,
            abi_version: DURABLE_JOB_ABI_VERSION,
            reserved: 0,
            operation: u32::MAX,
            status: u32::MAX,
            phase: u32::MAX,
            error_code: i32::MAX,
            result_flags: u32::MAX,
            commit_outcome: u32::MAX,
            result_bytes: u64::MAX,
        };
        assert_eq!(
            unsafe { poll(&request, &mut result) },
            Err(NativeError::InvalidLength)
        );
        assert_eq!(result.operation, 0);
        assert_eq!(result.result_bytes, 0);
    }
}
