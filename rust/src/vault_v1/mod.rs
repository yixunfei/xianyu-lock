mod authenticator;
mod authenticator_extended_v1;
mod crypto;
mod envelope;
mod format;
mod import;
mod jobs;
mod lineage;
mod session;
mod suite;

use std::slice;
use std::sync::{Mutex, MutexGuard};

use crate::error::{NativeError, NativeResult};

/// Recover the guard after a worker panic. The mutation boundary catches
/// panics, and the guarded state remains usable for subsequent operations.
pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(crate) struct CreateRequest {
    pub(crate) primary_credential: u64,
    pub(crate) decoy_credential: u64,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
    pub(crate) stage_algorithm_ids: *const u32,
    pub(crate) stage_count: usize,
    pub(crate) output_session_handle: *mut u64,
    pub(crate) output_view_index: *mut u8,
    pub(crate) output_key_protection: *mut u8,
    pub(crate) output_workspace_protection: *mut u8,
}

pub(crate) fn create_ffi(request: CreateRequest) -> NativeResult {
    validate_open_outputs(
        request.output_session_handle,
        request.output_view_index,
        request.output_key_protection,
        request.output_workspace_protection,
    )?;
    if request.stage_count == 0
        || request.stage_count > suite::MAX_SUITE_STAGES
        || request.stage_algorithm_ids.is_null()
    {
        return Err(NativeError::InvalidParameter);
    }
    // SAFETY: the public FFI validates a live stage array for this call.
    let stage_algorithm_ids =
        unsafe { slice::from_raw_parts(request.stage_algorithm_ids, request.stage_count) };
    let result = session::create(
        request.primary_credential,
        request.decoy_credential,
        format::KdfParams {
            memory_kib: request.memory_kib,
            iterations: request.iterations,
            parallelism: request.parallelism,
        },
        suite::CryptoSuite::from_native_ids(stage_algorithm_ids)?,
    )?;
    write_open_result(
        result,
        request.output_session_handle,
        request.output_view_index,
        request.output_key_protection,
        request.output_workspace_protection,
    );
    Ok(())
}

pub(crate) struct UnlockRequest {
    pub(crate) container: *const u8,
    pub(crate) container_len: usize,
    pub(crate) credential: u64,
    pub(crate) output_session_handle: *mut u64,
    pub(crate) output_view_index: *mut u8,
    pub(crate) output_key_protection: *mut u8,
    pub(crate) output_workspace_protection: *mut u8,
}

pub(crate) fn unlock_ffi(request: UnlockRequest) -> NativeResult {
    validate_open_outputs(
        request.output_session_handle,
        request.output_view_index,
        request.output_key_protection,
        request.output_workspace_protection,
    )?;
    let container = input_bytes(request.container, request.container_len, false)?;
    let result = session::unlock(container, request.credential)?;
    write_open_result(
        result,
        request.output_session_handle,
        request.output_view_index,
        request.output_key_protection,
        request.output_workspace_protection,
    );
    Ok(())
}

pub(crate) struct BytesOutputRequest {
    pub(crate) session_handle: u64,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) output_len: *mut usize,
}

pub(crate) fn index_ffi(request: BytesOutputRequest) -> NativeResult {
    write_output(
        &zeroize::Zeroizing::new(session::index(request.session_handle)?),
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) fn serialize_ffi(request: BytesOutputRequest) -> NativeResult {
    write_output(
        &session::serialize(request.session_handle)?,
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) fn lineage_ffi(request: BytesOutputRequest) -> NativeResult {
    write_output(
        &session::lineage(request.session_handle)?,
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) fn authenticator_index_ffi(request: BytesOutputRequest) -> NativeResult {
    write_output(
        &session::authenticator_index(request.session_handle)?,
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) fn authenticator_extended_v1_index_ffi(request: BytesOutputRequest) -> NativeResult {
    write_output(
        &session::authenticator_extended_v1_index(request.session_handle)?,
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) struct AuthenticatorExtendedV1CodeRequest {
    pub(crate) session_handle: u64,
    pub(crate) record_id: *const u8,
    pub(crate) counter: u64,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) output_len: *mut usize,
}

pub(crate) fn authenticator_extended_v1_code_ffi(request: AuthenticatorExtendedV1CodeRequest) -> NativeResult {
    write_output(
        &session::authenticator_extended_v1_code(
            request.session_handle,
            &input_array(request.record_id)?,
            request.counter,
        )?,
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) struct ImportPlanCreateRequest {
    pub(crate) path_utf8: *const u8,
    pub(crate) path_len: usize,
    pub(crate) output_plan_handle: *mut u64,
}

pub(crate) fn import_plan_create_ffi(request: ImportPlanCreateRequest) -> NativeResult {
    if request.output_plan_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    let path = import::input_path(request.path_utf8, request.path_len)?;
    let handle = import::create_from_path(&path)?;
    // SAFETY: the output pointer was validated above.
    unsafe { request.output_plan_handle.write(handle) };
    Ok(())
}

pub(crate) struct ImportPlanPreviewRequest {
    pub(crate) plan_handle: u64,
    pub(crate) mapping: import::ImportMapping,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) output_len: *mut usize,
}

pub(crate) fn import_plan_preview_ffi(request: ImportPlanPreviewRequest) -> NativeResult {
    write_output(
        &import::preview(request.plan_handle, request.mapping)?,
        request.output,
        request.output_capacity,
        request.output_len,
    )
}

pub(crate) struct ImportPlanApplyRequest {
    pub(crate) session_handle: u64,
    pub(crate) plan_handle: u64,
    pub(crate) mapping: import::ImportMapping,
    pub(crate) output_imported: *mut u32,
    pub(crate) output_duplicates: *mut u32,
    pub(crate) output_invalid: *mut u32,
}

pub(crate) fn import_plan_apply_ffi(request: ImportPlanApplyRequest) -> NativeResult {
    if request.output_imported.is_null()
        || request.output_duplicates.is_null()
        || request.output_invalid.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    let stats =
        session::apply_import_plan(request.session_handle, request.plan_handle, request.mapping)?;
    let imported = u32::try_from(stats.imported).map_err(|_| NativeError::InvalidLength)?;
    let duplicates = u32::try_from(stats.duplicates).map_err(|_| NativeError::InvalidLength)?;
    let invalid = u32::try_from(stats.invalid).map_err(|_| NativeError::InvalidLength)?;
    // SAFETY: every scalar output pointer was validated above.
    unsafe {
        request.output_imported.write(imported);
        request.output_duplicates.write(duplicates);
        request.output_invalid.write(invalid);
    }
    Ok(())
}

pub(crate) fn import_plan_destroy(plan_handle: u64) -> NativeResult {
    import::destroy(plan_handle)
}

pub(crate) fn import_mapping(
    title: i32,
    username: i32,
    url: i32,
    hint: i32,
    notes: i32,
    password: i32,
) -> import::ImportMapping {
    import::ImportMapping {
        title,
        username,
        url,
        hint,
        notes,
        password,
    }
}

pub(crate) struct UpsertRequest {
    pub(crate) session_handle: u64,
    pub(crate) record_id: *const u8,
    pub(crate) title_handle: u64,
    pub(crate) username_handle: u64,
    pub(crate) url_handle: u64,
    pub(crate) hint_handle: u64,
    pub(crate) notes_handle: u64,
    pub(crate) password_handle: u64,
    pub(crate) output_record_id: *mut u8,
}

pub(crate) fn upsert_ffi(request: UpsertRequest) -> NativeResult {
    if request.output_record_id.is_null() {
        return Err(NativeError::NullPointer);
    }
    let id = if request.record_id.is_null() {
        None
    } else {
        Some(input_array(request.record_id)?)
    };
    let output = session::upsert(
        request.session_handle,
        session::UpsertRecord {
            id,
            title_handle: request.title_handle,
            username_handle: request.username_handle,
            url_handle: request.url_handle,
            hint_handle: request.hint_handle,
            notes_handle: request.notes_handle,
            password_handle: request.password_handle,
        },
    )?;
    // SAFETY: validation requires writable storage for one record identifier.
    unsafe {
        request
            .output_record_id
            .copy_from_nonoverlapping(output.as_ptr(), output.len())
    };
    Ok(())
}

pub(crate) struct AuthenticatorUpsertRequest {
    pub(crate) session_handle: u64,
    pub(crate) record_id: *const u8,
    pub(crate) issuer_handle: u64,
    pub(crate) account_name_handle: u64,
    pub(crate) account_type: u8,
    pub(crate) algorithm_id: u32,
    pub(crate) digits: u8,
    pub(crate) moving_factor: u64,
    pub(crate) created_at_unix_micros: u64,
    pub(crate) updated_at_unix_micros: u64,
    pub(crate) secret_handle: u64,
    pub(crate) output_record_id: *mut u8,
}

pub(crate) fn authenticator_upsert_ffi(request: AuthenticatorUpsertRequest) -> NativeResult {
    if request.output_record_id.is_null() {
        return Err(NativeError::NullPointer);
    }
    let id = if request.record_id.is_null() {
        None
    } else {
        Some(input_array(request.record_id)?)
    };
    let output = session::upsert_authenticator(
        request.session_handle,
        id,
        authenticator::UpsertAccount {
            issuer_handle: request.issuer_handle,
            account_name_handle: request.account_name_handle,
            account_type: request.account_type,
            algorithm_id: request.algorithm_id,
            digits: request.digits,
            moving_factor: request.moving_factor,
            created_at_unix_micros: request.created_at_unix_micros,
            updated_at_unix_micros: request.updated_at_unix_micros,
            secret_handle: request.secret_handle,
        },
    )?;
    // SAFETY: validation requires writable storage for one record identifier.
    unsafe {
        request
            .output_record_id
            .copy_from_nonoverlapping(output.as_ptr(), output.len())
    };
    Ok(())
}

pub(crate) struct AuthenticatorExtendedV1UpsertRequest {
    pub(crate) session_handle: u64,
    pub(crate) record_id: *const u8,
    pub(crate) issuer_handle: u64,
    pub(crate) account_name_handle: u64,
    pub(crate) account_type: u8,
    pub(crate) algorithm_id: u32,
    pub(crate) digits: u8,
    pub(crate) moving_factor: u64,
    pub(crate) created_at_unix_micros: u64,
    pub(crate) updated_at_unix_micros: u64,
    pub(crate) group_handle: u64,
    pub(crate) icon_key_handle: u64,
    pub(crate) favorite: u8,
    pub(crate) secret_handle: u64,
    pub(crate) output_record_id: *mut u8,
}

pub(crate) fn authenticator_extended_v1_upsert_ffi(request: AuthenticatorExtendedV1UpsertRequest) -> NativeResult {
    if request.output_record_id.is_null() {
        return Err(NativeError::NullPointer);
    }
    if request.favorite > 1 {
        return Err(NativeError::InvalidParameter);
    }
    let id = if request.record_id.is_null() {
        None
    } else {
        Some(input_array(request.record_id)?)
    };
    let output = session::upsert_authenticator_extended_v1(
        request.session_handle,
        id,
        authenticator_extended_v1::UpsertAccount {
            issuer_handle: request.issuer_handle,
            account_name_handle: request.account_name_handle,
            account_type: request.account_type,
            algorithm_id: request.algorithm_id,
            digits: request.digits,
            moving_factor: request.moving_factor,
            created_at_unix_micros: request.created_at_unix_micros,
            updated_at_unix_micros: request.updated_at_unix_micros,
            group_handle: request.group_handle,
            icon_key_handle: request.icon_key_handle,
            favorite: request.favorite == 1,
            secret_handle: request.secret_handle,
        },
    )?;
    // SAFETY: validation requires writable storage for one record identifier.
    unsafe {
        request
            .output_record_id
            .copy_from_nonoverlapping(output.as_ptr(), output.len())
    };
    Ok(())
}

pub(crate) fn remove_ffi(session_handle: u64, record_id: *const u8) -> NativeResult {
    session::remove(session_handle, &input_array(record_id)?)
}

pub(crate) fn reveal_field_ffi(
    session_handle: u64,
    record_id: *const u8,
    field_id: u8,
    output_secret_handle: *mut u64,
    output_protection: *mut u8,
) -> NativeResult {
    if output_secret_handle.is_null() || output_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    let field = match field_id {
        1 => session::RecordField::Title,
        2 => session::RecordField::Username,
        3 => session::RecordField::Url,
        4 => session::RecordField::Hint,
        5 => session::RecordField::Notes,
        6 => session::RecordField::Secret,
        _ => return Err(NativeError::InvalidParameter),
    };
    let (handle, protection) =
        session::reveal_field(session_handle, &input_array(record_id)?, field)?;
    // SAFETY: output pointers were validated above.
    unsafe {
        output_secret_handle.write(handle);
        output_protection.write(protection.code());
    }
    Ok(())
}

pub(crate) fn rewrap_ffi(
    session_handle: u64,
    credential: u64,
    output_workspace_protection: *mut u8,
) -> NativeResult {
    if output_workspace_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    let protection = session::rewrap(session_handle, credential)?;
    // SAFETY: output pointer was validated above.
    unsafe { output_workspace_protection.write(protection.code()) };
    Ok(())
}

pub(crate) fn destroy(session_handle: u64) -> NativeResult {
    session::destroy(session_handle)
}

fn validate_open_outputs(
    handle: *mut u64,
    view: *mut u8,
    key_protection: *mut u8,
    workspace_protection: *mut u8,
) -> NativeResult {
    if handle.is_null()
        || view.is_null()
        || key_protection.is_null()
        || workspace_protection.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

fn write_open_result(
    result: session::OpenResult,
    handle: *mut u64,
    view: *mut u8,
    key_protection: *mut u8,
    workspace_protection: *mut u8,
) {
    // SAFETY: the caller validated every output pointer before the operation.
    unsafe {
        handle.write(result.session_handle);
        view.write(result.view_index);
        key_protection.write(result.key_protection.code());
        workspace_protection.write(result.workspace_protection.code());
    }
}

fn write_output(
    bytes: &[u8],
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> NativeResult {
    if output_len.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the caller supplied writable storage for one length value.
    unsafe { output_len.write(bytes.len()) };
    if output.is_null() || output_capacity < bytes.len() {
        return Err(NativeError::BufferTooSmall);
    }
    // SAFETY: capacity validation guarantees a writable destination large
    // enough for this non-overlapping copy.
    unsafe { output.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    Ok(())
}

fn input_array<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: callers require a live fixed-size identifier buffer.
    let bytes = unsafe { slice::from_raw_parts(pointer, N) };
    bytes.try_into().map_err(|_| NativeError::InvalidLength)
}

fn input_bytes<'a>(pointer: *const u8, length: usize, allow_empty: bool) -> NativeResult<&'a [u8]> {
    if length == 0 {
        return if allow_empty {
            Ok(&[])
        } else {
            Err(NativeError::InvalidLength)
        };
    }
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the FFI caller contract provides a live input region.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_query_reports_exact_size_without_copying() {
        let mut length = 0_usize;
        assert_eq!(
            write_output(&[1, 2, 3], std::ptr::null_mut(), 0, &mut length),
            Err(NativeError::BufferTooSmall)
        );
        assert_eq!(length, 3);
    }
}
