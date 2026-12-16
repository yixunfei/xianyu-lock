//! Bounded native work. The owning Dart isolate keeps all buffers and
//! credential/session leases alive until the release/acquire poll completes.
use crate::secure_communication::dispatch_background;
use std::sync::atomic::AtomicI32;

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_crypto_veracrypt_session_open_start(
    credential_handle: u64,
    keyfile_pool: *const u8,
    keyfile_pool_len: usize,
    header: *const u8,
    header_len: usize,
    pim: u32,
    kdf_mask: u32,
    chain_mask: u32,
    iteration_override: u32,
    argon2_memory_kib_override: u32,
    output_handle: *mut u64,
    output_metadata: *mut u8,
    output_metadata_len: usize,
    status: *mut AtomicI32,
) -> i32 {
    let keyfile_pool = keyfile_pool as usize;
    let header = header as usize;
    let output_handle = output_handle as usize;
    let output_metadata = output_metadata as usize;
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::cvt_crypto_veracrypt_session_open(
                credential_handle,
                keyfile_pool as *const u8,
                keyfile_pool_len,
                header as *const u8,
                header_len,
                pim,
                kdf_mask,
                chain_mask,
                iteration_override,
                argon2_memory_kib_override,
                output_handle as *mut u64,
                output_metadata as *mut u8,
                output_metadata_len,
            )
        })
    }
}

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_crypto_veracrypt_session_create_start(
    credential_handle: u64,
    keyfile_pool: *const u8,
    keyfile_pool_len: usize,
    pim: u32,
    kdf_id: u32,
    chain_id: u32,
    iteration_override: u32,
    argon2_memory_kib_override: u32,
    hidden_volume_size: u64,
    volume_size: u64,
    encrypted_area_start: u64,
    encrypted_area_length: u64,
    sector_size: u32,
    output_primary_header: *mut u8,
    output_primary_header_len: usize,
    output_backup_header: *mut u8,
    output_backup_header_len: usize,
    output_handle: *mut u64,
    output_metadata: *mut u8,
    output_metadata_len: usize,
    status: *mut AtomicI32,
) -> i32 {
    let keyfile_pool = keyfile_pool as usize;
    let output_primary_header = output_primary_header as usize;
    let output_backup_header = output_backup_header as usize;
    let output_handle = output_handle as usize;
    let output_metadata = output_metadata as usize;
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::cvt_crypto_veracrypt_session_create(
                credential_handle,
                keyfile_pool as *const u8,
                keyfile_pool_len,
                pim,
                kdf_id,
                chain_id,
                iteration_override,
                argon2_memory_kib_override,
                hidden_volume_size,
                volume_size,
                encrypted_area_start,
                encrypted_area_length,
                sector_size,
                output_primary_header as *mut u8,
                output_primary_header_len,
                output_backup_header as *mut u8,
                output_backup_header_len,
                output_handle as *mut u64,
                output_metadata as *mut u8,
                output_metadata_len,
            )
        })
    }
}

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_crypto_veracrypt_session_crypt_start(
    handle: u64,
    data: *mut u8,
    data_len: usize,
    data_unit_start: u64,
    encrypt: u8,
    status: *mut AtomicI32,
) -> i32 {
    let data = data as usize;
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::cvt_crypto_veracrypt_session_crypt(
                handle,
                data as *mut u8,
                data_len,
                data_unit_start,
                encrypt,
            )
        })
    }
}

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_veracrypt_create_file_write_start(
    handle: u64,
    bytes: *const u8,
    length: usize,
    status: *mut AtomicI32,
) -> i32 {
    let bytes = bytes as usize;
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::veracrypt_create_file::cvt_veracrypt_create_file_write(
                handle,
                bytes as *const u8,
                length,
            )
        })
    }
}

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_veracrypt_create_file_seal_start(
    handle: u64,
    length: u64,
    status: *mut AtomicI32,
) -> i32 {
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::veracrypt_create_file::cvt_veracrypt_create_file_seal(handle, length)
        })
    }
}

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_veracrypt_create_file_publish_start(
    handle: u64,
    length: u64,
    status: *mut AtomicI32,
) -> i32 {
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::veracrypt_create_file::cvt_veracrypt_create_file_publish(handle, length)
        })
    }
}

/// # Safety
/// All buffers must satisfy the synchronous ABI and remain valid and
/// disjoint from the aligned status cell until the final poll.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_vc_random_fill_start(
    output: *mut u8,
    output_len: usize,
    status: *mut AtomicI32,
) -> i32 {
    let output = output as usize;
    // SAFETY: the caller retains the status cell and all borrowed buffers until completion.
    unsafe {
        dispatch_background(status, move || {
            crate::cvt_vc_random_fill(output as *mut u8, output_len)
        })
    }
}
