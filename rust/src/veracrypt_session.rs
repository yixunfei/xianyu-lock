use std::slice;
use std::sync::{Arc, LazyLock, Mutex};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::kdf;
use crate::password_kdf::PasswordNormalization;
use crate::protected_secret;
use crate::random;
use crate::secure_memory::{MemoryProtection, SecureRegion};
use crate::xts::{NativeXtsContext, key_material_len_for_chain};

const MAX_SESSIONS: usize = 64;
const HEADER_BYTES: usize = 512;
const SALT_BYTES: usize = 64;
const ENCRYPTED_PAYLOAD_BYTES: usize = HEADER_BYTES - SALT_BYTES;
// VeraCrypt Crypto.h: independent of the physical sector size in the header.
const ENCRYPTION_DATA_UNIT_BYTES: usize = 512;
const HEADER_KEY_MATERIAL_BYTES: usize = 192;
const MASTER_KEY_DATA_OFFSET: usize = 192;
const MASTER_KEY_DATA_BYTES: usize = 256;
const KEY_AREA_CRC_OFFSET: usize = 8;
const HIDDEN_VOLUME_SIZE_OFFSET: usize = 28;
const VOLUME_SIZE_OFFSET: usize = 36;
const ENCRYPTED_AREA_START_OFFSET: usize = 44;
const ENCRYPTED_AREA_LENGTH_OFFSET: usize = 52;
const FLAGS_OFFSET: usize = 60;
const SECTOR_SIZE_OFFSET: usize = 64;
const HEADER_CRC_OFFSET: usize = 188;
const MAGIC: u32 = 0x5645_5241;
const HEADER_VERSION: u16 = 5;
const REQUIRED_PROGRAM_VERSION: u16 = 0x010b;
const MAX_PIM: u32 = 5000;
const MAX_ARGON2_MEMORY_KIB: u32 = 128 * 1024;
const MAX_ITERATION_OVERRIDE: u32 = 10_000_000;
const MAX_PASSPHRASE_BYTES: usize = 128;
const LEGACY_KEYFILE_POOL_BYTES: usize = 64;
const KEYFILE_POOL_BYTES: usize = 128;
pub(crate) const METADATA_BYTES: usize = 64;

static SESSIONS: LazyLock<Mutex<HandleTable<VeraCryptSession>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new(MAX_SESSIONS)));

#[derive(Clone, Copy)]
struct SessionMetadata {
    kdf_id: u8,
    chain_id: u8,
    key_protection: MemoryProtection,
    workspace_protection: MemoryProtection,
    iterations: u32,
    memory_kib: u32,
    header_version: u16,
    required_program_version: u16,
    sector_size: u32,
    flags: u32,
    hidden_volume_size: u64,
    volume_size: u64,
    encrypted_area_start: u64,
    encrypted_area_length: u64,
}

struct VeraCryptSession {
    cipher: Mutex<NativeXtsContext>,
}

pub(crate) struct OpenRequest {
    pub(crate) credential_handle: u64,
    pub(crate) keyfile_pool: *const u8,
    pub(crate) keyfile_pool_len: usize,
    pub(crate) header: *const u8,
    pub(crate) header_len: usize,
    pub(crate) pim: u32,
    pub(crate) kdf_mask: u32,
    pub(crate) chain_mask: u32,
    pub(crate) iteration_override: u32,
    pub(crate) argon2_memory_kib_override: u32,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_metadata: *mut u8,
    pub(crate) output_metadata_len: usize,
}

pub(crate) struct CreateRequest {
    pub(crate) credential_handle: u64,
    pub(crate) keyfile_pool: *const u8,
    pub(crate) keyfile_pool_len: usize,
    pub(crate) pim: u32,
    pub(crate) kdf_id: u32,
    pub(crate) chain_id: u32,
    pub(crate) iteration_override: u32,
    pub(crate) argon2_memory_kib_override: u32,
    pub(crate) hidden_volume_size: u64,
    pub(crate) volume_size: u64,
    pub(crate) encrypted_area_start: u64,
    pub(crate) encrypted_area_length: u64,
    pub(crate) sector_size: u32,
    pub(crate) output_primary_header: *mut u8,
    pub(crate) output_primary_header_len: usize,
    pub(crate) output_backup_header: *mut u8,
    pub(crate) output_backup_header_len: usize,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_metadata: *mut u8,
    pub(crate) output_metadata_len: usize,
}

#[derive(Clone, Copy)]
struct KdfParameters {
    iterations: u32,
    memory_kib: u32,
}

pub(crate) fn open(request: OpenRequest) -> NativeResult {
    validate_cost_overrides(
        request.iteration_override,
        request.argon2_memory_kib_override,
    )?;
    validate_common_outputs(
        request.output_handle,
        request.output_metadata,
        request.output_metadata_len,
    )?;
    if request.header.is_null()
        || request.header_len != HEADER_BYTES
        || request.kdf_mask == 0
        || request.chain_mask == 0
    {
        return Err(NativeError::InvalidParameter);
    }
    let keyfile_pool = keyfile_pool(request.keyfile_pool, request.keyfile_pool_len)?;
    require_unlock_material(request.credential_handle, keyfile_pool)?;
    // SAFETY: the pointer and exact fixed length were validated above.
    let header = unsafe { slice::from_raw_parts(request.header, HEADER_BYTES) };
    let salt = &header[..SALT_BYTES];
    let encrypted_payload = &header[SALT_BYTES..];
    let normalizations = credential_normalizations(request.credential_handle)?;

    let mut resource_limited = false;
    for kdf_id in 0_u32..=5 {
        if request.kdf_mask & (1_u32 << kdf_id) == 0 {
            continue;
        }
        let Some(parameters) = kdf_parameters(
            kdf_id,
            request.pim,
            request.iteration_override,
            if kdf_id == 5 {
                request.argon2_memory_kib_override
            } else {
                0
            },
        )?
        else {
            resource_limited = true;
            continue;
        };
        for normalization in normalizations.iter().copied() {
            let (header_key, workspace_protection) = derive_header_key(
                request.credential_handle,
                keyfile_pool,
                salt,
                kdf_id,
                parameters,
                normalization,
            )?;
            for chain_id in 0_u32..=14 {
                if request.chain_mask & (1_u32 << chain_id) == 0 {
                    continue;
                }
                let key_len = key_material_len_for_chain(chain_id)?;
                let mut header_cipher = header_key.with_bytes(|key| {
                    NativeXtsContext::from_bytes(
                        &key[..key_len],
                        chain_id,
                        ENCRYPTED_PAYLOAD_BYTES,
                        1,
                    )
                })?;
                let mut payload = SecureRegion::allocate(ENCRYPTED_PAYLOAD_BYTES)?;
                payload.replace(encrypted_payload)?;
                payload.with_bytes_mut(|bytes| {
                    header_cipher.crypt(bytes.as_mut_ptr(), bytes.len(), 0, false)
                })?;
                let decoded = payload.with_bytes(decode_payload);
                let Some(mut metadata) = decoded else {
                    continue;
                };
                metadata.kdf_id = kdf_id as u8;
                metadata.chain_id = chain_id as u8;
                metadata.iterations = parameters.iterations;
                metadata.memory_kib = parameters.memory_kib;
                metadata.workspace_protection = workspace_protection;
                let data_cipher = payload.with_bytes(|bytes| {
                    NativeXtsContext::from_bytes(
                        &bytes[MASTER_KEY_DATA_OFFSET..MASTER_KEY_DATA_OFFSET + key_len],
                        chain_id,
                        ENCRYPTION_DATA_UNIT_BYTES,
                        default_parallelism(),
                    )
                })?;
                metadata.key_protection = data_cipher.protection();
                return insert_session(data_cipher, metadata, &request);
            }
        }
    }
    Err(if resource_limited {
        NativeError::CapacityExceeded
    } else {
        NativeError::AuthenticationFailed
    })
}

pub(crate) fn create(request: CreateRequest) -> NativeResult {
    validate_cost_overrides(
        request.iteration_override,
        request.argon2_memory_kib_override,
    )?;
    validate_common_outputs(
        request.output_handle,
        request.output_metadata,
        request.output_metadata_len,
    )?;
    if request.output_primary_header.is_null()
        || request.output_backup_header.is_null()
        || request.output_primary_header_len != HEADER_BYTES
        || request.output_backup_header_len != HEADER_BYTES
        || request.credential_handle == 0
        || request.kdf_id > 5
        || request.chain_id > 14
        || request.sector_size < 16
        || !request.sector_size.is_multiple_of(16)
        || request.volume_size == 0
        || request.encrypted_area_length == 0
    {
        return Err(NativeError::InvalidParameter);
    }
    let keyfile_pool = keyfile_pool(request.keyfile_pool, request.keyfile_pool_len)?;
    let parameters = kdf_parameters(
        request.kdf_id,
        request.pim,
        request.iteration_override,
        request.argon2_memory_kib_override,
    )?
    .ok_or(NativeError::CapacityExceeded)?;
    let key_len = key_material_len_for_chain(request.chain_id)?;
    let mut master_key_data = SecureRegion::allocate(MASTER_KEY_DATA_BYTES)?;
    master_key_data.with_initialized_mut(MASTER_KEY_DATA_BYTES, random::fill_slice)?;
    let data_cipher = master_key_data.with_bytes(|bytes| {
        NativeXtsContext::from_bytes(
            &bytes[..key_len],
            request.chain_id,
            ENCRYPTION_DATA_UNIT_BYTES,
            default_parallelism(),
        )
    })?;
    let key_protection = data_cipher.protection();
    // SAFETY: both caller output regions were validated to exactly 512 bytes.
    let primary = unsafe {
        slice::from_raw_parts_mut(
            request.output_primary_header,
            request.output_primary_header_len,
        )
    };
    // SAFETY: the backup output is distinct caller-owned storage of the validated size.
    let backup = unsafe {
        slice::from_raw_parts_mut(
            request.output_backup_header,
            request.output_backup_header_len,
        )
    };
    let primary_workspace = build_encrypted_header(
        &request,
        keyfile_pool,
        parameters,
        &master_key_data,
        primary,
    )?;
    let backup_workspace =
        build_encrypted_header(&request, keyfile_pool, parameters, &master_key_data, backup)?;
    let metadata = SessionMetadata {
        kdf_id: request.kdf_id as u8,
        chain_id: request.chain_id as u8,
        key_protection,
        workspace_protection: weaker_protection(primary_workspace, backup_workspace),
        iterations: parameters.iterations,
        memory_kib: parameters.memory_kib,
        header_version: HEADER_VERSION,
        required_program_version: REQUIRED_PROGRAM_VERSION,
        sector_size: request.sector_size,
        flags: 0,
        hidden_volume_size: request.hidden_volume_size,
        volume_size: request.volume_size,
        encrypted_area_start: request.encrypted_area_start,
        encrypted_area_length: request.encrypted_area_length,
    };
    insert_created_session(data_cipher, metadata, &request)
}

pub(crate) fn crypt(
    handle: u64,
    data: *mut u8,
    data_len: usize,
    data_unit_start: u64,
    encrypt: bool,
) -> NativeResult {
    if data.is_null() || data_len == 0 {
        return Err(NativeError::InvalidLength);
    }
    let session = SESSIONS
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)?;
    session
        .cipher
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .crypt(data, data_len, data_unit_start, encrypt)
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    SESSIONS
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn build_encrypted_header(
    request: &CreateRequest,
    keyfile_pool: Option<&[u8]>,
    parameters: KdfParameters,
    master_key_data: &SecureRegion,
    output: &mut [u8],
) -> NativeResult<MemoryProtection> {
    let mut salt = [0_u8; SALT_BYTES];
    random::fill_slice(&mut salt)?;
    let mut payload = SecureRegion::allocate(ENCRYPTED_PAYLOAD_BYTES)?;
    payload.with_initialized_mut(ENCRYPTED_PAYLOAD_BYTES, |bytes| {
        bytes.fill(0);
        write_be_u32(bytes, 0, MAGIC);
        write_be_u16(bytes, 4, HEADER_VERSION);
        write_be_u16(bytes, 6, REQUIRED_PROGRAM_VERSION);
        write_be_u64(bytes, HIDDEN_VOLUME_SIZE_OFFSET, request.hidden_volume_size);
        write_be_u64(bytes, VOLUME_SIZE_OFFSET, request.volume_size);
        write_be_u64(
            bytes,
            ENCRYPTED_AREA_START_OFFSET,
            request.encrypted_area_start,
        );
        write_be_u64(
            bytes,
            ENCRYPTED_AREA_LENGTH_OFFSET,
            request.encrypted_area_length,
        );
        write_be_u32(bytes, SECTOR_SIZE_OFFSET, request.sector_size);
        master_key_data.with_bytes(|master| {
            bytes[MASTER_KEY_DATA_OFFSET..MASTER_KEY_DATA_OFFSET + MASTER_KEY_DATA_BYTES]
                .copy_from_slice(master);
        });
        let key_crc =
            crc32(&bytes[MASTER_KEY_DATA_OFFSET..MASTER_KEY_DATA_OFFSET + MASTER_KEY_DATA_BYTES]);
        write_be_u32(bytes, KEY_AREA_CRC_OFFSET, key_crc);
        let header_crc = crc32(&bytes[..HEADER_CRC_OFFSET]);
        write_be_u32(bytes, HEADER_CRC_OFFSET, header_crc);
        Ok(())
    })?;
    let (header_key, workspace_protection) = derive_header_key(
        request.credential_handle,
        keyfile_pool,
        &salt,
        request.kdf_id,
        parameters,
        PasswordNormalization::Raw,
    )?;
    let key_len = key_material_len_for_chain(request.chain_id)?;
    let mut header_cipher = header_key.with_bytes(|key| {
        NativeXtsContext::from_bytes(
            &key[..key_len],
            request.chain_id,
            ENCRYPTED_PAYLOAD_BYTES,
            1,
        )
    })?;
    payload
        .with_bytes_mut(|bytes| header_cipher.crypt(bytes.as_mut_ptr(), bytes.len(), 0, true))?;
    output[..SALT_BYTES].copy_from_slice(&salt);
    payload.with_bytes(|bytes| output[SALT_BYTES..].copy_from_slice(bytes));
    salt.fill(0);
    Ok(workspace_protection)
}

fn derive_header_key(
    credential_handle: u64,
    keyfile_pool: Option<&[u8]>,
    salt: &[u8],
    kdf_id: u32,
    parameters: KdfParameters,
    normalization: PasswordNormalization,
) -> NativeResult<(SecureRegion, MemoryProtection)> {
    let mut header_key = SecureRegion::allocate(HEADER_KEY_MATERIAL_BYTES)?;
    let workspace_protection = with_password_material(
        credential_handle,
        keyfile_pool,
        |password| {
            kdf::derive_secure(
                password,
                salt,
                kdf_id,
                parameters.iterations,
                parameters.memory_kib,
                HEADER_KEY_MATERIAL_BYTES,
                &mut header_key,
            )
        },
        normalization,
    )?;
    Ok((header_key, workspace_protection))
}

fn with_password_material<T>(
    credential_handle: u64,
    keyfile_pool: Option<&[u8]>,
    operation: impl FnOnce(&[u8]) -> NativeResult<T>,
    normalization: PasswordNormalization,
) -> NativeResult<T> {
    if credential_handle == 0 {
        return with_keyfile_pool(&[], keyfile_pool, operation);
    }
    protected_secret::with_credential_bytes(credential_handle, |credential| {
        if credential.len() > MAX_PASSPHRASE_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let normalized = crate::password_kdf::normalize_password(credential, normalization)?;
        if normalized.len() > MAX_PASSPHRASE_BYTES {
            return Err(NativeError::InvalidLength);
        }
        with_keyfile_pool(&normalized, keyfile_pool, operation)
    })
}

fn credential_normalizations(credential_handle: u64) -> NativeResult<Vec<PasswordNormalization>> {
    if credential_handle == 0 {
        return Ok(vec![PasswordNormalization::Raw]);
    }
    protected_secret::with_credential_bytes(credential_handle, |credential| {
        if credential.len() > MAX_PASSPHRASE_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let normalized =
            crate::password_kdf::normalize_password(credential, PasswordNormalization::Nfc)?;
        let mut candidates = Vec::with_capacity(2);
        // NFC may expand an otherwise valid 128-byte raw password. Skip only
        // that unsupported candidate instead of preventing the raw fallback.
        if normalized.len() <= MAX_PASSPHRASE_BYTES {
            candidates.push(PasswordNormalization::Nfc);
        }
        if normalized.as_slice() != credential {
            candidates.push(PasswordNormalization::Raw);
        }
        Ok(candidates)
    })
}

fn with_keyfile_pool<T>(
    credential: &[u8],
    keyfile_pool: Option<&[u8]>,
    operation: impl FnOnce(&[u8]) -> NativeResult<T>,
) -> NativeResult<T> {
    let Some(pool) = keyfile_pool else {
        return operation(credential);
    };
    let output_len = credential.len().max(pool.len());
    let mut combined = SecureRegion::allocate(output_len)?;
    combined.with_initialized_mut(output_len, |bytes| {
        bytes.fill(0);
        bytes[..credential.len()].copy_from_slice(credential);
        for (target, source) in bytes.iter_mut().zip(pool.iter()) {
            *target = target.wrapping_add(*source);
        }
        Ok(())
    })?;
    combined.with_bytes(operation)
}

fn decode_payload(payload: &[u8]) -> Option<SessionMetadata> {
    if payload.len() != ENCRYPTED_PAYLOAD_BYTES
        || read_be_u32(payload, 0) != MAGIC
        || read_be_u16(payload, 4) > HEADER_VERSION
        || read_be_u32(payload, HEADER_CRC_OFFSET) != crc32(&payload[..HEADER_CRC_OFFSET])
        || read_be_u32(payload, KEY_AREA_CRC_OFFSET)
            != crc32(
                &payload[MASTER_KEY_DATA_OFFSET..MASTER_KEY_DATA_OFFSET + MASTER_KEY_DATA_BYTES],
            )
    {
        return None;
    }
    let sector_size = read_be_u32(payload, SECTOR_SIZE_OFFSET);
    if sector_size < 16 || !sector_size.is_multiple_of(16) {
        return None;
    }
    Some(SessionMetadata {
        kdf_id: 0,
        chain_id: 0,
        key_protection: MemoryProtection::Locked,
        workspace_protection: MemoryProtection::Locked,
        iterations: 0,
        memory_kib: 0,
        header_version: read_be_u16(payload, 4),
        required_program_version: read_be_u16(payload, 6),
        sector_size,
        flags: read_be_u32(payload, FLAGS_OFFSET),
        hidden_volume_size: read_be_u64(payload, HIDDEN_VOLUME_SIZE_OFFSET),
        volume_size: read_be_u64(payload, VOLUME_SIZE_OFFSET),
        encrypted_area_start: read_be_u64(payload, ENCRYPTED_AREA_START_OFFSET),
        encrypted_area_length: read_be_u64(payload, ENCRYPTED_AREA_LENGTH_OFFSET),
    })
}

fn validate_cost_overrides(iterations: u32, memory: u32) -> NativeResult {
    if !cfg!(test) && (iterations != 0 || memory != 0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn kdf_parameters(
    kdf_id: u32,
    pim: u32,
    iteration_override: u32,
    argon2_memory_kib_override: u32,
) -> NativeResult<Option<KdfParameters>> {
    // Production native ABI must enforce the same cost floor as Dart.
    validate_cost_overrides(iteration_override, argon2_memory_kib_override)?;
    if pim > MAX_PIM {
        return Err(NativeError::CapacityExceeded);
    }
    if kdf_id > 5 || iteration_override > MAX_ITERATION_OVERRIDE {
        return Err(NativeError::InvalidParameter);
    }
    if kdf_id != 5 {
        if argon2_memory_kib_override != 0 {
            return Err(NativeError::InvalidParameter);
        }
        return Ok(Some(KdfParameters {
            iterations: if iteration_override != 0 {
                iteration_override
            } else if pim == 0 {
                500_000
            } else {
                15_000_u32
                    .checked_add(pim.checked_mul(1_000).ok_or(NativeError::InvalidLength)?)
                    .ok_or(NativeError::InvalidLength)?
            },
            memory_kib: 0,
        }));
    }
    let normalized_pim = if pim == 0 { 12 } else { pim };
    let default_memory_mib = 64_u32
        .checked_add(
            normalized_pim
                .saturating_sub(1)
                .checked_mul(32)
                .ok_or(NativeError::InvalidLength)?,
        )
        .ok_or(NativeError::InvalidLength)?
        .clamp(64, 1024);
    let memory_kib = if argon2_memory_kib_override != 0 {
        argon2_memory_kib_override
    } else {
        default_memory_mib
            .checked_mul(1024)
            .ok_or(NativeError::InvalidLength)?
    };
    if memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Ok(None);
    }
    let iterations = if iteration_override != 0 {
        iteration_override
    } else if normalized_pim <= 31 {
        3 + normalized_pim.saturating_sub(1) / 3
    } else {
        13 + normalized_pim - 31
    };
    Ok(Some(KdfParameters {
        iterations,
        memory_kib,
    }))
}

fn keyfile_pool<'a>(pointer: *const u8, length: usize) -> NativeResult<Option<&'a [u8]>> {
    if length == 0 {
        return Ok(None);
    }
    if pointer.is_null() || (length != LEGACY_KEYFILE_POOL_BYTES && length != KEYFILE_POOL_BYTES) {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller retains the validated fixed-size pool for the call.
    Ok(Some(unsafe { slice::from_raw_parts(pointer, length) }))
}

fn require_unlock_material(credential_handle: u64, keyfile_pool: Option<&[u8]>) -> NativeResult {
    if credential_handle == 0 && keyfile_pool.is_none() {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn validate_common_outputs(
    output_handle: *mut u64,
    output_metadata: *mut u8,
    output_metadata_len: usize,
) -> NativeResult {
    if output_handle.is_null() || output_metadata.is_null() || output_metadata_len != METADATA_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn insert_session(
    cipher: NativeXtsContext,
    metadata: SessionMetadata,
    request: &OpenRequest,
) -> NativeResult {
    let handle = SESSIONS
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(VeraCryptSession {
            cipher: Mutex::new(cipher),
        }))?;
    write_outputs(
        handle,
        metadata,
        request.output_handle,
        request.output_metadata,
    )
}

fn insert_created_session(
    cipher: NativeXtsContext,
    metadata: SessionMetadata,
    request: &CreateRequest,
) -> NativeResult {
    let handle = SESSIONS
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(VeraCryptSession {
            cipher: Mutex::new(cipher),
        }))?;
    write_outputs(
        handle,
        metadata,
        request.output_handle,
        request.output_metadata,
    )
}

fn write_outputs(
    handle: u64,
    metadata: SessionMetadata,
    output_handle: *mut u64,
    output_metadata: *mut u8,
) -> NativeResult {
    let mut encoded = [0_u8; METADATA_BYTES];
    encoded[0] = 1;
    encoded[1] = metadata.kdf_id;
    encoded[2] = metadata.chain_id;
    encoded[3] = metadata.key_protection.code();
    encoded[4] = metadata.workspace_protection.code();
    write_be_u32(&mut encoded, 8, metadata.iterations);
    write_be_u32(&mut encoded, 12, metadata.memory_kib);
    write_be_u16(&mut encoded, 16, metadata.header_version);
    write_be_u16(&mut encoded, 18, metadata.required_program_version);
    write_be_u32(&mut encoded, 20, metadata.sector_size);
    write_be_u32(&mut encoded, 24, metadata.flags);
    write_be_u64(&mut encoded, 28, metadata.hidden_volume_size);
    write_be_u64(&mut encoded, 36, metadata.volume_size);
    write_be_u64(&mut encoded, 44, metadata.encrypted_area_start);
    write_be_u64(&mut encoded, 52, metadata.encrypted_area_length);
    // SAFETY: output pointers were validated before any expensive work.
    unsafe {
        output_handle.write(handle);
        slice::from_raw_parts_mut(output_metadata, METADATA_BYTES).copy_from_slice(&encoded);
    }
    Ok(())
}

fn weaker_protection(first: MemoryProtection, second: MemoryProtection) -> MemoryProtection {
    if first == MemoryProtection::Locked && second == MemoryProtection::Locked {
        MemoryProtection::Locked
    } else {
        MemoryProtection::UnlockedWithSessionConsent
    }
}

fn default_parallelism() -> u32 {
    std::thread::available_parallelism()
        .map(|value| value.get().min(4) as u32)
        .unwrap_or(1)
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xffff_ffff
}

fn read_be_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_be_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn write_be_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn write_be_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn write_be_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veracrypt_normalization_candidates_preserve_legal_raw_passwords() {
        crate::secure_memory::set_unlocked_session_consent(true);
        for (password, expected) in [
            ("a".repeat(128), vec![PasswordNormalization::Nfc]),
            (
                "e\u{301}".to_owned(),
                vec![PasswordNormalization::Nfc, PasswordNormalization::Raw],
            ),
            ("\u{0344}".repeat(64), vec![PasswordNormalization::Raw]),
        ] {
            let handle = create_test_credential(&password);
            let actual = credential_normalizations(handle);
            protected_secret::destroy(handle).unwrap();
            assert_eq!(actual.unwrap(), expected);
        }
        crate::secure_memory::set_unlocked_session_consent(false);
    }

    #[test]
    fn veracrypt_default_cost_vectors_and_resource_boundaries() {
        for id in 0..5 {
            assert_eq!(
                kdf_parameters(id, 0, 0, 0).unwrap().unwrap().iterations,
                500_000
            );
            assert_eq!(
                kdf_parameters(id, 1, 0, 0).unwrap().unwrap().iterations,
                16_000
            );
            assert_eq!(
                kdf_parameters(id, 5000, 0, 0).unwrap().unwrap().iterations,
                5_015_000
            );
            assert!(matches!(
                kdf_parameters(id, 5001, 0, 0),
                Err(NativeError::CapacityExceeded)
            ));
        }
        for (pim, memory) in [(1, 65536), (2, 98304), (3, 131072)] {
            let params = kdf_parameters(5, pim, 0, 0).unwrap().unwrap();
            assert_eq!(params.memory_kib, memory);
            assert_eq!(params.iterations, 3);
        }
        // Official default PIM maps to 416 MiB, beyond this app's 128 MiB cap.
        for pim in [0, 4, 12, 31, 32, 5000] {
            assert!(kdf_parameters(5, pim, 0, 0).unwrap().is_none());
        }
    }

    #[test]
    fn native_volume_session_creates_opens_and_crypts_without_exporting_keys() {
        crate::secure_memory::set_unlocked_session_consent(true);
        let password = "native-veracrypt-session";
        let utf16: Vec<u16> = password.encode_utf16().collect();
        let mut credential = 0_u64;
        let mut credential_protection = 0_u8;
        protected_secret::create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            password.len(),
            &mut credential,
            &mut credential_protection,
        )
        .unwrap();
        let mut primary = [0_u8; HEADER_BYTES];
        let mut backup = [0_u8; HEADER_BYTES];
        let mut created_handle = 0_u64;
        let mut created_metadata = [0_u8; METADATA_BYTES];
        create(CreateRequest {
            credential_handle: credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            pim: 0,
            kdf_id: 0,
            chain_id: 0,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            hidden_volume_size: 0,
            volume_size: 4096,
            encrypted_area_start: 131_072,
            encrypted_area_length: 4096,
            sector_size: 512,
            output_primary_header: primary.as_mut_ptr(),
            output_primary_header_len: primary.len(),
            output_backup_header: backup.as_mut_ptr(),
            output_backup_header_len: backup.len(),
            output_handle: &mut created_handle,
            output_metadata: created_metadata.as_mut_ptr(),
            output_metadata_len: created_metadata.len(),
        })
        .unwrap();
        assert_ne!(primary, backup);
        assert!(
            !primary
                .windows(password.len())
                .any(|window| window == password.as_bytes())
        );

        let mut opened_handle = 0_u64;
        let mut opened_metadata = [0_u8; METADATA_BYTES];
        open(OpenRequest {
            credential_handle: credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            header: primary.as_ptr(),
            header_len: primary.len(),
            pim: 0,
            kdf_mask: 1,
            chain_mask: 1,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            output_handle: &mut opened_handle,
            output_metadata: opened_metadata.as_mut_ptr(),
            output_metadata_len: opened_metadata.len(),
        })
        .unwrap();
        assert_eq!(created_metadata, opened_metadata);

        let mut data = [0x5a_u8; 1024];
        let original = data;
        crypt(created_handle, data.as_mut_ptr(), data.len(), 256, true).unwrap();
        assert_ne!(data, original);
        crypt(opened_handle, data.as_mut_ptr(), data.len(), 256, false).unwrap();
        assert_eq!(data, original);

        destroy(created_handle).unwrap();
        destroy(opened_handle).unwrap();
        protected_secret::destroy(credential).unwrap();
        crate::secure_memory::set_unlocked_session_consent(false);
    }

    #[test]
    fn wrong_credential_cannot_open_an_encrypted_header() {
        crate::secure_memory::set_unlocked_session_consent(true);
        let first = create_test_credential("correct-veracrypt-password");
        let wrong = create_test_credential("wrong-veracrypt-password");
        let mut primary = [0_u8; HEADER_BYTES];
        let mut backup = [0_u8; HEADER_BYTES];
        let mut handle = 0_u64;
        let mut metadata = [0_u8; METADATA_BYTES];
        create(CreateRequest {
            credential_handle: first,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            pim: 0,
            kdf_id: 0,
            chain_id: 0,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            hidden_volume_size: 0,
            volume_size: 4096,
            encrypted_area_start: 131_072,
            encrypted_area_length: 4096,
            sector_size: 512,
            output_primary_header: primary.as_mut_ptr(),
            output_primary_header_len: primary.len(),
            output_backup_header: backup.as_mut_ptr(),
            output_backup_header_len: backup.len(),
            output_handle: &mut handle,
            output_metadata: metadata.as_mut_ptr(),
            output_metadata_len: metadata.len(),
        })
        .unwrap();
        let result = open(OpenRequest {
            credential_handle: wrong,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            header: primary.as_ptr(),
            header_len: primary.len(),
            pim: 0,
            kdf_mask: 1,
            chain_mask: 1,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            output_handle: &mut 0_u64,
            output_metadata: metadata.as_mut_ptr(),
            output_metadata_len: metadata.len(),
        });
        assert_eq!(result, Err(NativeError::AuthenticationFailed));
        destroy(handle).unwrap();
        protected_secret::destroy(first).unwrap();
        protected_secret::destroy(wrong).unwrap();
        crate::secure_memory::set_unlocked_session_consent(false);
    }

    #[test]
    fn argon2_override_is_scoped_to_argon2_in_a_mixed_kdf_scan() {
        crate::secure_memory::set_unlocked_session_consent(true);
        let credential = create_test_credential("argon2-veracrypt-password");
        let mut primary = [0_u8; HEADER_BYTES];
        let mut backup = [0_u8; HEADER_BYTES];
        let mut created_handle = 0_u64;
        let mut created_metadata = [0_u8; METADATA_BYTES];
        create(CreateRequest {
            credential_handle: credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            pim: 1,
            kdf_id: 5,
            chain_id: 0,
            iteration_override: 1,
            argon2_memory_kib_override: 32,
            hidden_volume_size: 0,
            volume_size: 4096,
            encrypted_area_start: 131_072,
            encrypted_area_length: 4096,
            sector_size: 512,
            output_primary_header: primary.as_mut_ptr(),
            output_primary_header_len: primary.len(),
            output_backup_header: backup.as_mut_ptr(),
            output_backup_header_len: backup.len(),
            output_handle: &mut created_handle,
            output_metadata: created_metadata.as_mut_ptr(),
            output_metadata_len: created_metadata.len(),
        })
        .unwrap();

        let mut opened_handle = 0_u64;
        let mut opened_metadata = [0_u8; METADATA_BYTES];
        open(OpenRequest {
            credential_handle: credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            header: primary.as_ptr(),
            header_len: primary.len(),
            pim: 1,
            kdf_mask: 0x3f,
            chain_mask: 1,
            iteration_override: 1,
            argon2_memory_kib_override: 32,
            output_handle: &mut opened_handle,
            output_metadata: opened_metadata.as_mut_ptr(),
            output_metadata_len: opened_metadata.len(),
        })
        .unwrap();

        assert_eq!(created_metadata, opened_metadata);
        destroy(created_handle).unwrap();
        destroy(opened_handle).unwrap();
        protected_secret::destroy(credential).unwrap();
        crate::secure_memory::set_unlocked_session_consent(false);
    }

    #[test]
    fn veracrypt_creation_preserves_raw_password_bytes() {
        crate::secure_memory::set_unlocked_session_consent(true);
        let created_credential = create_test_credential("e\u{301}");
        let unlock_credential = create_test_credential("é");
        let mut primary = [0_u8; HEADER_BYTES];
        let mut backup = [0_u8; HEADER_BYTES];
        let mut created_handle = 0_u64;
        let mut created_metadata = [0_u8; METADATA_BYTES];
        create(CreateRequest {
            credential_handle: created_credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            pim: 0,
            kdf_id: 0,
            chain_id: 0,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            hidden_volume_size: 0,
            volume_size: 4096,
            encrypted_area_start: 131_072,
            encrypted_area_length: 4096,
            sector_size: 512,
            output_primary_header: primary.as_mut_ptr(),
            output_primary_header_len: primary.len(),
            output_backup_header: backup.as_mut_ptr(),
            output_backup_header_len: backup.len(),
            output_handle: &mut created_handle,
            output_metadata: created_metadata.as_mut_ptr(),
            output_metadata_len: created_metadata.len(),
        })
        .unwrap();

        let mut opened_handle = 0_u64;
        let mut opened_metadata = [0_u8; METADATA_BYTES];
        let rejected = open(OpenRequest {
            credential_handle: unlock_credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            header: primary.as_ptr(),
            header_len: primary.len(),
            pim: 0,
            kdf_mask: 1,
            chain_mask: 1,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            output_handle: &mut opened_handle,
            output_metadata: opened_metadata.as_mut_ptr(),
            output_metadata_len: opened_metadata.len(),
        });
        assert_eq!(rejected, Err(NativeError::AuthenticationFailed));
        open(OpenRequest {
            credential_handle: created_credential,
            keyfile_pool: std::ptr::null(),
            keyfile_pool_len: 0,
            header: primary.as_ptr(),
            header_len: primary.len(),
            pim: 0,
            kdf_mask: 1,
            chain_mask: 1,
            iteration_override: 2,
            argon2_memory_kib_override: 0,
            output_handle: &mut opened_handle,
            output_metadata: opened_metadata.as_mut_ptr(),
            output_metadata_len: opened_metadata.len(),
        })
        .unwrap();
        assert_eq!(created_metadata, opened_metadata);

        destroy(created_handle).unwrap();
        destroy(opened_handle).unwrap();
        protected_secret::destroy(created_credential).unwrap();
        protected_secret::destroy(unlock_credential).unwrap();
        crate::secure_memory::set_unlocked_session_consent(false);
    }

    fn create_test_credential(value: &str) -> u64 {
        let utf16: Vec<u16> = value.encode_utf16().collect();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        protected_secret::create_credential_utf16(
            utf16.as_ptr(),
            utf16.len(),
            value.len(),
            &mut handle,
            &mut protection,
        )
        .unwrap();
        handle
    }
}
