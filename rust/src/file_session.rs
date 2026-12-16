use std::slice;
use std::sync::{Arc, Mutex, OnceLock};

use hkdf::Hkdf;
use hmac::{Mac, SimpleHmac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aead::{self, AeadAlgorithm, TAG_BYTES};
use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::secure_memory::SecureRegion;

const FORMAT_VERSION: u8 = 1;
const FILE_SALT_BYTES: usize = 32;
const NONCE_SEED_BYTES: usize = 32;
const NONCE_KEY_BYTES: usize = 32;
const MAX_PAYLOAD_KEY_MATERIAL_BYTES: usize = 512;
const MAX_ALGORITHM_ID_BYTES: usize = 64;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_STAGES: usize = 8;
const MAX_CHUNK_BYTES: usize = 256 * 1024;
const MAX_TRANSCRIPT_UPDATE_BYTES: usize = 1024 * 1024;
const MAX_SESSIONS: usize = 1024;
const HKDF_LABEL: &[u8] = b"CVFILE01/HKDF-SHA256/";
const NONCE_DOMAIN: &[u8] = b"cipher-vault-file-payload-nonce-v1";
const RECORD_DOMAIN: &[u8] = b"cipher-vault-file-payload-record-v1";

pub struct CreateRequest {
    pub payload_key_handle: u64,
    pub payload_key_material_bits: usize,
    pub file_salt: *const u8,
    pub file_salt_len: usize,
    pub algorithm_id: *const u8,
    pub algorithm_id_len: usize,
    pub stage_algorithm_ids: *const u32,
    pub stage_count: usize,
    pub nonce_seed: *const u8,
    pub nonce_seed_len: usize,
    pub header: *const u8,
    pub header_len: usize,
    pub output_handle: *mut u64,
}

pub struct ProcessRequest {
    pub handle: u64,
    pub encrypt: bool,
    pub chunk_index: u64,
    pub chunk_count: u64,
    pub expected_plain_len: usize,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_len: *mut usize,
}

struct FileCascadeSession {
    algorithm_id: Vec<u8>,
    stages: Vec<FileStage>,
    nonce_seed: [u8; NONCE_SEED_BYTES],
    header_digest: [u8; 32],
    transcript: Mutex<Option<SimpleHmac<Sha256>>>,
}

struct FileStage {
    algorithm: AeadAlgorithm,
    key: SecureRegion,
    nonce_key: SecureRegion,
}

impl FileCascadeSession {
    fn new(
        payload_key_material: &[u8],
        file_salt: &[u8],
        algorithm_id: &[u8],
        stage_algorithms: &[u32],
        nonce_seed: &[u8],
        header: &[u8],
    ) -> NativeResult<Self> {
        validate_session_inputs(
            payload_key_material,
            file_salt,
            algorithm_id,
            stage_algorithms,
            nonce_seed,
            header,
        )?;
        let algorithm_text =
            std::str::from_utf8(algorithm_id).map_err(|_| NativeError::InvalidParameter)?;
        let mut stages = Vec::with_capacity(stage_algorithms.len());
        for (index, id) in stage_algorithms.iter().copied().enumerate() {
            let algorithm = AeadAlgorithm::try_from(id)?;
            stages.push(derive_stage(
                payload_key_material,
                file_salt,
                algorithm_text,
                stage_algorithms.len(),
                index,
                algorithm,
            )?);
        }
        let mut seed = [0_u8; NONCE_SEED_BYTES];
        seed.copy_from_slice(nonce_seed);
        let transcript_key = derive_file_key(
            payload_key_material,
            file_salt,
            b"transcript-hmac-sha256-key",
            32,
        )?;
        let transcript = transcript_key
            .with_bytes(<SimpleHmac<Sha256> as Mac>::new_from_slice)
            .map_err(|_| NativeError::InvalidLength)?;
        Ok(Self {
            algorithm_id: algorithm_id.to_vec(),
            stages,
            nonce_seed: seed,
            header_digest: Sha256::digest(header).into(),
            transcript: Mutex::new(Some(transcript)),
        })
    }

    fn process(
        &self,
        encrypt: bool,
        chunk_index: u64,
        chunk_count: u64,
        expected_plain_len: usize,
        input: &[u8],
    ) -> NativeResult<Zeroizing<Vec<u8>>> {
        validate_chunk_shape(
            self.stages.len(),
            encrypt,
            chunk_index,
            chunk_count,
            expected_plain_len,
            input.len(),
        )?;
        if encrypt {
            self.encrypt_chunk(chunk_index, chunk_count, input)
        } else {
            self.decrypt_chunk(chunk_index, chunk_count, expected_plain_len, input)
        }
    }

    fn encrypt_chunk(
        &self,
        chunk_index: u64,
        chunk_count: u64,
        input: &[u8],
    ) -> NativeResult<Zeroizing<Vec<u8>>> {
        let mut active = Zeroizing::new(input.to_vec());
        for (stage_index, stage) in self.stages.iter().enumerate() {
            let nonce = self.nonce(stage, stage_index, chunk_index)?;
            let aad = self.aad(stage, stage_index, chunk_index, chunk_count, active.len())?;
            let next = stage.key.with_bytes(|key| {
                aead::process_slices(stage.algorithm, true, key, &nonce, &aad, &active)
            })?;
            active = Zeroizing::new(next);
        }
        Ok(active)
    }

    fn decrypt_chunk(
        &self,
        chunk_index: u64,
        chunk_count: u64,
        expected_plain_len: usize,
        input: &[u8],
    ) -> NativeResult<Zeroizing<Vec<u8>>> {
        let mut active = Zeroizing::new(input.to_vec());
        for stage_index in (0..self.stages.len()).rev() {
            let stage = &self.stages[stage_index];
            let stage_plain_len = expected_plain_len
                .checked_add(stage_index * TAG_BYTES)
                .ok_or(NativeError::InvalidLength)?;
            let nonce = self.nonce(stage, stage_index, chunk_index)?;
            let aad = self.aad(
                stage,
                stage_index,
                chunk_index,
                chunk_count,
                stage_plain_len,
            )?;
            let next = stage.key.with_bytes(|key| {
                aead::process_slices(stage.algorithm, false, key, &nonce, &aad, &active)
            })?;
            if next.len() != stage_plain_len {
                return Err(NativeError::CryptoFailure);
            }
            active = Zeroizing::new(next);
        }
        Ok(active)
    }

    fn nonce(
        &self,
        stage: &FileStage,
        stage_index: usize,
        chunk_index: u64,
    ) -> NativeResult<Zeroizing<Vec<u8>>> {
        let input = self.nonce_input(stage, stage_index, chunk_index)?;
        let digest = stage.nonce_key.with_bytes(|key| hmac_sha256(key, &input))?;
        Ok(Zeroizing::new(
            digest[..stage.algorithm.nonce_bytes()].to_vec(),
        ))
    }

    fn nonce_input(
        &self,
        stage: &FileStage,
        stage_index: usize,
        chunk_index: u64,
    ) -> NativeResult<Vec<u8>> {
        let stage_id = stage.algorithm.stage_id();
        let mut output = Vec::with_capacity(192);
        output.extend_from_slice(NONCE_DOMAIN);
        output.push(0);
        output.push(FORMAT_VERSION);
        output.extend_from_slice(&self.nonce_seed);
        append_len_and_bytes(&mut output, &self.algorithm_id)?;
        append_u32(&mut output, self.stages.len())?;
        append_u32(&mut output, stage_index)?;
        append_len_and_bytes(&mut output, stage_id)?;
        append_u32(&mut output, stage.algorithm.key_bytes() * 8)?;
        output.extend_from_slice(&chunk_index.to_be_bytes());
        Ok(output)
    }

    fn aad(
        &self,
        stage: &FileStage,
        stage_index: usize,
        chunk_index: u64,
        chunk_count: u64,
        input_len: usize,
    ) -> NativeResult<Vec<u8>> {
        let stage_id = stage.algorithm.stage_id();
        let mut output = Vec::with_capacity(192);
        output.extend_from_slice(RECORD_DOMAIN);
        output.push(0);
        output.push(FORMAT_VERSION);
        output.extend_from_slice(&self.header_digest);
        append_len_and_bytes(&mut output, &self.algorithm_id)?;
        append_u32(&mut output, self.stages.len())?;
        append_u32(&mut output, stage_index)?;
        append_len_and_bytes(&mut output, stage_id)?;
        append_u32(&mut output, stage.algorithm.key_bytes() * 8)?;
        output.extend_from_slice(&chunk_index.to_be_bytes());
        output.extend_from_slice(&chunk_count.to_be_bytes());
        append_u32(&mut output, input_len)?;
        append_u32(
            &mut output,
            input_len
                .checked_add(TAG_BYTES)
                .ok_or(NativeError::InvalidLength)?,
        )?;
        Ok(output)
    }

    fn update_transcript(&self, input: &[u8]) -> NativeResult {
        self.transcript
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .as_mut()
            .ok_or(NativeError::InvalidHandle)?
            .update(input);
        Ok(())
    }

    fn finalize_transcript(&self) -> NativeResult<Zeroizing<Vec<u8>>> {
        let mac = self
            .transcript
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .take()
            .ok_or(NativeError::InvalidHandle)?;
        Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
    }
}

pub fn create(request: CreateRequest) -> NativeResult {
    validate_create_request(&request)?;
    let session = crate::protected_secret::with_binary_key_bytes(
        request.payload_key_handle,
        |protected_material| {
            let expected_bytes = request
                .payload_key_material_bits
                .checked_add(7)
                .ok_or(NativeError::InvalidLength)?
                / 8;
            if protected_material.len() != expected_bytes {
                return Err(NativeError::InvalidLength);
            }
            let create = |material: &[u8]| {
                FileCascadeSession::new(
                    material,
                    input_slice(request.file_salt, request.file_salt_len),
                    input_slice(request.algorithm_id, request.algorithm_id_len),
                    u32_slice(request.stage_algorithm_ids, request.stage_count),
                    input_slice(request.nonce_seed, request.nonce_seed_len),
                    input_slice(request.header, request.header_len),
                )
            };
            let unused_bits = expected_bytes * 8 - request.payload_key_material_bits;
            if unused_bits == 0 {
                return create(protected_material);
            }
            let mut masked = SecureRegion::allocate(expected_bytes)?;
            masked.with_initialized_mut(expected_bytes, |material| {
                material.copy_from_slice(protected_material);
                *material.last_mut().ok_or(NativeError::InvalidLength)? &= 0xff_u8 << unused_bits;
                create(material)
            })
        },
    )?;
    let handle = insert_session(Arc::new(session))?;
    // SAFETY: validation established a writable output handle pointer.
    unsafe { request.output_handle.write(handle) };
    Ok(())
}

pub fn process(request: ProcessRequest) -> NativeResult {
    let session = get_session(request.handle)?;
    let required_output = required_output_len(
        session.stages.len(),
        request.encrypt,
        request.expected_plain_len,
    )?;
    validate_process_request(&request, required_output)?;
    let result = session.process(
        request.encrypt,
        request.chunk_index,
        request.chunk_count,
        request.expected_plain_len,
        input_slice(request.input, request.input_len),
    )?;
    if result.len() != required_output {
        return Err(NativeError::CryptoFailure);
    }
    // SAFETY: validation established a writable output region and length pointer.
    unsafe {
        slice::from_raw_parts_mut(request.output, required_output).copy_from_slice(&result);
        request.output_len.write(required_output);
    }
    Ok(())
}

pub fn destroy(handle: u64) -> NativeResult {
    session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

pub fn update_transcript(handle: u64, input: *const u8, input_len: usize) -> NativeResult {
    if input_len > MAX_TRANSCRIPT_UPDATE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if input_len > 0 && input.is_null() {
        return Err(NativeError::NullPointer);
    }
    get_session(handle)?.update_transcript(input_slice(input, input_len))
}

pub fn finalize_transcript(handle: u64, output: *mut u8, output_len: usize) -> NativeResult {
    if output_len != 32 {
        return Err(NativeError::InvalidLength);
    }
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let digest = get_session(handle)?.finalize_transcript()?;
    // SAFETY: validation established an exact writable output region.
    unsafe { slice::from_raw_parts_mut(output, output_len) }.copy_from_slice(&digest);
    Ok(())
}

fn derive_stage(
    payload_key_material: &[u8],
    file_salt: &[u8],
    algorithm_id: &str,
    stage_count: usize,
    stage_index: usize,
    algorithm: AeadAlgorithm,
) -> NativeResult<FileStage> {
    let stage_text =
        std::str::from_utf8(algorithm.stage_id()).map_err(|_| NativeError::InvalidParameter)?;
    let key_purpose = format!(
        "payload-aead-key|{algorithm_id}|{stage_count}|{stage_index}|{stage_text}|{}",
        algorithm.key_bytes()
    );
    let nonce_purpose =
        format!("payload-nonce-key|{algorithm_id}|{stage_count}|{stage_index}|{stage_text}");
    Ok(FileStage {
        algorithm,
        key: derive_file_key(
            payload_key_material,
            file_salt,
            key_purpose.as_bytes(),
            algorithm.key_bytes(),
        )?,
        nonce_key: derive_file_key(
            payload_key_material,
            file_salt,
            nonce_purpose.as_bytes(),
            NONCE_KEY_BYTES,
        )?,
    })
}

fn derive_file_key(
    input_key_material: &[u8],
    file_salt: &[u8],
    purpose: &[u8],
    output_len: usize,
) -> NativeResult<SecureRegion> {
    let mut salt = Zeroizing::new(Vec::with_capacity(HKDF_LABEL.len() + 5 + file_salt.len()));
    salt.extend_from_slice(HKDF_LABEL);
    salt.extend_from_slice(b"salt");
    salt.push(0);
    salt.extend_from_slice(file_salt);
    let mut info = Zeroizing::new(Vec::with_capacity(HKDF_LABEL.len() + purpose.len()));
    info.extend_from_slice(HKDF_LABEL);
    info.extend_from_slice(purpose);
    let mut output = SecureRegion::allocate(output_len)?;
    output.with_initialized_mut(output_len, |bytes| {
        Hkdf::<Sha256>::new(Some(&salt), input_key_material)
            .expand(&info, bytes)
            .map_err(|_| NativeError::InvalidLength)
    })?;
    Ok(output)
}

fn hmac_sha256(key: &[u8], input: &[u8]) -> NativeResult<Zeroizing<Vec<u8>>> {
    let mut mac =
        <SimpleHmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    mac.update(input);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

fn validate_session_inputs(
    payload_key_material: &[u8],
    file_salt: &[u8],
    algorithm_id: &[u8],
    stage_algorithms: &[u32],
    nonce_seed: &[u8],
    header: &[u8],
) -> NativeResult {
    if payload_key_material.is_empty()
        || payload_key_material.len() > MAX_PAYLOAD_KEY_MATERIAL_BYTES
        || file_salt.len() != FILE_SALT_BYTES
        || algorithm_id.is_empty()
        || algorithm_id.len() > MAX_ALGORITHM_ID_BYTES
        || stage_algorithms.is_empty()
        || stage_algorithms.len() > MAX_STAGES
        || nonce_seed.len() != NONCE_SEED_BYTES
        || header.is_empty()
        || header.len() > MAX_HEADER_BYTES
        || !algorithm_id
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn validate_chunk_shape(
    stage_count: usize,
    encrypt: bool,
    chunk_index: u64,
    chunk_count: u64,
    expected_plain_len: usize,
    input_len: usize,
) -> NativeResult {
    let cipher_len = required_output_len(stage_count, true, expected_plain_len)?;
    if stage_count == 0
        || stage_count > MAX_STAGES
        || chunk_count == 0
        || chunk_count > u32::MAX.into()
        || chunk_index >= chunk_count
        || expected_plain_len > MAX_CHUNK_BYTES
        || (encrypt && input_len != expected_plain_len)
        || (!encrypt && input_len != cipher_len)
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn required_output_len(
    stage_count: usize,
    encrypt: bool,
    expected_plain_len: usize,
) -> NativeResult<usize> {
    if encrypt {
        expected_plain_len
            .checked_add(stage_count * TAG_BYTES)
            .ok_or(NativeError::InvalidLength)
    } else {
        Ok(expected_plain_len)
    }
}

fn validate_create_request(request: &CreateRequest) -> NativeResult {
    if request.payload_key_handle == 0
        || request.payload_key_material_bits < 128
        || request.payload_key_material_bits > MAX_PAYLOAD_KEY_MATERIAL_BYTES * 8
        || request.file_salt_len != FILE_SALT_BYTES
        || request.algorithm_id_len == 0
        || request.algorithm_id_len > MAX_ALGORITHM_ID_BYTES
        || request.stage_count == 0
        || request.stage_count > MAX_STAGES
        || request.nonce_seed_len != NONCE_SEED_BYTES
        || request.header_len == 0
        || request.header_len > MAX_HEADER_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    if request.file_salt.is_null()
        || request.algorithm_id.is_null()
        || request.stage_algorithm_ids.is_null()
        || request.nonce_seed.is_null()
        || request.header.is_null()
        || request.output_handle.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

fn validate_process_request(request: &ProcessRequest, required_output: usize) -> NativeResult {
    if request.input_len > MAX_CHUNK_BYTES + (MAX_STAGES * TAG_BYTES)
        || request.output_capacity < required_output
    {
        return Err(NativeError::BufferTooSmall);
    }
    if (request.input_len > 0 && request.input.is_null())
        || (required_output > 0 && request.output.is_null())
        || request.output_len.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

fn append_len_and_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> NativeResult {
    append_u32(output, bytes.len())?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn append_u32(output: &mut Vec<u8>, value: usize) -> NativeResult {
    let value = u32::try_from(value).map_err(|_| NativeError::InvalidLength)?;
    output.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn input_slice<'a>(pointer: *const u8, length: usize) -> &'a [u8] {
    if length == 0 {
        return &[];
    }
    // SAFETY: the request validator established a non-null bounded region.
    unsafe { slice::from_raw_parts(pointer, length) }
}

fn u32_slice<'a>(pointer: *const u32, length: usize) -> &'a [u32] {
    // SAFETY: the request validator established a non-null bounded region.
    unsafe { slice::from_raw_parts(pointer, length) }
}

static SESSION_TABLE: OnceLock<Mutex<HandleTable<FileCascadeSession>>> = OnceLock::new();

fn session_table() -> &'static Mutex<HandleTable<FileCascadeSession>> {
    SESSION_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

fn insert_session(session: Arc<FileCascadeSession>) -> NativeResult<u64> {
    session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(session)
}

fn get_session(handle: u64) -> NativeResult<Arc<FileCascadeSession>> {
    session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session() -> FileCascadeSession {
        FileCascadeSession::new(
            &[0x11; 32],
            &[0x22; FILE_SALT_BYTES],
            b"custom_cascade",
            &[
                AeadAlgorithm::Aes256Gcm as u32,
                AeadAlgorithm::XChaCha20Poly1305 as u32,
            ],
            &[0x33; NONCE_SEED_BYTES],
            b"authenticated CVFILE01 header",
        )
        .unwrap()
    }

    #[test]
    fn cascade_round_trips_and_rejects_tampering() {
        let session = test_session();
        let plaintext = b"native file cascade payload";
        let ciphertext = session
            .process(true, 2, 7, plaintext.len(), plaintext)
            .unwrap();
        let restored = session
            .process(false, 2, 7, plaintext.len(), &ciphertext)
            .unwrap();
        assert_eq!(&*restored, plaintext);

        let mut tampered = ciphertext.to_vec();
        tampered[0] ^= 1;
        assert_eq!(
            session.process(false, 2, 7, plaintext.len(), &tampered),
            Err(NativeError::AuthenticationFailed)
        );
    }

    #[test]
    fn destroy_is_idempotent_until_a_slot_is_reused() {
        let first = insert_session(Arc::new(test_session())).unwrap();
        destroy(first).unwrap();
        destroy(first).unwrap();
        let second = insert_session(Arc::new(test_session())).unwrap();
        assert_ne!(first, second);
        assert_eq!(get_session(first).err(), Some(NativeError::InvalidHandle));
        destroy(second).unwrap();
    }
}
