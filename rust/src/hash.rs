use std::slice;
use std::sync::{Arc, Mutex, OnceLock};

use blake2::{Blake2b512, Blake2bVar};
use digest::{Digest, Update, VariableOutput};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_512};
use sm3::Sm3;
use whirlpool::Whirlpool;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use zeroize::Zeroize;

const MAX_ONE_SHOT_BYTES: usize = 256 * 1024 * 1024;
const MAX_UPDATE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SESSIONS: usize = 1024;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HashAlgorithm {
    Md5 = 0,
    Sha1 = 1,
    Sha256 = 2,
    Sha384 = 3,
    Sha512 = 4,
    Sha3_256 = 5,
    Sha3_512 = 6,
    Blake2b256 = 7,
    Blake2b512 = 8,
    Whirlpool = 9,
    Sm3 = 10,
}

impl TryFrom<u32> for HashAlgorithm {
    type Error = NativeError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Md5),
            1 => Ok(Self::Sha1),
            2 => Ok(Self::Sha256),
            3 => Ok(Self::Sha384),
            4 => Ok(Self::Sha512),
            5 => Ok(Self::Sha3_256),
            6 => Ok(Self::Sha3_512),
            7 => Ok(Self::Blake2b256),
            8 => Ok(Self::Blake2b512),
            9 => Ok(Self::Whirlpool),
            10 => Ok(Self::Sm3),
            _ => Err(NativeError::UnsupportedAlgorithm),
        }
    }
}

impl HashAlgorithm {
    pub(crate) const fn output_bytes(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sha3_256 | Self::Blake2b256 | Self::Sm3 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Blake2b512 | Self::Whirlpool => 64,
        }
    }
}

pub(crate) struct HashRequest {
    pub algorithm_id: u32,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub output_len: usize,
}

enum HashState {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha3_256(Sha3_256),
    Sha3_512(Sha3_512),
    Blake2b256(Blake2bVar),
    Blake2b512(Blake2b512),
    Whirlpool(Whirlpool),
    Sm3(Sm3),
}

impl HashState {
    fn new(algorithm: HashAlgorithm) -> NativeResult<Self> {
        match algorithm {
            HashAlgorithm::Md5 => Ok(Self::Md5(Md5::new())),
            HashAlgorithm::Sha1 => Ok(Self::Sha1(Sha1::new())),
            HashAlgorithm::Sha256 => Ok(Self::Sha256(Sha256::new())),
            HashAlgorithm::Sha384 => Ok(Self::Sha384(Sha384::new())),
            HashAlgorithm::Sha512 => Ok(Self::Sha512(Sha512::new())),
            HashAlgorithm::Sha3_256 => Ok(Self::Sha3_256(Sha3_256::new())),
            HashAlgorithm::Sha3_512 => Ok(Self::Sha3_512(Sha3_512::new())),
            HashAlgorithm::Blake2b256 => Blake2bVar::new(32)
                .map(Self::Blake2b256)
                .map_err(|_| NativeError::InvalidLength),
            HashAlgorithm::Blake2b512 => Ok(Self::Blake2b512(Blake2b512::new())),
            HashAlgorithm::Whirlpool => Ok(Self::Whirlpool(Whirlpool::new())),
            HashAlgorithm::Sm3 => Ok(Self::Sm3(Sm3::new())),
        }
    }

    fn update(&mut self, input: &[u8]) {
        match self {
            Self::Md5(value) => Digest::update(value, input),
            Self::Sha1(value) => Digest::update(value, input),
            Self::Sha256(value) => Digest::update(value, input),
            Self::Sha384(value) => Digest::update(value, input),
            Self::Sha512(value) => Digest::update(value, input),
            Self::Sha3_256(value) => Digest::update(value, input),
            Self::Sha3_512(value) => Digest::update(value, input),
            Self::Blake2b256(value) => Update::update(value, input),
            Self::Blake2b512(value) => Digest::update(value, input),
            Self::Whirlpool(value) => Digest::update(value, input),
            Self::Sm3(value) => Digest::update(value, input),
        }
    }

    fn finalize(self) -> NativeResult<Vec<u8>> {
        match self {
            Self::Md5(value) => Ok(value.finalize().to_vec()),
            Self::Sha1(value) => Ok(value.finalize().to_vec()),
            Self::Sha256(value) => Ok(value.finalize().to_vec()),
            Self::Sha384(value) => Ok(value.finalize().to_vec()),
            Self::Sha512(value) => Ok(value.finalize().to_vec()),
            Self::Sha3_256(value) => Ok(value.finalize().to_vec()),
            Self::Sha3_512(value) => Ok(value.finalize().to_vec()),
            Self::Blake2b256(value) => {
                let mut output = vec![0_u8; 32];
                value
                    .finalize_variable(&mut output)
                    .map_err(|_| NativeError::CryptoFailure)?;
                Ok(output)
            }
            Self::Blake2b512(value) => Ok(value.finalize().to_vec()),
            Self::Whirlpool(value) => Ok(value.finalize().to_vec()),
            Self::Sm3(value) => Ok(value.finalize().to_vec()),
        }
    }
}

struct HashSessionState {
    hash: Option<HashState>,
    total_bytes: u64,
}

struct HashSession {
    output_bytes: usize,
    state: Mutex<HashSessionState>,
}

impl HashSession {
    fn new(algorithm: HashAlgorithm) -> NativeResult<Self> {
        Ok(Self {
            output_bytes: algorithm.output_bytes(),
            state: Mutex::new(HashSessionState {
                hash: Some(HashState::new(algorithm)?),
                total_bytes: 0,
            }),
        })
    }

    fn update(&self, input: &[u8]) -> NativeResult {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        state.total_bytes = state
            .total_bytes
            .checked_add(input.len() as u64)
            .ok_or(NativeError::InvalidLength)?;
        state
            .hash
            .as_mut()
            .ok_or(NativeError::InvalidHandle)?
            .update(input);
        Ok(())
    }

    fn finalize(&self) -> NativeResult<Vec<u8>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        state
            .hash
            .take()
            .ok_or(NativeError::InvalidHandle)?
            .finalize()
    }

    fn clear(&self) -> NativeResult {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        state.hash = None;
        Ok(())
    }
}

static SESSION_TABLE: OnceLock<Mutex<HandleTable<HashSession>>> = OnceLock::new();

fn session_table() -> &'static Mutex<HandleTable<HashSession>> {
    SESSION_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

pub(crate) fn calculate(request: HashRequest) -> NativeResult {
    let algorithm = HashAlgorithm::try_from(request.algorithm_id)?;
    validate_buffers(
        request.input,
        request.input_len,
        request.output,
        request.output_len,
        algorithm.output_bytes(),
        MAX_ONE_SHOT_BYTES,
    )?;
    let mut state = HashState::new(algorithm)?;
    state.update(input_slice(request.input, request.input_len));
    let mut digest = state.finalize()?;
    // SAFETY: validation established an exact writable output region.
    unsafe { slice::from_raw_parts_mut(request.output, request.output_len) }
        .copy_from_slice(&digest);
    digest.zeroize();
    Ok(())
}

pub(crate) fn create(algorithm_id: u32, output_handle: *mut u64) -> NativeResult {
    if output_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    let algorithm = HashAlgorithm::try_from(algorithm_id)?;
    let session = Arc::new(HashSession::new(algorithm)?);
    let handle = session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(session)?;
    // SAFETY: the caller supplied a validated writable handle pointer.
    unsafe { output_handle.write(handle) };
    Ok(())
}

pub(crate) fn update(handle: u64, input: *const u8, input_len: usize) -> NativeResult {
    if input_len > MAX_UPDATE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if input_len > 0 && input.is_null() {
        return Err(NativeError::NullPointer);
    }
    get_session(handle)?.update(input_slice(input, input_len))
}

pub(crate) fn finalize(handle: u64, output: *mut u8, output_len: usize) -> NativeResult {
    let session = get_session(handle)?;
    if output_len != session.output_bytes {
        return Err(NativeError::InvalidLength);
    }
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut digest = session.finalize()?;
    let destroy = session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle);
    if let Err(error) = destroy {
        digest.zeroize();
        return Err(error);
    }
    // SAFETY: validation established an exact writable output region.
    unsafe { slice::from_raw_parts_mut(output, output_len) }.copy_from_slice(&digest);
    digest.zeroize();
    Ok(())
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    let session = {
        let table = session_table()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        table.get(handle).ok()
    };
    if let Some(session) = session {
        session.clear()?;
    }
    session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn get_session(handle: u64) -> NativeResult<Arc<HashSession>> {
    session_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

fn validate_buffers(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
    expected_output_len: usize,
    max_input_len: usize,
) -> NativeResult {
    if input_len > max_input_len || output_len != expected_output_len {
        return Err(NativeError::InvalidLength);
    }
    if (input_len > 0 && input.is_null()) || output.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

fn input_slice<'a>(input: *const u8, input_len: usize) -> &'a [u8] {
    if input_len == 0 {
        return &[];
    }
    // SAFETY: the public request functions validate the bounded input region.
    unsafe { slice::from_raw_parts(input, input_len) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_standard_abc_vector() {
        let mut state = HashState::new(HashAlgorithm::Sha256).unwrap();
        state.update(b"abc");
        assert_eq!(
            state.finalize().unwrap(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn all_hash_algorithms_have_the_declared_output_size() {
        for id in 0..=10 {
            let algorithm = HashAlgorithm::try_from(id).unwrap();
            let mut state = HashState::new(algorithm).unwrap();
            state.update(b"native hash coverage");
            assert_eq!(state.finalize().unwrap().len(), algorithm.output_bytes());
        }
    }

    #[test]
    fn finalized_sessions_reject_updates_and_stale_handles() {
        let mut handle = 0_u64;
        create(HashAlgorithm::Sha256 as u32, &mut handle).unwrap();
        update(handle, b"abc".as_ptr(), 3).unwrap();
        let mut output = [0_u8; 32];
        finalize(handle, output.as_mut_ptr(), output.len()).unwrap();
        assert_eq!(
            update(handle, b"x".as_ptr(), 1),
            Err(NativeError::InvalidHandle)
        );
        assert_eq!(destroy(handle), Ok(()));
        let mut next = 0_u64;
        create(HashAlgorithm::Sha256 as u32, &mut next).unwrap();
        assert_ne!(handle, next);
        assert_eq!(destroy(handle), Err(NativeError::InvalidHandle));
        destroy(next).unwrap();
    }
}
