//! Authenticated text-steganography orchestration.
//!
//! This layer is the only Phase 3 API that combines the cover binding, seed prelude, fixed
//! buckets, AEAD frame, and Phase 2 rank codec. Rank values never leave this module. Decoding
//! returns plaintext only after every rank window, the ordinary tail, and the AEAD tag have
//! succeeded.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::frame::{BucketId, FRAME_BUCKETS, FrameError};
use super::operation::{NoopOperationControl, OperationControl, OperationPhase};
use super::prelude::{
    DocumentContext, PRELUDE_BLOCKS, PRELUDE_SEED_BYTES, PRELUDE_WINDOW_CARRIERS, PreludeError,
    RANK_BYTES, RANK_CANDIDATES, context_from_seed, derive_document_binding_with_control,
    derive_payload_key, derive_prelude_key, fresh_seed,
};
use super::resource::Resource;
use super::session::{DocumentSamplingKey, EncodeResult, RankCodec, SessionError};

const RANK_WINDOW_BITS: u64 = RANK_CANDIDATES;
const SURFACE_DIGEST_DOMAIN: &[u8] = b"cvt/text-steganography/session-surface/v1\0";
const SEED_ID_DOMAIN: &[u8] = b"cvt/text-steganography/seed-id/v1\0";
const REPLAY_ID_DOMAIN: &[u8] = b"cvt/text-steganography/replay-id/v1\0";
const MAX_SESSION_DOCUMENTS: usize = 4 * 1024;
const EXPECTED_CAPACITY_Q16: u64 = 48_u64 << 16;

#[derive(Clone, Copy)]
struct DecodeBucketInput<'a> {
    master_key: &'a [u8; 32],
    carriers: &'a [String],
    context: &'a DocumentContext,
    surface_digest: &'a [u8; 32],
    payload_key: &'a DocumentSamplingKey,
    control: &'a dyn OperationControl,
}

pub struct AuthenticatedSession<'a> {
    rank: RankCodec<'a>,
    state: Mutex<SessionState>,
}

impl<'a> AuthenticatedSession<'a> {
    pub fn new(resource: Resource<'a>) -> Self {
        Self {
            rank: RankCodec::new(resource),
            state: Mutex::new(SessionState::default()),
        }
    }

    pub const fn resource(&self) -> &Resource<'a> {
        self.rank.resource()
    }

    /// Encode with a fresh OS-provided prelude seed. The returned bucket identifier is public
    /// metadata; it reveals only a coarse payload-size class, never the exact plaintext length.
    pub fn encode(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        self.encode_with_control(master_key, carriers, payload, &NoopOperationControl)
    }

    pub(crate) fn encode_with_control(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        let bucket = BucketId::from_payload_len(payload.len())
            .ok_or(AuthenticatedSessionError::PayloadTooLarge)?;
        self.encode_in_bucket_with_control(master_key, carriers, payload, bucket, control)
    }

    pub fn encode_in_bucket(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        bucket: BucketId,
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        self.encode_in_bucket_with_control(
            master_key,
            carriers,
            payload,
            bucket,
            &NoopOperationControl,
        )
    }

    pub(crate) fn encode_in_bucket_with_control(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        bucket: BucketId,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        let admission = self.prepare_encode(carriers, payload, bucket, control)?;
        control
            .checkpoint(OperationPhase::Admission, 1, 1)
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        let seed = fresh_seed().map_err(AuthenticatedSessionError::Prelude)?;
        let result =
            self.encode_prepared(master_key, carriers, payload, seed, admission, control)?;
        control
            .begin_commit()
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        if !self.commit_seed(&admission.binding, &seed)? {
            return Err(AuthenticatedSessionError::PreludeUniqueness);
        }
        Ok(result)
    }

    pub fn decode(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        bucket: BucketId,
    ) -> Result<AuthenticatedDecodeResult, AuthenticatedSessionError> {
        self.decode_pending_with_control(master_key, carriers, bucket, &NoopOperationControl)
            .and_then(|pending| self.commit_decode(pending, &NoopOperationControl))
    }

    pub(crate) fn decode_pending_with_control(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        bucket: BucketId,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedDecodeDelivery, AuthenticatedSessionError> {
        let binding = derive_document_binding_with_control(self.resource(), carriers, control)
            .map_err(map_decode_prelude_error)?;
        let prelude_key = derive_prelude_key(master_key, self.resource(), &binding)
            .map_err(map_decode_prelude_error)?;
        let seed = self
            .decode_seed(carriers, &prelude_key, control)
            .map_err(map_decode_session_error)?;
        let context = context_from_seed(binding, *seed);
        let payload_key = derive_payload_key(master_key, self.resource(), &context)
            .map_err(map_decode_prelude_error)?;
        let surface_digest = self
            .surface_digest(carriers, &prelude_key, &payload_key, control)
            .map_err(mask_decode_error)?;
        let input = DecodeBucketInput {
            master_key,
            carriers,
            context: &context,
            surface_digest: &surface_digest,
            payload_key: &payload_key,
            control,
        };
        let result = self
            .decode_bucket(input, bucket)
            .map_err(mask_decode_error)?;
        let replay_id = replay_id(self.resource(), &context, result.bucket);
        Ok(AuthenticatedDecodeDelivery { result, replay_id })
    }

    /// Decode without out-of-band bucket metadata. All supported buckets are tried in a fixed
    /// order and only an authenticated, fully tail-checked result can be returned.
    pub fn decode_any(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
    ) -> Result<AuthenticatedDecodeResult, AuthenticatedSessionError> {
        self.decode_any_pending_with_control(master_key, carriers, &NoopOperationControl)
            .and_then(|pending| self.commit_decode(pending, &NoopOperationControl))
    }

    pub(crate) fn decode_any_pending_with_control(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedDecodeDelivery, AuthenticatedSessionError> {
        let binding = derive_document_binding_with_control(self.resource(), carriers, control)
            .map_err(map_decode_prelude_error)?;
        let prelude_key = derive_prelude_key(master_key, self.resource(), &binding)
            .map_err(map_decode_prelude_error)?;
        let seed = self
            .decode_seed(carriers, &prelude_key, control)
            .map_err(map_decode_session_error)?;
        let context = context_from_seed(binding, *seed);
        let payload_key = derive_payload_key(master_key, self.resource(), &context)
            .map_err(map_decode_prelude_error)?;
        let surface_digest = self
            .surface_digest(carriers, &prelude_key, &payload_key, control)
            .map_err(mask_decode_error)?;
        let input = DecodeBucketInput {
            master_key,
            carriers,
            context: &context,
            surface_digest: &surface_digest,
            payload_key: &payload_key,
            control,
        };
        let mut recovered = None;
        for bucket in FRAME_BUCKETS {
            match self.decode_bucket(input, bucket) {
                Ok(result) => {
                    if recovered.is_some() {
                        return Err(AuthenticatedSessionError::AuthenticationFailed);
                    }
                    recovered = Some(result);
                }
                Err(AuthenticatedSessionError::Cancelled) => {
                    return Err(AuthenticatedSessionError::Cancelled);
                }
                Err(_) => {}
            }
        }
        let result = recovered.ok_or(AuthenticatedSessionError::AuthenticationFailed)?;
        let replay_id = replay_id(self.resource(), &context, result.bucket);
        Ok(AuthenticatedDecodeDelivery { result, replay_id })
    }

    pub(crate) fn preflight_decode_delivery(
        &self,
        delivery: &AuthenticatedDecodeDelivery,
    ) -> Result<(), AuthenticatedSessionError> {
        let state = self
            .state
            .lock()
            .map_err(|_| AuthenticatedSessionError::AuthenticationFailed)?;
        check_decode_admission(&state, &delivery.replay_id)
    }

    pub(crate) fn commit_decode(
        &self,
        delivery: AuthenticatedDecodeDelivery,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedDecodeResult, AuthenticatedSessionError> {
        control
            .begin_commit()
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        self.remember_decode(&delivery.replay_id)?;
        Ok(delivery.result)
    }

    /// Deterministic seed injection exists only for test vectors. Production callers must use
    /// [`Self::encode`], which obtains a fresh seed from the OS CSPRNG.
    #[cfg(test)]
    pub(crate) fn encode_with_seed(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        seed: [u8; PRELUDE_SEED_BYTES],
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        let bucket = BucketId::from_payload_len(payload.len())
            .ok_or(AuthenticatedSessionError::PayloadTooLarge)?;
        let admission = self.prepare_encode(carriers, payload, bucket, &NoopOperationControl)?;
        self.encode_prepared(
            master_key,
            carriers,
            payload,
            seed,
            admission,
            &NoopOperationControl,
        )
    }

    fn prepare_encode(
        &self,
        carriers: &[String],
        payload: &[u8],
        bucket: BucketId,
        control: &dyn OperationControl,
    ) -> Result<EncodeAdmission, AuthenticatedSessionError> {
        if payload.len() > bucket.max_payload_bytes() {
            return Err(AuthenticatedSessionError::PayloadTooLarge);
        }
        let required_carriers = bucket.required_carriers();
        if carriers.len() < required_carriers {
            return Err(AuthenticatedSessionError::Capacity {
                required_carriers,
                available_carriers: carriers.len(),
            });
        }
        for window in 0..PRELUDE_BLOCKS + bucket.rank_blocks() {
            let start = window * PRELUDE_WINDOW_CARRIERS;
            let end = start + PRELUDE_WINDOW_CARRIERS;
            let expected_capacity = self
                .rank
                .expected_capacity_q16_at_offset_with_control(&carriers[start..end], start, control)
                .map_err(AuthenticatedSessionError::Rank)?;
            if expected_capacity < EXPECTED_CAPACITY_Q16 {
                return Err(AuthenticatedSessionError::ProbabilityCapacity {
                    window,
                    expected_q16: expected_capacity,
                    required_q16: EXPECTED_CAPACITY_Q16,
                });
            }
        }
        let binding = derive_document_binding_with_control(self.resource(), carriers, control)
            .map_err(AuthenticatedSessionError::Prelude)?;
        Ok(EncodeAdmission {
            bucket,
            required_carriers,
            binding,
        })
    }

    fn encode_prepared(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        seed: [u8; PRELUDE_SEED_BYTES],
        admission: EncodeAdmission,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        let context = context_from_seed(admission.binding, seed);
        let prelude_key = derive_prelude_key(master_key, self.resource(), &admission.binding)
            .map_err(AuthenticatedSessionError::Prelude)?;
        let payload_key = derive_payload_key(master_key, self.resource(), &context)
            .map_err(AuthenticatedSessionError::Prelude)?;
        let surface_digest = self.surface_digest(carriers, &prelude_key, &payload_key, control)?;
        let ciphertext = super::frame::seal(
            self.resource(),
            master_key,
            &context,
            &surface_digest,
            admission.bucket,
            payload,
        )
        .map_err(AuthenticatedSessionError::Frame)?;
        let mut output = carriers.to_vec();
        let mut eligible_carriers = 0_usize;
        for (block, rank) in seed_to_ranks(&context.seed).into_iter().enumerate() {
            let result = self.encode_window(&mut output, block, &prelude_key, rank, control)?;
            eligible_carriers += result.eligible_carriers;
        }
        for (block, rank) in ciphertext_to_ranks(&ciphertext).into_iter().enumerate() {
            let window = PRELUDE_BLOCKS + block;
            let result = self.encode_window(&mut output, window, &payload_key, rank, control)?;
            eligible_carriers += result.eligible_carriers;
        }
        let used_carriers = admission.required_carriers;
        if used_carriers < output.len() {
            let tail = self
                .rank
                .ordinary_rewrite_at_offset_with_control(
                    &output[used_carriers..],
                    &payload_key,
                    used_carriers,
                    control,
                )
                .map_err(AuthenticatedSessionError::Rank)?;
            output[used_carriers..].clone_from_slice(&tail.carriers);
            eligible_carriers += tail.eligible_carriers;
        }
        Ok(AuthenticatedEncodeResult {
            carriers: output,
            bucket: admission.bucket,
            required_carriers: admission.required_carriers,
            eligible_carriers,
        })
    }

    fn encode_window(
        &self,
        output: &mut [String],
        window: usize,
        key: &DocumentSamplingKey,
        rank: u64,
        control: &dyn OperationControl,
    ) -> Result<EncodeResult, AuthenticatedSessionError> {
        let start = window.checked_mul(PRELUDE_WINDOW_CARRIERS).ok_or(
            AuthenticatedSessionError::Capacity {
                required_carriers: usize::MAX,
                available_carriers: output.len(),
            },
        )?;
        let end = start.checked_add(PRELUDE_WINDOW_CARRIERS).ok_or(
            AuthenticatedSessionError::Capacity {
                required_carriers: usize::MAX,
                available_carriers: output.len(),
            },
        )?;
        if end > output.len() {
            return Err(AuthenticatedSessionError::Capacity {
                required_carriers: end,
                available_carriers: output.len(),
            });
        }
        let result = self
            .rank
            .encode_rank_at_offset_with_control(
                &output[start..end],
                key,
                RANK_WINDOW_BITS,
                rank,
                start,
                OperationPhase::Rank,
                control,
            )
            .map_err(AuthenticatedSessionError::Rank)?;
        output[start..end].clone_from_slice(&result.carriers);
        Ok(result)
    }

    fn decode_seed(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        control: &dyn OperationControl,
    ) -> Result<Zeroizing<[u8; PRELUDE_SEED_BYTES]>, SessionError> {
        let mut seed = Zeroizing::new([0_u8; PRELUDE_SEED_BYTES]);
        for block in 0..PRELUDE_BLOCKS {
            let rank = self.decode_window(carriers, block, key, control)?;
            let bytes = rank.to_le_bytes();
            let start = block * RANK_BYTES;
            let end = start + RANK_BYTES;
            seed[start..end].copy_from_slice(&bytes[..RANK_BYTES]);
        }
        Ok(seed)
    }

    fn decode_bucket(
        &self,
        input: DecodeBucketInput<'_>,
        bucket: BucketId,
    ) -> Result<AuthenticatedDecodeResult, AuthenticatedSessionError> {
        let DecodeBucketInput {
            master_key,
            carriers,
            context,
            surface_digest,
            payload_key,
            control,
        } = input;
        let required = bucket.required_carriers();
        if carriers.len() < required {
            return Err(AuthenticatedSessionError::AuthenticationFailed);
        }
        let mut ciphertext = Zeroizing::new(Vec::with_capacity(bucket.ciphertext_bytes()));
        for block in 0..bucket.rank_blocks() {
            let window = PRELUDE_BLOCKS + block;
            let rank = self
                .decode_window(carriers, window, payload_key, control)
                .map_err(AuthenticatedSessionError::Rank)?;
            let bytes = rank.to_le_bytes();
            ciphertext.extend_from_slice(&bytes[..RANK_BYTES]);
        }
        if required < carriers.len() {
            self.rank
                .decode_rank_at_offset_with_control(
                    &carriers[required..],
                    payload_key,
                    1,
                    required,
                    OperationPhase::Tail,
                    control,
                )
                .map_err(AuthenticatedSessionError::Rank)?;
        }
        let plaintext = super::frame::open(
            self.resource(),
            master_key,
            context,
            surface_digest,
            bucket,
            &ciphertext,
        )
        .map_err(AuthenticatedSessionError::Frame)?;
        Ok(AuthenticatedDecodeResult {
            payload: plaintext,
            bucket,
            required_carriers: required,
        })
    }

    fn decode_window(
        &self,
        carriers: &[String],
        window: usize,
        key: &DocumentSamplingKey,
        control: &dyn OperationControl,
    ) -> Result<u64, SessionError> {
        let start = window
            .checked_mul(PRELUDE_WINDOW_CARRIERS)
            .ok_or(SessionError::CarrierCount)?;
        let end = start
            .checked_add(PRELUDE_WINDOW_CARRIERS)
            .ok_or(SessionError::CarrierCount)?;
        if end > carriers.len() {
            return Err(SessionError::CarrierCount);
        }
        Ok(self
            .rank
            .decode_rank_at_offset_with_control(
                &carriers[start..end],
                key,
                RANK_WINDOW_BITS,
                start,
                OperationPhase::Rank,
                control,
            )?
            .rank)
    }

    fn surface_digest(
        &self,
        carriers: &[String],
        prelude_key: &DocumentSamplingKey,
        payload_key: &DocumentSamplingKey,
        control: &dyn OperationControl,
    ) -> Result<[u8; 32], AuthenticatedSessionError> {
        let prelude_end = PRELUDE_BLOCKS * PRELUDE_WINDOW_CARRIERS;
        let mut digest = Sha256::new();
        digest.update(SURFACE_DIGEST_DOMAIN);
        digest.update(self.resource().sha256());
        digest.update((carriers.len() as u64).to_le_bytes());
        for (index, carrier) in carriers.iter().enumerate() {
            control
                .checkpoint(OperationPhase::Fingerprint, index, carriers.len())
                .map_err(|_| AuthenticatedSessionError::Cancelled)?;
            let key = if index < prelude_end {
                prelude_key
            } else {
                payload_key
            };
            let fingerprint = self
                .rank
                .surface_fingerprint(carrier, key, index)
                .map_err(AuthenticatedSessionError::Rank)?;
            digest.update((index as u64).to_le_bytes());
            digest.update(fingerprint);
        }
        control
            .checkpoint(OperationPhase::Fingerprint, carriers.len(), carriers.len())
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        Ok(digest.finalize().into())
    }

    fn commit_seed(
        &self,
        binding: &[u8; 32],
        seed: &[u8; PRELUDE_SEED_BYTES],
    ) -> Result<bool, AuthenticatedSessionError> {
        let id = seed_id(self.resource(), binding, seed);
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthenticatedSessionError::SessionState)?;
        if state.encode_seeds.contains(&id) {
            return Ok(false);
        }
        if state.encode_seeds.len() >= MAX_SESSION_DOCUMENTS {
            return Err(AuthenticatedSessionError::SessionStateExhausted);
        }
        state.encode_seeds.insert(id);
        Ok(true)
    }

    fn remember_decode(&self, replay_id: &[u8; 32]) -> Result<(), AuthenticatedSessionError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthenticatedSessionError::AuthenticationFailed)?;
        check_decode_admission(&state, replay_id)?;
        state.decoded.insert(*replay_id);
        Ok(())
    }
}

fn check_decode_admission(
    state: &SessionState,
    replay_id: &[u8; 32],
) -> Result<(), AuthenticatedSessionError> {
    if state.decoded.contains(replay_id) || state.decoded.len() >= MAX_SESSION_DOCUMENTS {
        return Err(AuthenticatedSessionError::AuthenticationFailed);
    }
    Ok(())
}

impl fmt::Debug for AuthenticatedSession<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthenticatedSession([REDACTED])")
    }
}

#[derive(Default)]
struct SessionState {
    encode_seeds: BTreeSet<[u8; 32]>,
    decoded: BTreeSet<[u8; 32]>,
}

#[derive(Clone, Copy)]
struct EncodeAdmission {
    bucket: BucketId,
    required_carriers: usize,
    binding: [u8; 32],
}

fn seed_to_ranks(seed: &[u8; PRELUDE_SEED_BYTES]) -> Vec<u64> {
    (0..PRELUDE_BLOCKS)
        .map(|block| {
            let start = block * RANK_BYTES;
            rank_bytes_to_u64(&seed[start..start + RANK_BYTES])
        })
        .collect()
}

fn ciphertext_to_ranks(ciphertext: &[u8]) -> Vec<u64> {
    ciphertext
        .chunks_exact(RANK_BYTES)
        .map(rank_bytes_to_u64)
        .collect()
}

fn rank_bytes_to_u64(chunk: &[u8]) -> u64 {
    debug_assert!(!chunk.is_empty() && chunk.len() <= RANK_BYTES);
    let mut bytes = [0_u8; 8];
    bytes[..chunk.len()].copy_from_slice(chunk);
    u64::from_le_bytes(bytes)
}

fn seed_id(
    resource: &Resource<'_>,
    binding: &[u8; 32],
    seed: &[u8; PRELUDE_SEED_BYTES],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(SEED_ID_DOMAIN);
    digest.update(resource.sha256());
    digest.update(binding);
    digest.update(seed);
    digest.finalize().into()
}

fn replay_id(resource: &Resource<'_>, context: &DocumentContext, bucket: BucketId) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(REPLAY_ID_DOMAIN);
    digest.update(resource.sha256());
    digest.update(context.binding);
    digest.update(context.rho);
    digest.update([bucket.wire_id()]);
    digest.finalize().into()
}

fn map_decode_prelude_error(error: PreludeError) -> AuthenticatedSessionError {
    if error == PreludeError::Cancelled {
        AuthenticatedSessionError::Cancelled
    } else {
        AuthenticatedSessionError::AuthenticationFailed
    }
}

fn map_decode_session_error(error: SessionError) -> AuthenticatedSessionError {
    if error == SessionError::Cancelled {
        AuthenticatedSessionError::Cancelled
    } else {
        AuthenticatedSessionError::AuthenticationFailed
    }
}

fn mask_decode_error(error: AuthenticatedSessionError) -> AuthenticatedSessionError {
    if error == AuthenticatedSessionError::Cancelled {
        error
    } else {
        AuthenticatedSessionError::AuthenticationFailed
    }
}

pub(crate) enum NativeDecodeDelivery {
    Cvf1(AuthenticatedDecodeDelivery),
    Cvc1(Cvc1DecodeDelivery),
}

pub(crate) struct Cvc1DecodeDelivery {
    pub(crate) result: AuthenticatedDecodeResult,
    pub(crate) replay_id: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedEncodeResult {
    pub carriers: Vec<String>,
    pub bucket: BucketId,
    pub required_carriers: usize,
    pub eligible_carriers: usize,
}

pub(crate) struct AuthenticatedDecodeDelivery {
    pub(crate) result: AuthenticatedDecodeResult,
    replay_id: [u8; 32],
}

#[derive(PartialEq, Eq)]
pub struct AuthenticatedDecodeResult {
    payload: Zeroizing<Vec<u8>>,
    pub bucket: BucketId,
    pub required_carriers: usize,
}

impl AuthenticatedDecodeResult {
    pub(crate) fn from_cvc1(
        payload: Zeroizing<Vec<u8>>,
        bucket: BucketId,
        required_carriers: usize,
    ) -> Self {
        Self {
            payload,
            bucket,
            required_carriers,
        }
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn into_payload(self) -> Zeroizing<Vec<u8>> {
        self.payload
    }
}

impl fmt::Debug for AuthenticatedDecodeResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticatedDecodeResult")
            .field("payload", &"[REDACTED]")
            .field("bucket", &self.bucket)
            .field("required_carriers", &self.required_carriers)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthenticatedSessionError {
    Cancelled,
    PayloadTooLarge,
    Capacity {
        required_carriers: usize,
        available_carriers: usize,
    },
    ProbabilityCapacity {
        window: usize,
        expected_q16: u64,
        required_q16: u64,
    },
    Prelude(PreludeError),
    Rank(SessionError),
    Frame(FrameError),
    PreludeUniqueness,
    SessionState,
    SessionStateExhausted,
    AuthenticationFailed,
}

impl fmt::Display for AuthenticatedSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("authenticated text operation was cancelled"),
            Self::PayloadTooLarge => {
                formatter.write_str("payload exceeds the largest fixed bucket")
            }
            Self::Capacity {
                required_carriers,
                available_carriers,
            } => write!(
                formatter,
                "authenticated text session requires {required_carriers} carriers, got {available_carriers}"
            ),
            Self::ProbabilityCapacity {
                window,
                expected_q16,
                required_q16,
            } => write!(
                formatter,
                "rank window {window} has expected Q16 capacity {expected_q16}, requires {required_q16}"
            ),
            Self::Prelude(error) => write!(formatter, "text prelude failed: {error}"),
            Self::Rank(error) => write!(formatter, "text rank transport failed: {error}"),
            Self::Frame(error) => write!(formatter, "text authentication frame failed: {error}"),
            Self::PreludeUniqueness => {
                formatter.write_str("fresh document prelude seed could not be reserved")
            }
            Self::SessionState => formatter.write_str("authenticated text session state failed"),
            Self::SessionStateExhausted => {
                formatter.write_str("authenticated text session document budget is exhausted")
            }
            Self::AuthenticationFailed => formatter.write_str("authenticated text decode failed"),
        }
    }
}

impl std::error::Error for AuthenticatedSessionError {}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x42; 32];
    const SEED: [u8; PRELUDE_SEED_BYTES] = [0x24; PRELUDE_SEED_BYTES];

    fn session() -> AuthenticatedSession<'static> {
        AuthenticatedSession::new(Resource::bundled().unwrap())
    }

    fn longform_session() -> AuthenticatedSession<'static> {
        AuthenticatedSession::new(
            Resource::bundled_for(super::super::TextSteganographyProfileId::ChineseLongform)
                .unwrap(),
        )
    }

    fn carriers(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("API、SDK：第{index}批接口已经完成验证"))
            .collect()
    }

    fn longform_carriers(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("　　第{index}幕宝玉走进院中。"))
            .collect()
    }

    #[test]
    fn authenticated_longform_indent_profile_round_trips() {
        let encoder = longform_session();
        let input = longform_carriers(BucketId::Small.required_carriers());
        let encoded = encoder
            .encode_with_seed(&KEY, &input, b"longform", SEED)
            .unwrap();
        assert_eq!(input.len(), encoded.eligible_carriers);
        assert!(
            encoded
                .carriers
                .iter()
                .zip(&input)
                .any(|(output, original)| output != original)
        );
        let decoder = longform_session();
        let decoded = decoder
            .decode(&KEY, &encoded.carriers, BucketId::Small)
            .unwrap();
        assert_eq!(b"longform", decoded.payload());
    }

    #[test]
    fn authenticated_small_payload_round_trips_and_hides_plaintext_from_debug() {
        let session = session();
        let input = carriers(BucketId::Medium.required_carriers() + 5);
        let encoded = session
            .encode_with_seed(&KEY, &input, b"hello authenticated world", SEED)
            .unwrap();
        assert_eq!(BucketId::Medium, encoded.bucket);
        let decoded = session
            .decode(&KEY, &encoded.carriers, encoded.bucket)
            .unwrap();
        assert_eq!(decoded.payload(), b"hello authenticated world");
        assert!(!format!("{decoded:?}").contains("hello"));
    }

    #[test]
    fn public_encode_uses_a_fresh_seed_and_auto_bucket_decode() {
        let encoder = session();
        let input = carriers(BucketId::Small.required_carriers());
        let encoded = encoder.encode(&KEY, &input, b"live").unwrap();
        let decoder = session();
        let decoded = decoder.decode_any(&KEY, &encoded.carriers).unwrap();
        assert_eq!(decoded.bucket, BucketId::Small);
        assert_eq!(decoded.payload(), b"live");
    }

    #[test]
    fn authenticated_decode_rejects_wrong_key_bucket_truncation_and_surface_tamper() {
        let session = session();
        let input = carriers(BucketId::Small.required_carriers());
        let encoded = session
            .encode_with_seed(&KEY, &input, b"payload", SEED)
            .unwrap();
        let wrong_key = AuthenticatedSession::new(Resource::bundled().unwrap());
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            wrong_key.decode(&[0x43; 32], &encoded.carriers, encoded.bucket)
        );
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            session.decode(&KEY, &encoded.carriers, BucketId::Large)
        );
        let mut changed = encoded.carriers.clone();
        changed[0].push('!');
        assert!(matches!(
            session.decode(&KEY, &changed, encoded.bucket),
            Err(AuthenticatedSessionError::AuthenticationFailed)
        ));
        let mut truncated = encoded.carriers.clone();
        truncated.pop();
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            session.decode(&KEY, &truncated, encoded.bucket)
        );
    }

    #[test]
    fn auto_bucket_decode_and_different_cover_binding_work() {
        let session = session();
        let input = carriers(BucketId::Large.required_carriers());
        let encoded = session
            .encode_with_seed(&KEY, &input, &[0x55; 100], SEED)
            .unwrap();
        let decoded = session.decode_any(&KEY, &encoded.carriers).unwrap();
        assert_eq!(decoded.bucket, BucketId::Large);
        assert_eq!(decoded.payload(), &[0x55; 100]);

        let mut other = input.clone();
        other[0] = "fix(api): 修复 API边界换一项".to_owned();
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            session.decode(&KEY, &other, encoded.bucket)
        );
    }

    #[test]
    fn authenticated_replay_is_rejected_only_after_the_first_success() {
        let encoder = session();
        let input = carriers(BucketId::Small.required_carriers());
        let encoded = encoder
            .encode_with_seed(&KEY, &input, b"one-shot payload", SEED)
            .unwrap();
        let decoder = session();
        assert_eq!(
            b"one-shot payload",
            decoder
                .decode(&KEY, &encoded.carriers, encoded.bucket)
                .unwrap()
                .payload()
        );
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            decoder.decode(&KEY, &encoded.carriers, encoded.bucket)
        );
    }

    #[test]
    fn resource_mismatch_is_authenticated_failure() {
        let encoder = session();
        let input = carriers(BucketId::Small.required_carriers());
        let encoded = encoder
            .encode_with_seed(&KEY, &input, b"resource-bound", SEED)
            .unwrap();
        let alternate = altered_resource();
        let decoder = AuthenticatedSession::new(alternate);
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            decoder.decode(&KEY, &encoded.carriers, encoded.bucket)
        );
    }

    #[test]
    fn insufficient_capacity_and_oversize_payload_fail_before_output() {
        let session = session();
        let short = carriers(BucketId::Small.required_carriers() - 1);
        assert!(matches!(
            session.encode_with_seed(&KEY, &short, b"x", SEED),
            Err(AuthenticatedSessionError::Capacity { .. })
        ));
        let long = carriers(BucketId::Large.required_carriers());
        assert_eq!(
            Err(AuthenticatedSessionError::PayloadTooLarge),
            session.encode_with_seed(&KEY, &long, &[0_u8; 119], SEED)
        );
    }

    #[test]
    fn probability_admission_rejects_low_expected_capacity_before_seed() {
        let session = session();
        let carriers = vec![
            "fix(api): 修复 API解析边界逻辑".to_owned();
            BucketId::Small.required_carriers()
        ];
        assert!(matches!(
            session.encode_with_seed(&KEY, &carriers, b"x", SEED),
            Err(AuthenticatedSessionError::ProbabilityCapacity { window: 0, .. })
        ));
    }

    #[test]
    fn prelude_seed_uses_the_complete_rank_space_in_every_window() {
        assert_eq!(PRELUDE_SEED_BYTES, PRELUDE_BLOCKS * RANK_BYTES);
        assert_eq!(
            vec![RANK_CANDIDATES - 1; PRELUDE_BLOCKS],
            seed_to_ranks(&[0xff; PRELUDE_SEED_BYTES])
        );
    }

    fn altered_resource() -> Resource<'static> {
        let mut bytes =
            include_bytes!("../../resources/text_steganography/tech_status_rewrite_zh_en_v2.cvtp")
                .to_vec();
        let metadata_bytes = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let state_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        let weights_start = 32 + metadata_bytes + state_count * 28;
        let first = u32::from_le_bytes(bytes[weights_start..weights_start + 4].try_into().unwrap());
        let second = u32::from_le_bytes(
            bytes[weights_start + 4..weights_start + 8]
                .try_into()
                .unwrap(),
        );
        assert!(second > 1);
        bytes[weights_start..weights_start + 4].copy_from_slice(&(first + 1).to_le_bytes());
        bytes[weights_start + 4..weights_start + 8].copy_from_slice(&(second - 1).to_le_bytes());
        let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        let digest = sha2::Sha256::digest(leaked).into();
        Resource::parse(leaked, digest).unwrap()
    }
}
