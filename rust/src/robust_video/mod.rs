//! Synthetic coded-symbol transport core for robust-video profile 1.
//!
//! This module implements the frozen ECC, interleaving, repetition, and soft
//! decision contract. It does not embed video signals or authenticate payload
//! plaintext. A recovered transport block is still an opaque `CVSB` block and
//! must pass its existing AEAD verification before any plaintext is released.

#[cfg(test)]
mod attack_matrix;
mod convolutional;
mod interleaver;
pub mod luma_candidates;
pub mod luma_qim;
pub mod platform_embed;
pub mod platform_reveal;
pub mod recovery_boundary;
mod reed_solomon;
mod soft_decision;
pub mod temporal_merge;
pub mod temporal_schedule;

pub use recovery_boundary::{
    RobustVideoPublicError, RobustVideoSignalErrorStats, RobustVideoStatsError,
    compare_signal_symbols,
};

use convolutional::ConvolutionalError;
use interleaver::{
    InterleaverError, InterleaverKey, InterleaverKind, bootstrap_public_key,
    deinterleave_soft_symbols, derive_payload_key, interleave_bits,
};
use reed_solomon::{ReedSolomonDecodeStats, ReedSolomonError};
pub use soft_decision::TemporalSoftLane;
use soft_decision::{SoftDecisionError, combine_temporal_lanes};

use crate::robust_video_wire::{
    BOOTSTRAP_BYTES, BOOTSTRAP_REPETITIONS, LOCATOR_DESCRIPTOR_BYTES, PAYLOAD_REPETITIONS,
    RobustVideoBootstrap, RobustVideoWireError, SESSION_ID_BYTES, decode_bootstrap,
    decode_payload_frame, encode_bootstrap, encode_payload_frame,
};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobustVideoEccError {
    InvalidInput,
    ResourceLimit,
    TooManyErasures,
    Uncorrectable,
    DependencyFailure,
    Wire(RobustVideoWireError),
}

#[derive(Debug, Eq, PartialEq)]
pub struct RobustVideoCodedFrame {
    source_bytes: usize,
    symbols_per_lane: usize,
    repetitions: u8,
    lane_major_bits: Vec<u8>,
}

impl RobustVideoCodedFrame {
    pub const fn source_bytes(&self) -> usize {
        self.source_bytes
    }

    pub const fn symbols_per_lane(&self) -> usize {
        self.symbols_per_lane
    }

    pub const fn repetitions(&self) -> u8 {
        self.repetitions
    }

    pub const fn total_symbols(&self) -> usize {
        self.lane_major_bits.len()
    }

    pub fn lane(&self, lane_index: u8) -> Option<&[u8]> {
        if lane_index >= self.repetitions {
            return None;
        }
        let start = usize::from(lane_index).checked_mul(self.symbols_per_lane)?;
        self.lane_major_bits
            .get(start..start.checked_add(self.symbols_per_lane)?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RobustVideoDecodeStats {
    pub observed_lanes: usize,
    pub expected_repetitions: u8,
    pub coded_symbols_per_lane: usize,
    pub viterbi_path_metric: i64,
    pub rs_blocks: usize,
    pub low_confidence_bytes: usize,
    pub declared_erasures: usize,
    pub reported_corrections: usize,
    pub residual_rs_blocks_verified: usize,
    pub public_checksum_verified: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RobustVideoRecoveredBootstrap {
    pub bootstrap: RobustVideoBootstrap,
    pub stats: RobustVideoDecodeStats,
}

pub struct RobustVideoRecoveredPayload {
    transport: RobustVideoUnauthenticatedTransport,
    pub padding_bytes: usize,
    pub stats: RobustVideoDecodeStats,
}

impl std::fmt::Debug for RobustVideoRecoveredPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RobustVideoRecoveredPayload")
            .field("transport", &self.transport)
            .field("padding_bytes", &self.padding_bytes)
            .field("stats", &self.stats)
            .finish()
    }
}

impl RobustVideoRecoveredPayload {
    pub fn transport_bytes(&self) -> usize {
        self.transport.len()
    }

    pub fn authenticate<T, E, F>(
        self,
        verifier: F,
    ) -> Result<RobustVideoAuthenticatedPayload<T>, RobustVideoPublicError>
    where
        F: FnOnce(&[u8]) -> Result<T, E>,
    {
        let Self {
            transport,
            padding_bytes,
            stats,
        } = self;
        let payload = transport.authenticate(verifier)?;
        Ok(RobustVideoAuthenticatedPayload {
            payload,
            padding_bytes,
            stats,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct RobustVideoAuthenticatedPayload<T> {
    pub payload: T,
    pub padding_bytes: usize,
    pub stats: RobustVideoDecodeStats,
}

struct RobustVideoUnauthenticatedTransport {
    bytes: Vec<u8>,
}

impl RobustVideoUnauthenticatedTransport {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn authenticate<T, E, F>(mut self, verifier: F) -> Result<T, RobustVideoPublicError>
    where
        F: FnOnce(&[u8]) -> Result<T, E>,
    {
        let result = verifier(&self.bytes).map_err(|_| RobustVideoPublicError::PayloadUnavailable);
        self.bytes.zeroize();
        result
    }
}

impl std::fmt::Debug for RobustVideoUnauthenticatedTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RobustVideoUnauthenticatedTransport")
            .field("bytes", &format_args!("<redacted:{}>", self.bytes.len()))
            .finish()
    }
}

impl Drop for RobustVideoUnauthenticatedTransport {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

pub fn encode_bootstrap_transport(
    bootstrap: &RobustVideoBootstrap,
) -> Result<RobustVideoCodedFrame, RobustVideoEccError> {
    let bytes = encode_bootstrap(bootstrap).map_err(RobustVideoEccError::Wire)?;
    let key = bootstrap_public_key();
    encode_coded_frame(
        &bytes,
        &key,
        InterleaverKind::Bootstrap,
        BOOTSTRAP_REPETITIONS,
    )
}

pub fn decode_bootstrap_transport(
    lanes: &[TemporalSoftLane<'_>],
) -> Result<RobustVideoRecoveredBootstrap, RobustVideoEccError> {
    let key = bootstrap_public_key();
    let mut decoded = decode_coded_frame(
        lanes,
        BOOTSTRAP_BYTES,
        &key,
        InterleaverKind::Bootstrap,
        BOOTSTRAP_REPETITIONS,
    )?;
    let bootstrap = decode_bootstrap(&decoded.bytes).map_err(RobustVideoEccError::Wire)?;
    decoded.stats.public_checksum_verified = true;
    Ok(RobustVideoRecoveredBootstrap {
        bootstrap,
        stats: decoded.stats,
    })
}

pub fn bootstrap_symbols_per_lane() -> Result<usize, RobustVideoEccError> {
    let rs_bytes = reed_solomon::encoded_len(BOOTSTRAP_BYTES)?;
    Ok(convolutional::encoded_symbol_count(rs_bytes)?)
}

pub fn encode_payload_transport(
    session_id: &[u8; SESSION_ID_BYTES],
    locator_descriptor: &[u8; LOCATOR_DESCRIPTOR_BYTES],
    locator_key: &[u8; 32],
    transport_block: &[u8],
    padding: &[u8],
) -> Result<RobustVideoCodedFrame, RobustVideoEccError> {
    let bytes = encode_payload_frame(session_id, transport_block, padding)
        .map_err(RobustVideoEccError::Wire)?;
    let protected_frame_bytes =
        u32::try_from(bytes.len()).map_err(|_| RobustVideoEccError::ResourceLimit)?;
    encode_bootstrap(&RobustVideoBootstrap {
        session_id: *session_id,
        locator_descriptor: *locator_descriptor,
        protected_frame_bytes,
    })
    .map_err(RobustVideoEccError::Wire)?;
    let key = derive_payload_key(locator_key, session_id, locator_descriptor);
    encode_coded_frame(&bytes, &key, InterleaverKind::Payload, PAYLOAD_REPETITIONS)
}

pub fn decode_payload_transport(
    lanes: &[TemporalSoftLane<'_>],
    bootstrap: &RobustVideoBootstrap,
    locator_key: &[u8; 32],
) -> Result<RobustVideoRecoveredPayload, RobustVideoEccError> {
    encode_bootstrap(bootstrap).map_err(RobustVideoEccError::Wire)?;
    let protected_bytes = usize::try_from(bootstrap.protected_frame_bytes)
        .map_err(|_| RobustVideoEccError::ResourceLimit)?;
    let key = derive_payload_key(
        locator_key,
        &bootstrap.session_id,
        &bootstrap.locator_descriptor,
    );
    let mut decoded = decode_coded_frame(
        lanes,
        protected_bytes,
        &key,
        InterleaverKind::Payload,
        PAYLOAD_REPETITIONS,
    )?;
    let payload = decode_payload_frame(&decoded.bytes, &bootstrap.session_id)
        .map_err(RobustVideoEccError::Wire)?;
    let transport = RobustVideoUnauthenticatedTransport::new(payload.payload_block.to_vec());
    let padding_bytes = payload.padding.len();
    decoded.stats.public_checksum_verified = true;
    Ok(RobustVideoRecoveredPayload {
        transport,
        padding_bytes,
        stats: decoded.stats,
    })
}

struct DecodedCodedFrame {
    bytes: Vec<u8>,
    stats: RobustVideoDecodeStats,
}

fn encode_coded_frame(
    input: &[u8],
    key: &InterleaverKey,
    kind: InterleaverKind,
    repetitions: u8,
) -> Result<RobustVideoCodedFrame, RobustVideoEccError> {
    let rs_encoded = reed_solomon::encode(input)?;
    let convolutional = convolutional::encode(&rs_encoded)?;
    let interleaved = interleave_bits(&convolutional, key, kind)?;
    let total_symbols = interleaved
        .len()
        .checked_mul(usize::from(repetitions))
        .ok_or(RobustVideoEccError::ResourceLimit)?;
    let mut lane_major_bits = Vec::with_capacity(total_symbols);
    for _ in 0..repetitions {
        lane_major_bits.extend_from_slice(&interleaved);
    }
    Ok(RobustVideoCodedFrame {
        source_bytes: input.len(),
        symbols_per_lane: interleaved.len(),
        repetitions,
        lane_major_bits,
    })
}

fn decode_coded_frame(
    lanes: &[TemporalSoftLane<'_>],
    expected_bytes: usize,
    key: &InterleaverKey,
    kind: InterleaverKind,
    repetitions: u8,
) -> Result<DecodedCodedFrame, RobustVideoEccError> {
    let rs_bytes = reed_solomon::encoded_len(expected_bytes)?;
    let coded_symbols = convolutional::encoded_symbol_count(rs_bytes)?;
    let combined = combine_temporal_lanes(lanes, repetitions, coded_symbols)?;
    let deinterleaved = deinterleave_soft_symbols(&combined, key, kind)?;
    let convolutional = convolutional::decode(&deinterleaved, rs_bytes)?;
    let rs = reed_solomon::decode(
        &convolutional.bytes,
        expected_bytes,
        &convolutional.byte_reliability,
    )?;
    let stats = decode_stats(
        lanes.len(),
        repetitions,
        coded_symbols,
        convolutional.path_metric,
        rs.stats,
    );
    Ok(DecodedCodedFrame {
        bytes: rs.bytes,
        stats,
    })
}

fn decode_stats(
    observed_lanes: usize,
    expected_repetitions: u8,
    coded_symbols_per_lane: usize,
    viterbi_path_metric: i64,
    rs: ReedSolomonDecodeStats,
) -> RobustVideoDecodeStats {
    RobustVideoDecodeStats {
        observed_lanes,
        expected_repetitions,
        coded_symbols_per_lane,
        viterbi_path_metric,
        rs_blocks: rs.blocks,
        low_confidence_bytes: rs.low_confidence_bytes,
        declared_erasures: rs.declared_erasures,
        reported_corrections: rs.reported_corrections,
        residual_rs_blocks_verified: rs.residual_blocks_verified,
        public_checksum_verified: false,
    }
}

impl From<SoftDecisionError> for RobustVideoEccError {
    fn from(error: SoftDecisionError) -> Self {
        match error {
            SoftDecisionError::InvalidLaneCount
            | SoftDecisionError::InvalidLaneIndex
            | SoftDecisionError::DuplicateLane
            | SoftDecisionError::InvalidWeight
            | SoftDecisionError::InvalidLength
            | SoftDecisionError::InvalidLlr => Self::InvalidInput,
        }
    }
}

impl From<InterleaverError> for RobustVideoEccError {
    fn from(error: InterleaverError) -> Self {
        match error {
            InterleaverError::InvalidLength => Self::InvalidInput,
            InterleaverError::ResourceLimit => Self::ResourceLimit,
            InterleaverError::CycleWalkLimit => Self::Uncorrectable,
        }
    }
}

impl From<ConvolutionalError> for RobustVideoEccError {
    fn from(error: ConvolutionalError) -> Self {
        match error {
            ConvolutionalError::InvalidLength | ConvolutionalError::InvalidBit => {
                Self::InvalidInput
            }
            ConvolutionalError::ResourceLimit => Self::ResourceLimit,
            ConvolutionalError::Unrecoverable => Self::Uncorrectable,
        }
    }
}

impl From<ReedSolomonError> for RobustVideoEccError {
    fn from(error: ReedSolomonError) -> Self {
        match error {
            ReedSolomonError::InvalidLength => Self::InvalidInput,
            ReedSolomonError::ResourceLimit => Self::ResourceLimit,
            ReedSolomonError::TooManyErasures => Self::TooManyErasures,
            ReedSolomonError::Uncorrectable | ReedSolomonError::ResidualSyndrome => {
                Self::Uncorrectable
            }
            ReedSolomonError::DependencyFailure => Self::DependencyFailure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::robust_video_wire::{
        FORMAT_CHECKSUM_BYTES, PAYLOAD_BUCKET_BYTES, PAYLOAD_HEADER_BYTES,
    };

    const SESSION_ID: [u8; SESSION_ID_BYTES] = [0x51; SESSION_ID_BYTES];
    const LOCATOR: [u8; LOCATOR_DESCRIPTOR_BYTES] = [0x62; LOCATOR_DESCRIPTOR_BYTES];
    const LOCATOR_KEY: [u8; 32] = [0x73; 32];

    fn bootstrap() -> RobustVideoBootstrap {
        RobustVideoBootstrap {
            session_id: SESSION_ID,
            locator_descriptor: LOCATOR,
            protected_frame_bytes: (PAYLOAD_HEADER_BYTES
                + PAYLOAD_BUCKET_BYTES
                + FORMAT_CHECKSUM_BYTES) as u32,
        }
    }

    fn hard_llrs(frame: &RobustVideoCodedFrame, lane: u8) -> Vec<i16> {
        frame
            .lane(lane)
            .unwrap()
            .iter()
            .map(|bit| if *bit == 1 { 4096 } else { -4096 })
            .collect()
    }

    #[test]
    fn bootstrap_transport_round_trip_freezes_repetition_geometry() {
        let encoded = encode_bootstrap_transport(&bootstrap()).unwrap();
        assert_eq!(encoded.source_bytes(), BOOTSTRAP_BYTES);
        assert_eq!(encoded.symbols_per_lane(), 1804);
        assert_eq!(encoded.repetitions(), 5);
        assert_eq!(encoded.total_symbols(), 9020);

        let only_lane = hard_llrs(&encoded, 3);
        let recovered =
            decode_bootstrap_transport(&[TemporalSoftLane::new(3, 4, &only_lane)]).unwrap();
        assert_eq!(recovered.bootstrap, bootstrap());
        assert_eq!(recovered.stats.observed_lanes, 1);
        assert!(recovered.stats.public_checksum_verified);
    }

    #[test]
    fn payload_transport_round_trip_combines_weighted_temporal_lanes() {
        let transport_block = vec![0x84; 1000];
        let padding = vec![0x95; 24];
        let encoded = encode_payload_transport(
            &SESSION_ID,
            &LOCATOR,
            &LOCATOR_KEY,
            &transport_block,
            &padding,
        )
        .unwrap();
        assert_eq!(encoded.source_bytes(), 1072);
        assert_eq!(encoded.symbols_per_lane(), 19_724);
        assert_eq!(encoded.total_symbols(), 39_448);

        let strong = hard_llrs(&encoded, 0);
        let weak_wrong: Vec<i16> = hard_llrs(&encoded, 1).into_iter().map(|llr| -llr).collect();
        let recovered = decode_payload_transport(
            &[
                TemporalSoftLane::new(0, 3, &strong),
                TemporalSoftLane::new(1, 1, &weak_wrong),
            ],
            &bootstrap(),
            &LOCATOR_KEY,
        )
        .unwrap();
        assert_eq!(recovered.transport_bytes(), transport_block.len());
        let padding_bytes = recovered.padding_bytes;
        let stats = recovered.stats;
        let authenticated = recovered
            .authenticate(|bytes| Ok::<_, ()>(bytes.to_vec()))
            .unwrap();
        assert_eq!(authenticated.payload, transport_block);
        assert_eq!(padding_bytes, 24);
        assert_eq!(stats.observed_lanes, 2);
        assert!(stats.public_checksum_verified);
        assert_eq!(authenticated.padding_bytes, padding_bytes);
        assert_eq!(authenticated.stats, stats);
    }

    #[test]
    fn recovered_transport_requires_successful_authentication_before_release() {
        let transport_block = vec![0xa7; 32];
        let encoded = encode_payload_transport(
            &SESSION_ID,
            &LOCATOR,
            &LOCATOR_KEY,
            &transport_block,
            &[0xb8; 992],
        )
        .unwrap();
        let lane = hard_llrs(&encoded, 0);
        let recovered = decode_payload_transport(
            &[TemporalSoftLane::new(0, 1, &lane)],
            &bootstrap(),
            &LOCATOR_KEY,
        )
        .unwrap();
        let debug = format!("{recovered:?}");
        assert!(debug.contains("<redacted:32>"));
        assert!(!debug.contains("167, 167"));
        assert_eq!(
            recovered.authenticate(|_| Err::<Vec<u8>, _>("invalid AEAD tag")),
            Err(RobustVideoPublicError::PayloadUnavailable)
        );
    }

    #[test]
    fn wrong_locator_key_never_returns_a_transport_block() {
        let encoded = encode_payload_transport(
            &SESSION_ID,
            &LOCATOR,
            &LOCATOR_KEY,
            &[0x24; 32],
            &[0x35; 992],
        )
        .unwrap();
        let lane = hard_llrs(&encoded, 0);
        assert!(
            decode_payload_transport(
                &[TemporalSoftLane::new(0, 1, &lane)],
                &bootstrap(),
                &[0x99; 32],
            )
            .is_err()
        );
    }

    #[test]
    fn corrected_ecc_still_requires_the_public_payload_checksum() {
        let mut frame = encode_payload_frame(&SESSION_ID, &[0x13; 32], &[0x24; 992]).unwrap();
        let checksum_index = frame.len() - 1;
        frame[checksum_index] ^= 1;
        let key = derive_payload_key(&LOCATOR_KEY, &SESSION_ID, &LOCATOR);
        let encoded =
            encode_coded_frame(&frame, &key, InterleaverKind::Payload, PAYLOAD_REPETITIONS)
                .unwrap();
        let lane = hard_llrs(&encoded, 0);
        assert!(matches!(
            decode_payload_transport(
                &[TemporalSoftLane::new(0, 1, &lane)],
                &bootstrap(),
                &LOCATOR_KEY,
            ),
            Err(RobustVideoEccError::Wire(
                RobustVideoWireError::ChecksumMismatch
            ))
        ));
    }

    #[test]
    fn maximum_transport_block_is_bounded_before_signal_embedding() {
        let transport_block = vec![0x46; 64 * 1024];
        let encoded =
            encode_payload_transport(&SESSION_ID, &LOCATOR, &LOCATOR_KEY, &transport_block, &[])
                .unwrap();
        assert_eq!(encoded.source_bytes(), 65_584);
        assert_eq!(encoded.symbols_per_lane(), 1_200_396);
        assert_eq!(encoded.total_symbols(), 2_400_792);
        let lane = hard_llrs(&encoded, 1);
        let recovered = decode_payload_transport(
            &[TemporalSoftLane::new(1, 1, &lane)],
            &RobustVideoBootstrap {
                protected_frame_bytes: 65_584,
                ..bootstrap()
            },
            &LOCATOR_KEY,
        )
        .unwrap();
        assert_eq!(recovered.transport_bytes(), transport_block.len());
        let authenticated = recovered
            .authenticate(|bytes| Ok::<_, ()>(bytes.to_vec()))
            .unwrap();
        assert_eq!(authenticated.payload, transport_block);
        assert_eq!(
            encode_payload_transport(
                &SESSION_ID,
                &LOCATOR,
                &LOCATOR_KEY,
                &[0x46; 64 * 1024 + 1],
                &[],
            ),
            Err(RobustVideoEccError::Wire(
                RobustVideoWireError::ResourceLimit
            ))
        );
    }

    #[test]
    fn malformed_temporal_contract_fails_before_decode() {
        let encoded = encode_bootstrap_transport(&bootstrap()).unwrap();
        let lane = hard_llrs(&encoded, 0);
        assert_eq!(
            decode_bootstrap_transport(&[
                TemporalSoftLane::new(0, 1, &lane),
                TemporalSoftLane::new(0, 1, &lane),
            ]),
            Err(RobustVideoEccError::InvalidInput)
        );
        assert_eq!(
            encode_payload_transport(
                &SESSION_ID,
                &[0; LOCATOR_DESCRIPTOR_BYTES],
                &LOCATOR_KEY,
                &[0x47; 32],
                &[0x58; 992],
            ),
            Err(RobustVideoEccError::Wire(
                RobustVideoWireError::InvalidField
            ))
        );
    }
}
