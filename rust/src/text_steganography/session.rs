use std::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::distribution::IntegerDistribution;
use super::operation::{NoopOperationControl, OperationControl, OperationPhase};
use super::resource::Resource;
use super::rewrite::{CarrierError, PreparedCarrier, RewriteModel};
use super::sparse_coupling::{
    CandidateState, DecoderStep, recover_rank, select_candidates, validate_count,
};

const KEY_DERIVATION_DOMAIN: &[u8] = b"cvt/text-steganography/document-key/v1\0";
const SELECT_DOMAIN: &[u8] = b"cvt/text-steganography/select/v1\0";
const SAMPLE_DOMAIN: &[u8] = b"cvt/text-steganography/sample/v1\0";
pub(crate) const MAX_CARRIERS_PER_BATCH: usize = 24 * 1024;

type HmacSha256 = Hmac<Sha256>;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DocumentSamplingKey {
    selector: [u8; 32],
    sampler: [u8; 32],
}

impl DocumentSamplingKey {
    pub fn derive(
        master_key: &[u8; 32],
        document_binding: &[u8; 32],
        resource: &Resource<'_>,
    ) -> Result<Self, SessionError> {
        let mut info = Vec::with_capacity(
            KEY_DERIVATION_DOMAIN.len()
                + resource.profile_id().len()
                + resource.policy_id().len()
                + 34,
        );
        info.extend_from_slice(KEY_DERIVATION_DOMAIN);
        append_field(&mut info, resource.profile_id().as_bytes());
        append_field(&mut info, resource.policy_id().as_bytes());
        append_field(&mut info, document_binding);
        let mut material = [0_u8; 64];
        Hkdf::<Sha256>::new(Some(resource.sha256()), master_key)
            .expand(&info, &mut material)
            .map_err(|_| SessionError::KeyDerivation)?;
        let mut selector = [0_u8; 32];
        let mut sampler = [0_u8; 32];
        selector.copy_from_slice(&material[..32]);
        sampler.copy_from_slice(&material[32..]);
        material.zeroize();
        Ok(Self { selector, sampler })
    }

    pub(crate) fn selector_word(&self, carrier_index: usize, canonical: &str) -> u64 {
        prf_word(
            &self.selector,
            SELECT_DOMAIN,
            carrier_index,
            &[canonical.as_bytes()],
        )
    }

    fn sample_word(
        &self,
        carrier_index: usize,
        canonical: &str,
        slot_identity: &str,
        state_key: &str,
    ) -> u64 {
        prf_word(
            &self.sampler,
            SAMPLE_DOMAIN,
            carrier_index,
            &[
                canonical.as_bytes(),
                slot_identity.as_bytes(),
                state_key.as_bytes(),
            ],
        )
    }
}

impl fmt::Debug for DocumentSamplingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DocumentSamplingKey([REDACTED])")
    }
}

pub struct RankCodec<'a> {
    model: RewriteModel<'a>,
}

impl<'a> RankCodec<'a> {
    pub const fn new(resource: Resource<'a>) -> Self {
        Self {
            model: RewriteModel::new(resource),
        }
    }

    pub const fn resource(&self) -> &Resource<'a> {
        self.model.resource()
    }

    pub fn derive_document_key(
        &self,
        master_key: &[u8; 32],
        document_binding: &[u8; 32],
    ) -> Result<DocumentSamplingKey, SessionError> {
        DocumentSamplingKey::derive(master_key, document_binding, self.resource())
    }

    pub fn ordinary_rewrite(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
    ) -> Result<EncodeResult, SessionError> {
        self.ordinary_rewrite_at_offset(carriers, key, 0)
    }

    pub fn encode_rank(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        rank: u64,
    ) -> Result<EncodeResult, SessionError> {
        self.encode_rank_at_offset(carriers, key, candidate_count, rank, 0)
    }

    pub(crate) fn ordinary_rewrite_at_offset(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        carrier_index_offset: usize,
    ) -> Result<EncodeResult, SessionError> {
        self.ordinary_rewrite_at_offset_with_control(
            carriers,
            key,
            carrier_index_offset,
            &NoopOperationControl,
        )
    }

    pub(crate) fn ordinary_rewrite_at_offset_with_control(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        carrier_index_offset: usize,
        control: &dyn OperationControl,
    ) -> Result<EncodeResult, SessionError> {
        self.encode_rank_at_offset_with_control(
            carriers,
            key,
            1,
            0,
            carrier_index_offset,
            OperationPhase::Tail,
            control,
        )
    }

    pub(crate) fn surface_fingerprint(
        &self,
        carrier: &str,
        key: &DocumentSamplingKey,
        carrier_index: usize,
    ) -> Result<[u8; 32], SessionError> {
        let parsed = self
            .model
            .parse(carrier)
            .map_err(|error| SessionError::Carrier {
                index: carrier_index,
                error,
            })?;
        let selector = key.selector_word(carrier_index, &parsed.canonical);
        Ok(self
            .model
            .surface_fingerprint(parsed, selector, carrier_index))
    }

    pub(crate) fn encode_rank_at_offset(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        rank: u64,
        carrier_index_offset: usize,
    ) -> Result<EncodeResult, SessionError> {
        self.encode_rank_at_offset_with_control(
            carriers,
            key,
            candidate_count,
            rank,
            carrier_index_offset,
            OperationPhase::Rank,
            &NoopOperationControl,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn encode_rank_at_offset_with_control(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        rank: u64,
        carrier_index_offset: usize,
        phase: OperationPhase,
        control: &dyn OperationControl,
    ) -> Result<EncodeResult, SessionError> {
        self.encode_rank_impl(
            carriers,
            key,
            candidate_count,
            rank,
            carrier_index_offset,
            phase,
            control,
            false,
        )
    }

    /// Encode only through rank convergence; the caller owns the next cursor.
    /// Unlike the CVF1 window API, no ordinary tail is required after the rank.
    pub(crate) fn encode_rank_prefix_with_control(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        rank: u64,
        carrier_index_offset: usize,
        control: &dyn OperationControl,
    ) -> Result<EncodeResult, SessionError> {
        self.encode_rank_impl(
            carriers,
            key,
            candidate_count,
            rank,
            carrier_index_offset,
            OperationPhase::Rank,
            control,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_rank_impl(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        rank: u64,
        carrier_index_offset: usize,
        phase: OperationPhase,
        control: &dyn OperationControl,
        prefix_only: bool,
    ) -> Result<EncodeResult, SessionError> {
        validate_batch(carriers)?;
        let progress_total = carrier_index_offset
            .checked_add(carriers.len())
            .ok_or(SessionError::CarrierCount)?;
        let mut candidates = CandidateState::new(candidate_count, rank)
            .map_err(|_| invalid_candidate_error(candidate_count, rank))?;
        let mut output = Vec::with_capacity(carriers.len());
        let mut eligible_carriers = 0_usize;
        let mut payload_carriers = 0_usize;
        for (index, carrier) in carriers.iter().enumerate() {
            let global_index = carrier_index_offset
                .checked_add(index)
                .ok_or(SessionError::CarrierCount)?;
            control
                .checkpoint(phase, global_index, progress_total)
                .map_err(|_| SessionError::Cancelled)?;
            let (selector, prepared) = self.prepare(carrier, key, global_index)?;
            let Some((slot, state)) = prepared.eligible() else {
                output.push(carrier.clone());
                continue;
            };
            eligible_carriers += 1;
            let random = key.sample_word(
                global_index,
                &prepared.canonical,
                &slot.identity,
                state.key(),
            );
            let distribution = IntegerDistribution::from_state(state);
            let active = candidates.count() > 1;
            let sampled_value = if active {
                candidates.rotated(random)
            } else {
                random
            };
            let symbol = distribution.sample(sampled_value);
            output.push(
                self.model
                    .emit_verified(&prepared, selector, symbol)
                    .map_err(|error| SessionError::Carrier {
                        index: global_index,
                        error,
                    })?,
            );
            if active {
                let interval = distribution
                    .interval(symbol)
                    .ok_or(SessionError::IntegerInvariant)?;
                let selection = select_candidates(candidates.count(), random, interval)
                    .map_err(|_| SessionError::IntegerInvariant)?;
                (candidates, _) = candidates
                    .advance(selection)
                    .map_err(|_| SessionError::IntegerInvariant)?;
                if candidates.count() == 1 {
                    payload_carriers = index + 1;
                    if prefix_only {
                        break;
                    }
                }
            }
        }
        let completed = if prefix_only {
            carrier_index_offset
                .checked_add(payload_carriers)
                .ok_or(SessionError::CarrierCount)?
        } else {
            progress_total
        };
        control
            .checkpoint(phase, completed, progress_total)
            .map_err(|_| SessionError::Cancelled)?;
        if candidates.count() != 1 {
            return Err(SessionError::CapacityExhausted {
                remaining_candidates: candidates.count(),
                eligible_carriers,
            });
        }
        Ok(EncodeResult {
            carriers: output,
            payload_carriers,
            eligible_carriers,
        })
    }

    pub fn decode_rank(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
    ) -> Result<DecodeResult, SessionError> {
        self.decode_rank_at_offset(carriers, key, candidate_count, 0)
    }

    pub(crate) fn decode_rank_at_offset(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        carrier_index_offset: usize,
    ) -> Result<DecodeResult, SessionError> {
        self.decode_rank_at_offset_with_control(
            carriers,
            key,
            candidate_count,
            carrier_index_offset,
            OperationPhase::Rank,
            &NoopOperationControl,
        )
    }

    pub(crate) fn decode_rank_at_offset_with_control(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        carrier_index_offset: usize,
        phase: OperationPhase,
        control: &dyn OperationControl,
    ) -> Result<DecodeResult, SessionError> {
        self.decode_rank_impl(
            carriers,
            key,
            candidate_count,
            carrier_index_offset,
            phase,
            control,
            false,
        )
    }

    pub(crate) fn decode_rank_prefix_with_control(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        carrier_index_offset: usize,
        control: &dyn OperationControl,
    ) -> Result<DecodeResult, SessionError> {
        self.decode_rank_impl(
            carriers,
            key,
            candidate_count,
            carrier_index_offset,
            OperationPhase::Rank,
            control,
            true,
        )
    }

    pub(crate) fn verify_ordinary_tail_with_control(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        carrier_index_offset: usize,
        control: &dyn OperationControl,
    ) -> Result<DecodeResult, SessionError> {
        self.decode_rank_impl(
            carriers,
            key,
            1,
            carrier_index_offset,
            OperationPhase::Tail,
            control,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_rank_impl(
        &self,
        carriers: &[String],
        key: &DocumentSamplingKey,
        candidate_count: u64,
        carrier_index_offset: usize,
        phase: OperationPhase,
        control: &dyn OperationControl,
        prefix_only: bool,
    ) -> Result<DecodeResult, SessionError> {
        validate_batch(carriers)?;
        let progress_total = carrier_index_offset
            .checked_add(carriers.len())
            .ok_or(SessionError::CarrierCount)?;
        validate_count(candidate_count).map_err(|_| invalid_candidate_error(candidate_count, 0))?;
        let mut remaining = candidate_count;
        let mut history = Vec::<DecoderStep>::new();
        let mut eligible_carriers = 0_usize;
        let mut payload_carriers = 0_usize;
        for (index, carrier) in carriers.iter().enumerate() {
            let global_index = carrier_index_offset
                .checked_add(index)
                .ok_or(SessionError::CarrierCount)?;
            control
                .checkpoint(phase, global_index, progress_total)
                .map_err(|_| SessionError::Cancelled)?;
            let (_, prepared) = self.prepare(carrier, key, global_index)?;
            let Some((slot, state)) = prepared.eligible() else {
                continue;
            };
            eligible_carriers += 1;
            let random = key.sample_word(
                global_index,
                &prepared.canonical,
                &slot.identity,
                state.key(),
            );
            let distribution = IntegerDistribution::from_state(state);
            if remaining == 1 {
                if distribution.sample(random) != slot.variant_id {
                    return Err(SessionError::OrdinaryTailMismatch {
                        index: global_index,
                    });
                }
                continue;
            }
            let interval = distribution
                .interval(slot.variant_id)
                .ok_or(SessionError::IntegerInvariant)?;
            let selection = select_candidates(remaining, random, interval)
                .map_err(|_| SessionError::IntegerInvariant)?;
            if selection.count == 0 {
                return Err(SessionError::ImpossibleObservation {
                    index: global_index,
                });
            }
            history.push(DecoderStep {
                previous_count: remaining,
                selected_start: selection.start,
                selected_count: selection.count,
            });
            remaining = selection.count;
            if remaining == 1 {
                payload_carriers = index + 1;
                if prefix_only {
                    break;
                }
            }
        }
        let completed = if prefix_only {
            carrier_index_offset
                .checked_add(payload_carriers)
                .ok_or(SessionError::CarrierCount)?
        } else {
            progress_total
        };
        control
            .checkpoint(phase, completed, progress_total)
            .map_err(|_| SessionError::Cancelled)?;
        if remaining != 1 {
            return Err(SessionError::CapacityExhausted {
                remaining_candidates: remaining,
                eligible_carriers,
            });
        }
        let rank = recover_rank(&history).map_err(|_| SessionError::IntegerInvariant)?;
        Ok(DecodeResult {
            rank,
            payload_carriers,
            eligible_carriers,
        })
    }

    pub(crate) fn expected_capacity_q16_at_offset_with_control(
        &self,
        carriers: &[String],
        carrier_index_offset: usize,
        control: &dyn OperationControl,
    ) -> Result<u64, SessionError> {
        validate_batch(carriers)?;
        let progress_total = carrier_index_offset
            .checked_add(carriers.len())
            .ok_or(SessionError::CarrierCount)?;
        let mut capacity_q16 = 0_u64;
        for (index, carrier) in carriers.iter().enumerate() {
            let global_index = carrier_index_offset
                .checked_add(index)
                .ok_or(SessionError::CarrierCount)?;
            control
                .checkpoint(OperationPhase::Admission, global_index, progress_total)
                .map_err(|_| SessionError::Cancelled)?;
            let worst_weight =
                self.model
                    .capacity_weight(carrier)
                    .map_err(|error| SessionError::Carrier {
                        index: global_index,
                        error,
                    })?;
            if let Some(weight) = worst_weight {
                capacity_q16 = capacity_q16
                    .checked_add(min_entropy_q16(weight))
                    .ok_or(SessionError::IntegerInvariant)?;
            }
        }
        control
            .checkpoint(OperationPhase::Admission, progress_total, progress_total)
            .map_err(|_| SessionError::Cancelled)?;
        Ok(capacity_q16)
    }

    fn prepare<'text>(
        &self,
        carrier: &'text str,
        key: &DocumentSamplingKey,
        index: usize,
    ) -> Result<(u64, PreparedCarrier<'text, 'a>), SessionError> {
        let parsed = self
            .model
            .parse(carrier)
            .map_err(|error| SessionError::Carrier { index, error })?;
        let selector = key.selector_word(index, &parsed.canonical);
        Ok((selector, self.model.prepare(parsed, selector)))
    }
}

pub(crate) fn validate_batch(carriers: &[String]) -> Result<(), SessionError> {
    if carriers.is_empty() || carriers.len() > MAX_CARRIERS_PER_BATCH {
        return Err(SessionError::CarrierCount);
    }
    Ok(())
}

fn invalid_candidate_error(candidate_count: u64, rank: u64) -> SessionError {
    if candidate_count == 0 || candidate_count > super::MAX_RANK_CANDIDATES {
        SessionError::CandidateCount
    } else if rank >= candidate_count {
        SessionError::RankOutOfRange
    } else {
        SessionError::IntegerInvariant
    }
}

pub(crate) fn min_entropy_q16(max_weight: u32) -> u64 {
    assert!(max_weight > 0);
    let exact = -(f64::from(max_weight) / 4_294_967_296.0).log2() * 65_536.0;
    // At this scale, libm representation and rounding are far below one Q16
    // unit. The extra unit for non-powers of two also covers a rounded-up log.
    let conservative = exact.floor() as i64 - i64::from(!max_weight.is_power_of_two());
    conservative.max(0) as u64
}

fn append_field(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

fn prf_word(key: &[u8; 32], domain: &[u8], carrier_index: usize, fields: &[&[u8]]) -> u64 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts a 256-bit key");
    mac.update(domain);
    mac.update(&(carrier_index as u64).to_le_bytes());
    for field in fields {
        mac.update(&(field.len() as u32).to_le_bytes());
        mac.update(field);
    }
    let digest = mac.finalize().into_bytes();
    u64::from_le_bytes(digest[..8].try_into().expect("HMAC output has eight bytes"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeResult {
    pub carriers: Vec<String>,
    pub payload_carriers: usize,
    pub eligible_carriers: usize,
}

/// A recovered Phase 2 rank. This value is not authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeResult {
    pub rank: u64,
    pub payload_carriers: usize,
    pub eligible_carriers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    Cancelled,
    CarrierCount,
    CandidateCount,
    RankOutOfRange,
    KeyDerivation,
    Carrier {
        index: usize,
        error: CarrierError,
    },
    CapacityExhausted {
        remaining_candidates: u64,
        eligible_carriers: usize,
    },
    ImpossibleObservation {
        index: usize,
    },
    OrdinaryTailMismatch {
        index: usize,
    },
    IntegerInvariant,
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Carrier { index, error } => {
                write!(formatter, "carrier {index} is invalid: {error}")
            }
            Self::CapacityExhausted {
                remaining_candidates,
                eligible_carriers,
            } => write!(
                formatter,
                "carrier capacity exhausted with {remaining_candidates} candidates after {eligible_carriers} eligible carriers"
            ),
            Self::ImpossibleObservation { index } => {
                write!(
                    formatter,
                    "carrier {index} is impossible under the keyed coupling"
                )
            }
            Self::OrdinaryTailMismatch { index } => {
                write!(
                    formatter,
                    "carrier {index} does not match the keyed ordinary tail"
                )
            }
            other => write!(formatter, "text-steganography session failed: {other:?}"),
        }
    }
}

impl std::error::Error for SessionError {}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use unicode_normalization::is_nfc;

    use super::*;

    const CANDIDATES: u64 = 1_u64 << 48;
    const RANK: u64 = 0x1234_5678_9abc;

    fn codec_and_key() -> (RankCodec<'static>, DocumentSamplingKey) {
        let codec = RankCodec::new(Resource::bundled().unwrap());
        let key = codec.derive_document_key(&[0x42; 32], &[0x24; 32]).unwrap();
        (codec, key)
    }

    fn carriers(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("API、SDK：第{index}批接口已经完成验证"))
            .collect()
    }

    #[test]
    fn forty_eight_bit_rank_round_trips_and_tail_is_ordinary() {
        let (codec, key) = codec_and_key();
        let input = carriers(512);
        let encoded = codec.encode_rank(&input, &key, CANDIDATES, RANK).unwrap();
        assert!(encoded.payload_carriers > 0);
        assert!(encoded.payload_carriers < encoded.carriers.len());
        assert_eq!(input.len(), encoded.eligible_carriers);
        assert!(encoded.carriers.iter().all(|text| is_nfc(text)));
        let copied: Vec<String> = encoded
            .carriers
            .iter()
            .map(|text| String::from_utf8(text.as_bytes().to_vec()).unwrap())
            .collect();
        let decoded = codec.decode_rank(&copied, &key, CANDIDATES).unwrap();
        assert_eq!(RANK, decoded.rank);
        assert_eq!(encoded.payload_carriers, decoded.payload_carriers);
        assert_eq!(encoded.eligible_carriers, decoded.eligible_carriers);

        let ordinary = codec.ordinary_rewrite(&input, &key).unwrap();
        let rank_one = codec.encode_rank(&input, &key, 1, 0).unwrap();
        assert_eq!(ordinary, rank_one);
        assert_eq!(
            ordinary.carriers[encoded.payload_carriers..],
            encoded.carriers[encoded.payload_carriers..]
        );
    }

    #[test]
    fn deterministic_session_vector_is_architecture_neutral() {
        let (codec, key) = codec_and_key();
        let encoded = codec
            .encode_rank(&carriers(512), &key, CANDIDATES, RANK)
            .unwrap();
        let mut transcript = Sha256::new();
        for carrier in &encoded.carriers {
            transcript.update((carrier.len() as u32).to_le_bytes());
            transcript.update(carrier.as_bytes());
        }
        assert_eq!(
            [
                60, 218, 177, 100, 165, 96, 11, 211, 132, 167, 121, 161, 208, 41, 147, 191, 122,
                210, 104, 204, 42, 175, 212, 136, 59, 94, 50, 174, 217, 122, 121, 41,
            ],
            <[u8; 32]>::from(transcript.finalize())
        );
    }

    #[test]
    fn candidate_rank_boundaries_round_trip() {
        let (codec, key) = codec_and_key();
        let input = carriers(512);
        for rank in [0, 1, CANDIDATES / 2, CANDIDATES - 1] {
            let encoded = codec.encode_rank(&input, &key, CANDIDATES, rank).unwrap();
            let decoded = codec
                .decode_rank(&encoded.carriers, &key, CANDIDATES)
                .unwrap();
            assert_eq!(rank, decoded.rank);
        }
    }

    #[test]
    fn insufficient_capacity_and_invalid_rank_fail_closed() {
        let (codec, key) = codec_and_key();
        assert!(matches!(
            codec.encode_rank(&carriers(1), &key, CANDIDATES, RANK),
            Err(SessionError::CapacityExhausted { .. })
        ));
        assert_eq!(
            Err(SessionError::RankOutOfRange),
            codec.encode_rank(&carriers(4), &key, 4, 4)
        );
        assert_eq!(
            Err(SessionError::CandidateCount),
            codec.decode_rank(&carriers(4), &key, 0)
        );
    }

    #[test]
    fn expected_capacity_uses_public_conservative_fixed_point_entropy() {
        assert_eq!(2_u64 << 16, min_entropy_q16(1_u32 << 30));
        assert_eq!(1_u64 << 16, min_entropy_q16(1_u32 << 31));
        assert_eq!(27_198, min_entropy_q16(3_u32 << 30));
        assert_eq!(0, min_entropy_q16(u32::MAX));
        assert_eq!(1_188_515, min_entropy_q16(14_917));
        for max_weight in [
            3_u32 << 30,
            3_885_922_792,
            (1_u32 << 31) - 1,
            1_u32 << 30,
            14_917,
            1,
        ] {
            let actual = min_entropy_q16(max_weight);
            let exact = -(f64::from(max_weight) / 4_294_967_296.0).log2() * 65_536.0;
            assert!(actual as f64 <= exact + 1e-6);
            assert!((exact - actual as f64) < 2.0 + 1e-6);
        }

        let codec = RankCodec::new(Resource::bundled().unwrap());
        let capacity = codec
            .expected_capacity_q16_at_offset_with_control(&carriers(512), 0, &NoopOperationControl)
            .unwrap();
        assert!(capacity >= 48_u64 << 16);

        let low_capacity = vec!["fix(api): 修复 API解析边界逻辑".to_owned(); 512];
        let capacity = codec
            .expected_capacity_q16_at_offset_with_control(&low_capacity, 0, &NoopOperationControl)
            .unwrap();
        assert!(capacity < 48_u64 << 16);
    }

    #[test]
    fn wrong_key_or_tail_change_never_returns_the_expected_rank() {
        let (codec, key) = codec_and_key();
        let encoded = codec
            .encode_rank(&carriers(512), &key, CANDIDATES, RANK)
            .unwrap();
        let wrong_key = codec.derive_document_key(&[0x43; 32], &[0x24; 32]).unwrap();
        if let Ok(result) = codec.decode_rank(&encoded.carriers, &wrong_key, CANDIDATES) {
            assert_ne!(RANK, result.rank);
        }

        let mut changed = encoded.carriers.clone();
        let tail = changed.last_mut().unwrap();
        if tail.ends_with('。') {
            tail.pop();
        } else {
            tail.push('。');
        }
        assert!(matches!(
            codec.decode_rank(&changed, &key, CANDIDATES),
            Err(SessionError::OrdinaryTailMismatch { .. })
        ));
    }
}
