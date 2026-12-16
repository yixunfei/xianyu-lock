//! Public recovery errors, authentication boundary semantics, and QA-only BER.

use super::RobustVideoEccError;
use super::luma_candidates::LumaCandidateError;
use super::luma_qim::LumaQimError;
use super::temporal_merge::TemporalMergeError;
use super::temporal_schedule::TemporalScheduleError;
use crate::robust_video_wire::RobustVideoWireError;

const MIN_LLR: i16 = -4_096;
const MAX_LLR: i16 = 4_096;
const RATE_SCALE_PPM: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobustVideoPublicError {
    InvalidCarrier,
    ResourceLimit,
    Unavailable,
    PayloadUnavailable,
    OperationFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobustVideoStatsError {
    InvalidInput,
    ResourceLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RobustVideoSignalErrorStats {
    pub total_symbols: usize,
    pub observed_symbols: usize,
    pub unknown_symbols: usize,
    pub hard_errors: usize,
    pub hard_ber_ppm: Option<u32>,
    pub erasure_rate_ppm: u32,
    pub mean_absolute_llr: u16,
}

pub fn compare_signal_symbols(
    expected_bits: &[u8],
    observed_llrs: &[i16],
) -> Result<RobustVideoSignalErrorStats, RobustVideoStatsError> {
    if expected_bits.is_empty() || expected_bits.len() != observed_llrs.len() {
        return Err(RobustVideoStatsError::InvalidInput);
    }
    let mut observed_symbols = 0_usize;
    let mut unknown_symbols = 0_usize;
    let mut hard_errors = 0_usize;
    let mut absolute_llr_sum = 0_u64;
    for (&expected, &llr) in expected_bits.iter().zip(observed_llrs) {
        if expected > 1 || !(MIN_LLR..=MAX_LLR).contains(&llr) {
            return Err(RobustVideoStatsError::InvalidInput);
        }
        if llr == 0 {
            unknown_symbols += 1;
            continue;
        }
        observed_symbols += 1;
        absolute_llr_sum = absolute_llr_sum
            .checked_add(u64::from(llr.unsigned_abs()))
            .ok_or(RobustVideoStatsError::ResourceLimit)?;
        let observed = u8::from(llr > 0);
        hard_errors += usize::from(observed != expected);
    }
    let hard_ber_ppm = if observed_symbols == 0 {
        None
    } else {
        Some(rate_ppm(hard_errors, observed_symbols)?)
    };
    let mean_absolute_llr = if observed_symbols == 0 {
        0
    } else {
        u16::try_from(absolute_llr_sum / observed_symbols as u64)
            .map_err(|_| RobustVideoStatsError::ResourceLimit)?
    };
    Ok(RobustVideoSignalErrorStats {
        total_symbols: expected_bits.len(),
        observed_symbols,
        unknown_symbols,
        hard_errors,
        hard_ber_ppm,
        erasure_rate_ppm: rate_ppm(unknown_symbols, expected_bits.len())?,
        mean_absolute_llr,
    })
}

fn rate_ppm(numerator: usize, denominator: usize) -> Result<u32, RobustVideoStatsError> {
    if denominator == 0 || numerator > denominator {
        return Err(RobustVideoStatsError::InvalidInput);
    }
    let scaled = u64::try_from(numerator)
        .map_err(|_| RobustVideoStatsError::ResourceLimit)?
        .checked_mul(RATE_SCALE_PPM)
        .ok_or(RobustVideoStatsError::ResourceLimit)?;
    u32::try_from(scaled / denominator as u64).map_err(|_| RobustVideoStatsError::ResourceLimit)
}

impl From<LumaCandidateError> for RobustVideoPublicError {
    fn from(error: LumaCandidateError) -> Self {
        match error {
            LumaCandidateError::ResourceLimit | LumaCandidateError::CounterOverflow => {
                Self::ResourceLimit
            }
            LumaCandidateError::InvalidDimensions
            | LumaCandidateError::InvalidStride
            | LumaCandidateError::InvalidLength
            | LumaCandidateError::GeometryMismatch => Self::InvalidCarrier,
        }
    }
}

impl From<LumaQimError> for RobustVideoPublicError {
    fn from(error: LumaQimError) -> Self {
        match error {
            LumaQimError::ResourceLimit => Self::ResourceLimit,
            LumaQimError::DistortionBudget | LumaQimError::SignalUnstable => Self::OperationFailed,
            LumaQimError::InvalidInput
            | LumaQimError::GeometryMismatch
            | LumaQimError::CandidateOutOfRange => Self::InvalidCarrier,
        }
    }
}

impl From<TemporalScheduleError> for RobustVideoPublicError {
    fn from(error: TemporalScheduleError) -> Self {
        match error {
            TemporalScheduleError::InvalidInput => Self::InvalidCarrier,
            TemporalScheduleError::ResourceLimit => Self::ResourceLimit,
            TemporalScheduleError::InsufficientCandidates
            | TemporalScheduleError::InsufficientDuration => Self::Unavailable,
        }
    }
}

impl From<RobustVideoWireError> for RobustVideoPublicError {
    fn from(error: RobustVideoWireError) -> Self {
        match error {
            RobustVideoWireError::ResourceLimit => Self::ResourceLimit,
            _ => Self::PayloadUnavailable,
        }
    }
}

impl From<RobustVideoEccError> for RobustVideoPublicError {
    fn from(error: RobustVideoEccError) -> Self {
        match error {
            RobustVideoEccError::ResourceLimit => Self::ResourceLimit,
            RobustVideoEccError::DependencyFailure => Self::OperationFailed,
            RobustVideoEccError::InvalidInput => Self::InvalidCarrier,
            RobustVideoEccError::TooManyErasures | RobustVideoEccError::Uncorrectable => {
                Self::PayloadUnavailable
            }
            RobustVideoEccError::Wire(error) => error.into(),
        }
    }
}

impl From<TemporalMergeError> for RobustVideoPublicError {
    fn from(error: TemporalMergeError) -> Self {
        match error {
            TemporalMergeError::InvalidInput => Self::InvalidCarrier,
            TemporalMergeError::ResourceLimit => Self::ResourceLimit,
            TemporalMergeError::BootstrapNotFound => Self::PayloadUnavailable,
            TemporalMergeError::Schedule(error) => error.into(),
            TemporalMergeError::Ecc(error) => error.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_error_stats_separate_hard_errors_and_erasures() {
        let stats =
            compare_signal_symbols(&[0, 1, 0, 1, 1], &[-4_096, 2_048, 1_024, 0, -512]).unwrap();
        assert_eq!(
            stats,
            RobustVideoSignalErrorStats {
                total_symbols: 5,
                observed_symbols: 4,
                unknown_symbols: 1,
                hard_errors: 2,
                hard_ber_ppm: Some(500_000),
                erasure_rate_ppm: 200_000,
                mean_absolute_llr: 1_920,
            }
        );
    }

    #[test]
    fn all_unknown_symbols_have_no_claimed_ber() {
        let stats = compare_signal_symbols(&[0, 1, 1], &[0, 0, 0]).unwrap();
        assert_eq!(stats.hard_ber_ppm, None);
        assert_eq!(stats.erasure_rate_ppm, 1_000_000);
        assert_eq!(stats.mean_absolute_llr, 0);
    }

    #[test]
    fn malformed_stats_inputs_fail_closed() {
        assert_eq!(
            compare_signal_symbols(&[], &[]),
            Err(RobustVideoStatsError::InvalidInput)
        );
        assert_eq!(
            compare_signal_symbols(&[2], &[1]),
            Err(RobustVideoStatsError::InvalidInput)
        );
        assert_eq!(
            compare_signal_symbols(&[1], &[4_097]),
            Err(RobustVideoStatsError::InvalidInput)
        );
    }

    #[test]
    fn detailed_failures_collapse_to_stable_public_errors() {
        assert_eq!(
            RobustVideoPublicError::from(TemporalMergeError::BootstrapNotFound),
            RobustVideoPublicError::PayloadUnavailable
        );
        assert_eq!(
            RobustVideoPublicError::from(RobustVideoEccError::Uncorrectable),
            RobustVideoPublicError::PayloadUnavailable
        );
        assert_eq!(
            RobustVideoPublicError::from(RobustVideoWireError::ChecksumMismatch),
            RobustVideoPublicError::PayloadUnavailable
        );
    }
}
