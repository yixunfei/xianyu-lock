use std::fmt;

use super::MAX_RANK_CANDIDATES;
use super::distribution::RingInterval;

const RING_MODULUS: u128 = 1_u128 << 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CandidateState {
    count: u64,
    rank: u64,
}

impl CandidateState {
    pub(crate) fn new(count: u64, rank: u64) -> Result<Self, CouplingError> {
        validate_count(count)?;
        if rank >= count {
            return Err(CouplingError::RankOutOfRange);
        }
        Ok(Self { count, rank })
    }

    pub(crate) const fn count(self) -> u64 {
        self.count
    }

    pub(crate) fn rotated(self, random: u64) -> u64 {
        let offset = candidate_offset(RING_MODULUS, self.count, self.rank) as u64;
        random.wrapping_add(offset)
    }

    pub(crate) fn advance(
        self,
        selection: CandidateSelection,
    ) -> Result<(Self, DecoderStep), CouplingError> {
        if selection.count == 0 || selection.count > self.count || selection.start >= self.count {
            return Err(CouplingError::InvalidSelection);
        }
        let next_rank = (self.rank + self.count - selection.start) % self.count;
        if next_rank >= selection.count {
            return Err(CouplingError::ObservationExcludesRank);
        }
        Ok((
            Self {
                count: selection.count,
                rank: next_rank,
            },
            DecoderStep {
                previous_count: self.count,
                selected_start: selection.start,
                selected_count: selection.count,
            },
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CandidateSelection {
    pub(crate) start: u64,
    pub(crate) count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecoderStep {
    pub(crate) previous_count: u64,
    pub(crate) selected_start: u64,
    pub(crate) selected_count: u64,
}

pub(crate) fn validate_count(count: u64) -> Result<(), CouplingError> {
    if count == 0 {
        return Err(CouplingError::EmptyCandidateSet);
    }
    if count > MAX_RANK_CANDIDATES {
        return Err(CouplingError::CandidateLimit);
    }
    Ok(())
}

pub(crate) fn select_candidates(
    count: u64,
    random: u64,
    interval: RingInterval,
) -> Result<CandidateSelection, CouplingError> {
    validate_count(count)?;
    select_with_modulus(RING_MODULUS, count, u128::from(random), interval)
}

pub(crate) fn recover_rank(history: &[DecoderStep]) -> Result<u64, CouplingError> {
    let mut rank = 0_u64;
    for step in history.iter().rev() {
        if step.previous_count == 0
            || step.selected_count == 0
            || step.selected_count > step.previous_count
            || step.selected_start >= step.previous_count
            || rank >= step.selected_count
        {
            return Err(CouplingError::InvalidHistory);
        }
        rank = (step.selected_start + rank) % step.previous_count;
    }
    Ok(rank)
}

fn select_with_modulus(
    modulus: u128,
    count: u64,
    random: u128,
    interval: RingInterval,
) -> Result<CandidateSelection, CouplingError> {
    if modulus < 2 || !modulus.is_power_of_two() || u128::from(count) > modulus {
        return Err(CouplingError::InvalidRing);
    }
    if random >= modulus || interval.start >= interval.end || interval.end > modulus {
        return Err(CouplingError::InvalidInterval);
    }
    if interval.width() == modulus {
        return Ok(CandidateSelection { start: 0, count });
    }

    let shifted_start = (interval.start + modulus - random) % modulus;
    let shifted_end = shifted_start + interval.width();
    if shifted_end <= modulus {
        Ok(linear_selection(modulus, count, shifted_start, shifted_end))
    } else {
        Ok(wrapped_selection(
            modulus,
            count,
            shifted_start,
            shifted_end - modulus,
        ))
    }
}

fn candidate_offset(modulus: u128, count: u64, rank: u64) -> u128 {
    u128::from(rank) * modulus / u128::from(count)
}

fn linear_selection(modulus: u128, count: u64, start: u128, end: u128) -> CandidateSelection {
    let first = ceil_scaled(start, count, modulus);
    let after_last = ceil_scaled(end, count, modulus);
    let selected_count = after_last - first;
    CandidateSelection {
        start: if selected_count > 0 && first == count {
            0
        } else {
            first
        },
        count: selected_count,
    }
}

fn wrapped_selection(
    modulus: u128,
    count: u64,
    tail_start: u128,
    head_end: u128,
) -> CandidateSelection {
    let first_tail = ceil_scaled(tail_start, count, modulus);
    let tail_count = count - first_tail;
    let head_count = ceil_scaled(head_end, count, modulus);
    CandidateSelection {
        start: if tail_count == 0 { 0 } else { first_tail },
        count: tail_count + head_count,
    }
}

fn ceil_scaled(value: u128, count: u64, modulus: u128) -> u64 {
    if value == 0 {
        return 0;
    }
    (value * u128::from(count)).div_ceil(modulus) as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CouplingError {
    EmptyCandidateSet,
    CandidateLimit,
    RankOutOfRange,
    InvalidRing,
    InvalidInterval,
    InvalidSelection,
    ObservationExcludesRank,
    InvalidHistory,
}

impl fmt::Display for CouplingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CouplingError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_form_selection_matches_enumeration_on_small_rings() {
        for modulus in [2_u128, 4, 8, 16, 32] {
            for count in 1..=modulus as u64 {
                for random in 0..modulus {
                    for start in 0..modulus {
                        for end in start + 1..=modulus {
                            let interval = RingInterval { start, end };
                            let actual =
                                select_with_modulus(modulus, count, random, interval).unwrap();
                            let expected: Vec<u64> = (0..count)
                                .filter(|rank| {
                                    let value = (random + candidate_offset(modulus, count, *rank))
                                        % modulus;
                                    interval.contains(value)
                                })
                                .collect();
                            let mut selected: Vec<u64> = (0..actual.count)
                                .map(|offset| (actual.start + offset) % count)
                                .collect();
                            selected.sort_unstable();
                            assert_eq!(expected, selected);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn every_fixed_rank_has_exactly_the_ordinary_partition_marginal() {
        let modulus = 256_u128;
        let intervals = [
            RingInterval { start: 0, end: 7 },
            RingInterval { start: 7, end: 81 },
            RingInterval {
                start: 81,
                end: modulus,
            },
        ];
        for count in 1..=64_u64 {
            for rank in 0..count {
                let offset = candidate_offset(modulus, count, rank);
                let mut frequencies = [0_u128; 3];
                for random in 0..modulus {
                    let value = (random + offset) % modulus;
                    let symbol = intervals
                        .iter()
                        .position(|interval| interval.contains(value))
                        .unwrap();
                    frequencies[symbol] += 1;
                }
                assert_eq!(
                    intervals.map(RingInterval::width),
                    frequencies,
                    "count={count} rank={rank}"
                );
            }
        }
    }

    #[test]
    fn one_step_reindexing_preserves_every_included_rank() {
        let interval = RingInterval {
            start: 3_u128 << 60,
            end: 11_u128 << 60,
        };
        for count in [2_u64, 3, 17, 257, 1_u64 << 48] {
            for rank in [0, count / 2, count - 1] {
                let state = CandidateState::new(count, rank).unwrap();
                let random = rank.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                let value = state.rotated(random);
                let observed = if interval.contains(u128::from(value)) {
                    interval
                } else {
                    RingInterval {
                        start: 0,
                        end: 1_u128 << 64,
                    }
                };
                let selection = select_candidates(count, random, observed).unwrap();
                let (next, step) = state.advance(selection).unwrap();
                assert!(next.count() >= 1);
                assert_eq!(
                    rank,
                    (step.selected_start + next.rank) % step.previous_count
                );
            }
        }
    }
}
