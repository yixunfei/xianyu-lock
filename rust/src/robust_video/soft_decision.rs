//! Bounded soft-symbol and temporal-lane combination contract.

pub(crate) const MAX_ABS_LLR: i16 = 4096;
pub(crate) const MAX_LANE_WEIGHT: u8 = 16;
pub(crate) const RS_ERASURE_LLR_THRESHOLD: u16 = 512;

#[derive(Clone, Copy, Debug)]
pub struct TemporalSoftLane<'a> {
    lane_index: u8,
    weight: u8,
    llrs: &'a [i16],
}

impl<'a> TemporalSoftLane<'a> {
    pub fn new(lane_index: u8, weight: u8, llrs: &'a [i16]) -> Self {
        Self {
            lane_index,
            weight,
            llrs,
        }
    }

    pub const fn lane_index(self) -> u8 {
        self.lane_index
    }

    pub const fn weight(self) -> u8 {
        self.weight
    }

    pub const fn llrs(self) -> &'a [i16] {
        self.llrs
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SoftDecisionError {
    InvalidLaneCount,
    InvalidLaneIndex,
    DuplicateLane,
    InvalidWeight,
    InvalidLength,
    InvalidLlr,
}

pub(crate) fn combine_temporal_lanes(
    lanes: &[TemporalSoftLane<'_>],
    expected_repetitions: u8,
    expected_symbols: usize,
) -> Result<Vec<i16>, SoftDecisionError> {
    validate_lanes(lanes, expected_repetitions, expected_symbols)?;
    let mut combined = Vec::with_capacity(expected_symbols);
    for symbol_index in 0..expected_symbols {
        let mut weighted_sum = 0_i32;
        let mut observed_weight = 0_i32;
        for lane in lanes {
            let llr = lane.llrs[symbol_index];
            if llr == 0 {
                continue;
            }
            let weight = i32::from(lane.weight);
            weighted_sum += i32::from(llr) * weight;
            observed_weight += weight;
        }
        let averaged = if observed_weight == 0 {
            0
        } else {
            weighted_sum / observed_weight
        };
        combined.push(averaged.clamp(-i32::from(MAX_ABS_LLR), i32::from(MAX_ABS_LLR)) as i16);
    }
    Ok(combined)
}

fn validate_lanes(
    lanes: &[TemporalSoftLane<'_>],
    expected_repetitions: u8,
    expected_symbols: usize,
) -> Result<(), SoftDecisionError> {
    if lanes.is_empty() || lanes.len() > usize::from(expected_repetitions) {
        return Err(SoftDecisionError::InvalidLaneCount);
    }
    let mut observed = 0_u8;
    for lane in lanes {
        if lane.lane_index >= expected_repetitions {
            return Err(SoftDecisionError::InvalidLaneIndex);
        }
        let lane_mask = 1_u8 << lane.lane_index;
        if observed & lane_mask != 0 {
            return Err(SoftDecisionError::DuplicateLane);
        }
        observed |= lane_mask;
        if lane.weight == 0 || lane.weight > MAX_LANE_WEIGHT {
            return Err(SoftDecisionError::InvalidWeight);
        }
        if lane.llrs.len() != expected_symbols {
            return Err(SoftDecisionError::InvalidLength);
        }
        if lane
            .llrs
            .iter()
            .any(|llr| !(-MAX_ABS_LLR..=MAX_ABS_LLR).contains(llr))
        {
            return Err(SoftDecisionError::InvalidLlr);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporal_lanes_are_weighted_and_missing_lanes_are_allowed() {
        let weak = [-4096, 1024, 0];
        let strong = [4096, 4096, -4096];
        let combined = combine_temporal_lanes(
            &[
                TemporalSoftLane::new(0, 1, &weak),
                TemporalSoftLane::new(1, 3, &strong),
            ],
            2,
            3,
        )
        .unwrap();
        assert_eq!(combined, [2048, 3328, -4096]);
        assert_eq!(
            combine_temporal_lanes(&[TemporalSoftLane::new(1, 2, &strong)], 2, 3).unwrap(),
            strong
        );
    }

    #[test]
    fn temporal_lane_contract_rejects_ambiguous_or_unbounded_inputs() {
        let symbols = [0, 1];
        assert_eq!(
            combine_temporal_lanes(
                &[
                    TemporalSoftLane::new(0, 1, &symbols),
                    TemporalSoftLane::new(0, 1, &symbols),
                ],
                2,
                2,
            ),
            Err(SoftDecisionError::DuplicateLane)
        );
        assert_eq!(
            combine_temporal_lanes(&[TemporalSoftLane::new(2, 1, &symbols)], 2, 2),
            Err(SoftDecisionError::InvalidLaneIndex)
        );
        assert_eq!(
            combine_temporal_lanes(&[TemporalSoftLane::new(0, 17, &symbols)], 2, 2),
            Err(SoftDecisionError::InvalidWeight)
        );
        assert_eq!(
            combine_temporal_lanes(&[TemporalSoftLane::new(0, 1, &[4097])], 2, 1),
            Err(SoftDecisionError::InvalidLlr)
        );
    }
}
