use super::resource::StateView;

const WEIGHT_RING_SIZE: u64 = 1_u64 << 32;
const WEIGHT_TO_SAMPLE_SHIFT: u32 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingInterval {
    pub(crate) start: u128,
    pub(crate) end: u128,
}

impl RingInterval {
    pub(crate) const fn width(self) -> u128 {
        self.end - self.start
    }

    #[cfg(test)]
    pub(crate) const fn contains(self, value: u128) -> bool {
        self.start <= value && value < self.end
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct IntegerDistribution {
    weights: [u32; 4],
    len: usize,
}

impl IntegerDistribution {
    pub(crate) fn from_state(state: StateView<'_>) -> Self {
        Self {
            weights: state.weights_array(),
            len: state.variant_count(),
        }
    }

    pub(crate) fn sample(self, random: u64) -> usize {
        let quantile = random >> WEIGHT_TO_SAMPLE_SHIFT;
        let mut cumulative = 0_u64;
        for index in 0..self.len {
            cumulative += u64::from(self.weights[index]);
            if quantile < cumulative {
                return index;
            }
        }
        debug_assert_eq!(cumulative, WEIGHT_RING_SIZE);
        unreachable!("validated integer distribution covers the full ring")
    }

    pub(crate) fn interval(self, symbol: usize) -> Option<RingInterval> {
        if symbol >= self.len {
            return None;
        }
        let before = self.weights[..symbol]
            .iter()
            .map(|value| u64::from(*value))
            .sum::<u64>();
        let after = before + u64::from(self.weights[symbol]);
        Some(RingInterval {
            start: u128::from(before) << WEIGHT_TO_SAMPLE_SHIFT,
            end: u128::from(after) << WEIGHT_TO_SAMPLE_SHIFT,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_cover_the_u64_ring_without_gaps() {
        let distribution = IntegerDistribution {
            weights: [1, 17, u32::MAX - 17, 0],
            len: 3,
        };
        let intervals = [
            distribution.interval(0).unwrap(),
            distribution.interval(1).unwrap(),
            distribution.interval(2).unwrap(),
        ];
        assert_eq!(0, intervals[0].start);
        assert_eq!(intervals[0].end, intervals[1].start);
        assert_eq!(intervals[1].end, intervals[2].start);
        assert_eq!(1_u128 << 64, intervals[2].end);
        for (symbol, interval) in intervals.iter().enumerate() {
            assert_eq!(symbol, distribution.sample(interval.start as u64));
            assert_eq!(symbol, distribution.sample((interval.end - 1) as u64));
        }
    }
}
