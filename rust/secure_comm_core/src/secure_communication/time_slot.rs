use super::error::{SecureCommunicationError, SecureResult};

/// Protocol time is the floor of UTC Unix seconds divided into one-minute
/// slots. Leap seconds do not create a special slot; callers use POSIX time.
pub const TIME_SLOT_SECONDS: u64 = 60;
pub const TIME_SLOT_UNIX_EPOCH_SECONDS: u64 = 0;

pub fn time_slot_from_unix_seconds(unix_seconds: u64) -> u64 {
    unix_seconds / TIME_SLOT_SECONDS
}

pub fn time_slot_start_unix_seconds(slot: u64) -> SecureResult<u64> {
    slot.checked_mul(TIME_SLOT_SECONDS)
        .ok_or(SecureCommunicationError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_minute_slots_use_floor_rounding() {
        assert_eq!(time_slot_from_unix_seconds(0), 0);
        assert_eq!(time_slot_from_unix_seconds(59), 0);
        assert_eq!(time_slot_from_unix_seconds(60), 1);
        assert_eq!(time_slot_start_unix_seconds(1).unwrap(), 60);
        assert_eq!(
            time_slot_start_unix_seconds(u64::MAX),
            Err(SecureCommunicationError::InvalidLength)
        );
    }
}
