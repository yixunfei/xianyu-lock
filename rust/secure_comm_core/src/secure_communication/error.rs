use core::fmt;

/// Errors returned by the experimental secure communication core.
///
/// The variants intentionally avoid carrying attacker-controlled strings or
/// protocol bytes. Callers can map them to a stable, redacted diagnostic code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecureCommunicationError {
    InvalidLength,
    InvalidParameter,
    NonCanonical,
    UnsupportedVersion,
    UnsupportedSuite,
    UnsupportedValue,
    InvalidUtf8,
    SignatureInvalid,
    AuthenticationFailed,
    ReplayDetected,
    OutOfWindow,
    AlreadyConsumed,
    CapacityExceeded,
    Expired,
    InvalidState,
    RollbackDetected,
    StorageCorrupt,
    Unavailable,
    RandomFailure,
    CryptoFailure,
    NotFound,
    Conflict,
}

impl fmt::Display for SecureCommunicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLength => "invalid length",
            Self::InvalidParameter => "invalid parameter",
            Self::NonCanonical => "non-canonical encoding",
            Self::UnsupportedVersion => "unsupported version",
            Self::UnsupportedSuite => "unsupported suite",
            Self::UnsupportedValue => "unsupported value",
            Self::InvalidUtf8 => "invalid utf-8",
            Self::SignatureInvalid => "invalid signature",
            Self::AuthenticationFailed => "authentication failed",
            Self::ReplayDetected => "replay detected",
            Self::OutOfWindow => "counter outside bounded window",
            Self::AlreadyConsumed => "one-time object already consumed",
            Self::CapacityExceeded => "capacity exceeded",
            Self::Expired => "object expired",
            Self::InvalidState => "invalid state",
            Self::RollbackDetected => "rollback detected",
            Self::StorageCorrupt => "storage integrity failure",
            Self::Unavailable => "capability unavailable",
            Self::RandomFailure => "randomness failure",
            Self::CryptoFailure => "cryptographic failure",
            Self::NotFound => "not found",
            Self::Conflict => "state conflict",
        })
    }
}

impl std::error::Error for SecureCommunicationError {}

pub type SecureResult<T = ()> = Result<T, SecureCommunicationError>;
