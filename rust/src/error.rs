#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeError {
    Ok = 0,
    NullPointer = 1,
    InvalidLength = 2,
    UnsupportedAlgorithm = 3,
    InvalidParameter = 4,
    CryptoFailure = 5,
    ThreadPoolFailure = 6,
    AuthenticationFailed = 7,
    BufferTooSmall = 8,
    InvalidHandle = 9,
    InternalPanic = 10,
    MemoryLockUnavailable = 11,
    /// The requested secure-communication provider or platform capability is
    /// not installed.  This is intentionally distinct from
    /// `UnsupportedAlgorithm` so callers cannot mistake an unavailable
    /// production gate for an algorithm negotiation result.
    Unavailable = 12,
    /// An exclusive create or compare-and-write observed another committed
    /// owner/state. Callers must reopen and revalidate before retrying.
    Conflict = 13,
    /// The requested durable object does not exist. This never authorizes an
    /// implicit replacement or fresh identity creation.
    NotFound = 14,
    /// Platform rollback state and encrypted local state disagree on the
    /// committed generation.
    RollbackDetected = 15,
    /// Authenticated durable state is malformed or internally inconsistent.
    StorageCorrupt = 16,
    /// Publication may have committed. Reconcile the exact checkpoint and
    /// recover the original outbox before any new stateful operation.
    RecoveryRequired = 17,
    /// An authenticated communication object is outside its validity interval.
    CommunicationExpired = 18,
    /// The authenticated communication replay ledger has already seen this input.
    CommunicationReplay = 19,
    /// A valid vault operation exceeds its bounded record or snapshot capacity.
    CapacityExceeded = 20,
    OperationTimeout = 21,
}

impl NativeError {
    pub const fn code(self) -> i32 {
        self as i32
    }
}

pub type NativeResult<T = ()> = Result<T, NativeError>;

pub trait ResultCode {
    fn code(self) -> i32;
}

impl ResultCode for NativeResult {
    fn code(self) -> i32 {
        match self {
            Ok(()) => NativeError::Ok.code(),
            Err(error) => error.code(),
        }
    }
}
