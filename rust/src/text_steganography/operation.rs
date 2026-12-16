use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum OperationPhase {
    Queued = 0,
    Parsing = 1,
    Admission = 2,
    Binding = 3,
    Fingerprint = 4,
    Rank = 5,
    Tail = 6,
    Committing = 7,
    Complete = 8,
}

pub(crate) trait OperationControl: Send + Sync {
    fn checkpoint(
        &self,
        phase: OperationPhase,
        completed: usize,
        total: usize,
    ) -> Result<(), OperationCancelled>;

    fn begin_commit(&self) -> Result<(), OperationCancelled> {
        self.checkpoint(OperationPhase::Committing, 0, 1)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OperationCancelled;

impl fmt::Display for OperationCancelled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("text-steganography operation was cancelled")
    }
}

impl std::error::Error for OperationCancelled {}

pub(crate) struct NoopOperationControl;

impl OperationControl for NoopOperationControl {
    fn checkpoint(
        &self,
        _phase: OperationPhase,
        _completed: usize,
        _total: usize,
    ) -> Result<(), OperationCancelled> {
        Ok(())
    }
}
