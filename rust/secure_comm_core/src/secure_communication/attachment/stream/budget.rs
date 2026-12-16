//! Admit geometry and storage work before filesystem writes; bound one import.
use std::time::{Duration, Instant};

use super::super::AttachmentManifestV1;
use crate::secure_communication::limits::{
    AEAD_TAG_BYTES, ATTACHMENT_IMPORT_TIMEOUT_SECS, MAX_ATTACHMENT_SPOOL_BYTES,
};
use crate::secure_communication::{SecureCommunicationError as Error, SecureResult};

// Conservative per-file allocation + metadata allowance for a usual 4 KiB
// filesystem, plus two manifest/pending slots. Disk-full remains an I/O error;
// this budget bounds the accepted work rather than promising free disk space.
const FILE_ALLOCATION_ALLOWANCE: u64 = 8 * 1024;

pub(super) fn admit_spool(manifest: &AttachmentManifestV1, maximum: u64) -> SecureResult<u64> {
    manifest.validate_shape()?;
    let overhead = manifest
        .chunk_count
        .checked_add(2)
        .and_then(|count| count.checked_mul(FILE_ALLOCATION_ALLOWANCE + AEAD_TAG_BYTES as u64))
        .ok_or(Error::CapacityExceeded)?;
    let estimated = manifest
        .declared_length
        .checked_add(overhead)
        .ok_or(Error::CapacityExceeded)?;
    if estimated > maximum {
        return Err(Error::CapacityExceeded);
    }
    Ok(estimated)
}

pub(super) struct ImportBudget {
    deadline: Instant,
    pub(super) maximum_spool_bytes: u64,
}

impl ImportBudget {
    pub(super) fn standard() -> Self {
        Self::new(
            MAX_ATTACHMENT_SPOOL_BYTES,
            Duration::from_secs(ATTACHMENT_IMPORT_TIMEOUT_SECS),
        )
    }

    pub(super) fn new(maximum_spool_bytes: u64, timeout: Duration) -> Self {
        Self {
            deadline: Instant::now() + timeout,
            maximum_spool_bytes,
        }
    }

    pub(super) fn check(&self, cancelled: &impl Fn() -> bool) -> SecureResult {
        if cancelled() {
            return Err(Error::InvalidState);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Expired);
        }
        Ok(())
    }
}
