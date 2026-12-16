//! Send-specific storage admission; encrypted publication is shared with inbox.

use super::SecureCommunicationError;
use super::ciphertext_catalog_store::NativeCiphertextCatalog;
use super::send_catalog_anchor::CatalogKeyDomain;
use std::path::Path;

#[cfg(test)]
use super::ciphertext_catalog_store::{CHUNK_BYTES, MAX_CATALOG_BYTES};

pub(super) struct NativeSendCatalog;

impl NativeSendCatalog {
    pub(super) fn open(
        directory: &Path,
    ) -> Result<NativeCiphertextCatalog, SecureCommunicationError> {
        let parent = directory
            .parent()
            .ok_or(SecureCommunicationError::InvalidParameter)?;
        // Never create a fresh barrier alongside an older unauthenticated one.
        match std::fs::symlink_metadata(parent.join("sends.json")) {
            Ok(_) => return Err(SecureCommunicationError::UnsupportedVersion),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SecureCommunicationError::Unavailable),
        }
        NativeCiphertextCatalog::open(directory, CatalogKeyDomain::Send)
    }
}

#[cfg(test)]
#[path = "send_catalog_tests.rs"]
mod tests;
