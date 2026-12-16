//! Device-bound catalog publication using the existing encrypted two-slot store.
//! Payloads contain Dart's exported ciphertext records, never message plaintext.

use std::path::Path;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::send_catalog_anchor::{CatalogKeyDomain, NativeSendCatalogAnchor, load_catalog_keys};
use super::{
    DurableEncryptedRecordStore, DurableStoreLimits, RecordDomain, SecureCommunicationError,
};

pub(super) const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;
pub(super) const CHUNK_BYTES: usize = 1024 * 1024;
const HEADER_ID: [u8; 16] = *b"cvt.send.meta/v1";
const DOMAIN: RecordDomain = RecordDomain::DeliveryState;
const HEADER_BYTES: usize = 44;
const MAGIC: &[u8; 8] = b"CVTSEND1";
type Result<T> = std::result::Result<T, SecureCommunicationError>;

pub(super) struct NativeCiphertextCatalog {
    pub(super) store: DurableEncryptedRecordStore<NativeSendCatalogAnchor>,
}

impl NativeCiphertextCatalog {
    pub(super) fn open(directory: &Path, domain: CatalogKeyDomain) -> Result<Self> {
        let (root, anchor) = load_catalog_keys(directory, domain)?;
        let store = DurableEncryptedRecordStore::open_with_limits(
            directory,
            root,
            anchor,
            DurableStoreLimits {
                max_records: 17,
                max_bytes: MAX_CATALOG_BYTES + 4096,
            },
        )?;
        Ok(Self { store })
    }

    pub(super) fn read(&mut self) -> Result<(u64, Zeroizing<Vec<u8>>)> {
        self.store.verify_anchor()?;
        let generation = self.store.generation();
        if self.store.record_count() == 0 {
            if generation != 0 {
                return Err(SecureCommunicationError::StorageCorrupt);
            }
            return Ok((generation, Zeroizing::new(Vec::new())));
        }
        let header = self.store.get(DOMAIN, &HEADER_ID)?;
        if header.len() != HEADER_BYTES || &header[..8] != MAGIC {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        if length == 0 || length > MAX_CATALOG_BYTES {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let count = length.div_ceil(CHUNK_BYTES);
        if self.store.record_count() != count + 1 {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let mut output = Zeroizing::new(Vec::with_capacity(length));
        for index in 0..count {
            let chunk = self.store.get(DOMAIN, &chunk_id(index))?;
            if chunk.len() != CHUNK_BYTES.min(length - output.len()) {
                return Err(SecureCommunicationError::StorageCorrupt);
            }
            output.extend_from_slice(&chunk);
        }
        if Sha256::digest(&*output).as_slice() != &header[12..] {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        Ok((generation, output))
    }

    pub(super) fn compare_and_write(&mut self, expected: u64, bytes: &[u8]) -> Result<u64> {
        if bytes.is_empty() || bytes.len() > MAX_CATALOG_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        self.store.verify_anchor()?;
        if self.store.generation() != expected {
            return Err(SecureCommunicationError::Conflict);
        }
        let mut header = [0; HEADER_BYTES];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        header[12..].copy_from_slice(&Sha256::digest(bytes));
        let records = std::iter::once((HEADER_ID, header.as_slice())).chain(
            bytes
                .chunks(CHUNK_BYTES)
                .enumerate()
                .map(|(index, chunk)| (chunk_id(index), chunk)),
        );
        self.store.replace_domain(DOMAIN, records)?;
        Ok(self.store.generation())
    }
}

fn chunk_id(index: usize) -> [u8; 16] {
    let mut id = *b"cvt.send.part/v1";
    id[14..].copy_from_slice(&(index as u16).to_be_bytes());
    id
}
