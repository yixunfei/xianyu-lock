//! Native-only keys and authenticated, domain-separated catalog anchors.

use std::path::{Component, Path};

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::checkpoint_host::{
    JOURNAL_BYTES, RegisteredReadStatus, WRITE_STATUS_CONFLICT, WRITE_STATUS_WRITTEN,
    compare_and_write_registered, read_registered,
};
use super::device_key_host::{PROTECTION_OS_BOUND, PURPOSE_STORAGE_ROOT, load_registered};
use super::{RollbackAnchorStore, RollbackAnchorV1, SecureCommunicationError, StorageRootKey};

type Result<T> = std::result::Result<T, SecureCommunicationError>;
type Key = Zeroizing<[u8; 32]>;
type AnchorMac = Hmac<Sha256>;

pub(super) fn load_origin_key() -> Result<Key> {
    let id = Sha256::digest(b"cvt.secure-comm/send-catalog-device-root/v1").into();
    let root = load_registered(&id, PURPOSE_STORAGE_ROOT, PROTECTION_OS_BOUND)
        .map_err(|_| SecureCommunicationError::Unavailable)?;
    derive(
        &Hkdf::<Sha256>::new(Some(b"cvt.secure-comm/send-origin/v1"), &*root),
        b"authentication",
    )
}

const MAGIC: &[u8; 8] = b"CVTSNDA1";
const TAG_OFFSET: usize = 82;
const RESERVED_OFFSET: usize = TAG_OFFSET + 32;

pub(super) struct NativeSendCatalogAnchor {
    storage_key: Key,
    authentication_key: Key,
    domain: CatalogKeyDomain,
}

#[derive(Clone, Copy)]
pub(super) enum CatalogKeyDomain {
    Send,
    Inbox,
    PublicReception,
    Attachment,
}

impl CatalogKeyDomain {
    fn labels(self) -> [&'static [u8]; 4] {
        match self {
            Self::Send => [
                b"cvt.secure-comm/send-catalog-device-root/v1",
                b"cvt.secure-comm/send-catalog-scope/v1",
                b"cvt.secure-comm/send-catalog-keys/v1",
                b"cvt.secure-comm/send-catalog-anchor/v1",
            ],
            Self::Inbox => [
                b"cvt.secure-comm/inbox-catalog-device-root/v1",
                b"cvt.secure-comm/inbox-catalog-scope/v1",
                b"cvt.secure-comm/inbox-catalog-keys/v1",
                b"cvt.secure-comm/inbox-catalog-anchor/v1",
            ],
            Self::PublicReception => [
                b"cvt.secure-comm/public-reception-device-root/v1",
                b"cvt.secure-comm/public-reception-scope/v1",
                b"cvt.secure-comm/public-reception-keys/v1",
                b"cvt.secure-comm/public-reception-anchor/v1",
            ],
            Self::Attachment => [
                b"cvt.secure-comm/attachment-device-root/v1",
                b"cvt.secure-comm/attachment-scope/v1",
                b"cvt.secure-comm/attachment-keys/v1",
                b"cvt.secure-comm/attachment-anchor/v1",
            ],
        }
    }

    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Send => MAGIC,
            Self::Inbox => b"CVTINBA1",
            Self::PublicReception => b"CVTPUBA1",
            Self::Attachment => b"CVTATTA1",
        }
    }
}

pub(super) fn load_catalog_keys(
    directory: &Path,
    domain: CatalogKeyDomain,
) -> Result<(StorageRootKey, NativeSendCatalogAnchor)> {
    if !directory.is_absolute()
        || directory
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    let parent = directory
        .parent()
        .ok_or(SecureCommunicationError::InvalidParameter)?;
    let name = directory
        .file_name()
        .ok_or(SecureCommunicationError::InvalidParameter)?;
    let location = parent
        .canonicalize()
        .map_err(|_| SecureCommunicationError::Unavailable)?
        .join(name);
    let location = location
        .to_str()
        .ok_or(SecureCommunicationError::InvalidParameter)?;
    #[cfg(target_os = "windows")]
    let location = location.to_ascii_lowercase();
    let scope = Sha256::digest(location.as_bytes());
    let labels = domain.labels();
    let id = Sha256::digest(labels[0]).into();
    let root =
        load_registered(&id, PURPOSE_STORAGE_ROOT, PROTECTION_OS_BOUND).map_err(|error| {
            if matches!(error, crate::error::NativeError::Unavailable) {
                SecureCommunicationError::Unavailable
            } else {
                SecureCommunicationError::StorageCorrupt
            }
        })?;
    let scoped = derive(&Hkdf::<Sha256>::new(Some(labels[1]), &*root), &scope)?;
    let schedule = Hkdf::<Sha256>::new(Some(labels[2]), &*scoped);
    let storage = StorageRootKey::from_bytes(*derive(&schedule, b"encrypted-records")?)?;
    let anchor = NativeSendCatalogAnchor {
        storage_key: derive(&schedule, b"checkpoint-location")?,
        authentication_key: derive(&schedule, b"checkpoint-authentication")?,
        domain,
    };
    Ok((storage, anchor))
}

fn derive(schedule: &Hkdf<Sha256>, info: &[u8]) -> Result<Key> {
    let mut key = Zeroizing::new([0; 32]);
    schedule
        .expand(info, key.as_mut())
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
    Ok(key)
}

impl NativeSendCatalogAnchor {
    fn mac(&self, bytes: &[u8]) -> Result<AnchorMac> {
        let mut mac = AnchorMac::new_from_slice(&*self.authentication_key)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        mac.update(self.domain.labels()[3]);
        mac.update(bytes);
        Ok(mac)
    }

    fn encode(&self, anchor: &RollbackAnchorV1) -> Result<[u8; JOURNAL_BYTES]> {
        let encoded = anchor.encode()?;
        if encoded.len() != TAG_OFFSET - MAGIC.len() {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let mut journal = [0; JOURNAL_BYTES];
        journal[..8].copy_from_slice(self.domain.magic());
        journal[8..TAG_OFFSET].copy_from_slice(&encoded);
        let tag = self.mac(&journal[..TAG_OFFSET])?.finalize().into_bytes();
        journal[TAG_OFFSET..RESERVED_OFFSET].copy_from_slice(&tag);
        Ok(journal)
    }

    fn decode(&self, bytes: &[u8; JOURNAL_BYTES]) -> Result<RollbackAnchorV1> {
        if &bytes[..8] != self.domain.magic()
            || bytes[RESERVED_OFFSET..].iter().any(|byte| *byte != 0)
        {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        self.mac(&bytes[..TAG_OFFSET])?
            .verify_slice(&bytes[TAG_OFFSET..RESERVED_OFFSET])
            .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
        RollbackAnchorV1::decode(&bytes[8..TAG_OFFSET])
    }
}

impl RollbackAnchorStore for NativeSendCatalogAnchor {
    fn read_anchor(&mut self) -> Result<Option<RollbackAnchorV1>> {
        match read_registered(&self.storage_key) {
            RegisteredReadStatus::Missing => Ok(None),
            RegisteredReadStatus::Found(value) => self.decode(&value).map(Some),
            RegisteredReadStatus::Corrupt => Err(SecureCommunicationError::StorageCorrupt),
            RegisteredReadStatus::Unavailable => Err(SecureCommunicationError::Unavailable),
        }
    }

    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> Result<()> {
        let expected = expected.map(|anchor| self.encode(anchor)).transpose()?;
        let replacement = self.encode(replacement)?;
        match compare_and_write_registered(&self.storage_key, expected.as_ref(), &replacement) {
            WRITE_STATUS_WRITTEN => Ok(()),
            WRITE_STATUS_CONFLICT => Err(SecureCommunicationError::Conflict),
            _ => Err(SecureCommunicationError::Unavailable),
        }
    }
}
