//! File-observer privacy, not deniability after disclosure of a credential.
//! Both access entries always exist; revisions, occupancy and lengths are
//! inside a fixed-size authenticated envelope refreshed on every data commit.
use zeroize::Zeroizing;

use super::{crypto, format, suite::CryptoSuite};
use crate::error::{NativeError, NativeResult};
use crate::password_kdf::PasswordNormalization;
use crate::secure_memory::{MemoryProtection, SecureRegion};
use format::{Container, CredentialSlot, EncryptedView, KdfParams};

pub(crate) const REVISION: u8 = format::CURRENT_FORMAT_REVISION;
pub(crate) const FILE_BYTES: usize = 16 * 1024 * 1024;
const HEADER_BYTES: usize = 80;
const ENTRY_BYTES: usize = 192;
const AAD_BYTES: usize = HEADER_BYTES + 2 * ENTRY_BYTES;
const PAYLOAD_BYTES: usize = FILE_BYTES - AAD_BYTES - 32 - 16;

pub(super) struct Envelope {
    key: SecureRegion,
    pub(super) wrap_keys: [SecureRegion; 2],
}

impl Envelope {
    pub(super) fn new(
        container: &Container,
        primary: &SecureRegion,
        decoy: Option<&SecureRegion>,
    ) -> NativeResult<Self> {
        Ok(Self {
            key: crypto::random_key_region()?,
            wrap_keys: [
                access_root(primary, &container.vault_id, 0)?,
                match decoy {
                    Some(root) => access_root(root, &container.vault_id, 1)?,
                    None => crypto::random_key_region()?,
                },
            ],
        })
    }

    pub(super) fn protection(&self) -> MemoryProtection {
        self.wrap_keys
            .iter()
            .fold(self.key.protection(), |weakest, key| {
                crypto::weaker_protection(weakest, key.protection())
            })
    }

    pub(super) fn replace_key(&mut self, key: SecureRegion) -> NativeResult {
        self.key = key;
        Ok(())
    }

    pub(super) fn wrap_root(
        &self,
        container: &Container,
        root: &SecureRegion,
        index: usize,
    ) -> NativeResult<SecureRegion> {
        access_root(root, &container.vault_id, index)
    }

    pub(super) fn seal(&self, container: &Container) -> NativeResult<Vec<u8>> {
        let inner = Zeroizing::new(format::encode_container(container)?);
        if inner.len() + 68 > PAYLOAD_BYTES {
            return Err(NativeError::CapacityExceeded);
        }
        let mut output = inner[..HEADER_BYTES].to_vec();
        output[8] = 3;
        output[9] = REVISION;
        for (index, wrap_key) in self.wrap_keys.iter().enumerate() {
            let slot = crypto::encrypt_slot(
                &container.suite,
                wrap_key,
                &self.key,
                &container.vault_id,
                &container.salt,
                container.kdf,
                index,
                REVISION,
                container.password_normalization,
            )?;
            let mut entry = [0; ENTRY_BYTES];
            getrandom::getrandom(&mut entry).map_err(|_| NativeError::CryptoFailure)?;
            entry[..32].copy_from_slice(&slot.nonce);
            entry[32..32 + slot.ciphertext.len()].copy_from_slice(&slot.ciphertext);
            output.extend_from_slice(&entry);
        }
        let mut payload = Zeroizing::new(vec![0; PAYLOAD_BYTES]);
        payload[..4].copy_from_slice(&(inner.len() as u32).to_le_bytes());
        for (index, key) in self.wrap_keys.iter().enumerate() {
            key.with_bytes(|bytes| {
                payload[4 + index * 32..36 + index * 32].copy_from_slice(bytes);
                Ok(())
            })?;
        }
        payload[68..68 + inner.len()].copy_from_slice(&inner);
        let nonce = crypto::random_array()?;
        let ciphertext = outer_suite()?.encrypt(&self.key, &nonce, &output, &payload)?;
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }
}

pub(super) fn open(
    bytes: &[u8],
    credential: u64,
) -> NativeResult<(Container, Envelope, SecureRegion, MemoryProtection)> {
    let header = inspect(bytes)?;
    let (root, protection) = crypto::derive_root(
        credential,
        &header.salt,
        header.kdf,
        header.password_normalization,
    )?;
    let mut key = None;
    for (index, slot) in header.slots.iter().enumerate() {
        let access = access_root(&root, &header.vault_id, index)?;
        match crypto::decrypt_slot(
            &header.suite,
            &access,
            slot,
            &header.vault_id,
            &header.salt,
            header.kdf,
            index,
            REVISION,
            header.password_normalization,
        ) {
            Ok(value) => {
                if key.replace(value).is_some() {
                    return Err(NativeError::AuthenticationFailed);
                }
            }
            Err(NativeError::AuthenticationFailed) => {}
            Err(error) => return Err(error),
        }
    }
    let key = key.ok_or(NativeError::AuthenticationFailed)?;
    let nonce = bytes[AAD_BYTES..AAD_BYTES + 32]
        .try_into()
        .map_err(|_| NativeError::InvalidLength)?;
    let payload =
        outer_suite()?.decrypt(&key, &nonce, &bytes[..AAD_BYTES], &bytes[AAD_BYTES + 32..])?;
    let length = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
    if length < HEADER_BYTES || length > PAYLOAD_BYTES - 68 {
        return Err(NativeError::InvalidLength);
    }
    let container = format::decode_container(&payload[68..68 + length])?;
    let mut expected_header = payload[68..68 + HEADER_BYTES].to_vec();
    expected_header[8] = 3;
    expected_header[9] = REVISION;
    if expected_header != bytes[..HEADER_BYTES] {
        return Err(NativeError::AuthenticationFailed);
    }
    let mut wrap_keys = [SecureRegion::allocate(32)?, SecureRegion::allocate(32)?];
    for (index, key) in wrap_keys.iter_mut().enumerate() {
        key.replace(&payload[4 + index * 32..36 + index * 32])?;
    }
    Ok((container, Envelope { key, wrap_keys }, root, protection))
}

fn outer_suite() -> NativeResult<CryptoSuite> {
    CryptoSuite::from_native_ids(&[2])
}

pub(super) fn inspect(bytes: &[u8]) -> NativeResult<Container> {
    if bytes.len() != FILE_BYTES
        || &bytes[..7] != format::CONTAINER_MAGIC
        || bytes[7] != format::WIRE_VERSION
        || bytes[8] != 3
        || bytes[9] != REVISION
        || bytes[19] != 1
    {
        return Err(NativeError::InvalidParameter);
    }
    let count = bytes[10] as usize;
    if count == 0 || count > 8 || bytes[11 + count..19].iter().any(|v| *v != 0) {
        return Err(NativeError::InvalidParameter);
    }
    let suite = CryptoSuite::from_wire_ids(&bytes[11..11 + count])?;
    let u32_at = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
    let kdf = KdfParams {
        memory_kib: u32_at(68),
        iterations: u32_at(72),
        parallelism: u32_at(76),
    };
    kdf.validate_for_device()?;
    let slot = |index| -> NativeResult<CredentialSlot> {
        let offset = HEADER_BYTES + index * ENTRY_BYTES;
        Ok(CredentialSlot {
            present: true,
            nonce: bytes[offset..offset + 32].try_into().unwrap(),
            ciphertext: bytes[offset + 32..offset + 64 + suite.tag_bytes()?].to_vec(),
        })
    };
    let empty_view = || EncryptedView {
        revision: 0,
        nonce: [0; 32],
        ciphertext: vec![],
    };
    Ok(Container {
        format_revision: REVISION,
        password_normalization: PasswordNormalization::Nfc,
        vault_id: bytes[20..36].try_into().unwrap(),
        salt: bytes[36..68].try_into().unwrap(),
        kdf,
        slots: [slot(0)?, slot(1)?],
        suite,
        views: [empty_view(), empty_view()],
    })
}

/// These wrapping roots only grant access to the shared outer envelope. They
/// cannot derive either credential root or decrypt the independently keyed
/// inner view slots. Keeping both here permits refreshing *both* access entries
/// without requesting the inactive credential on every save.
fn access_root(
    root: &SecureRegion,
    vault_id: &[u8; 16],
    index: usize,
) -> NativeResult<SecureRegion> {
    let mut domain = b"cvt-vault1-file-access-v1".to_vec();
    domain.push(index as u8);
    crypto::derive_hkdf_region(root, vault_id, &domain)
}
