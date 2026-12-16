//! Fixed-size authenticated payload frames for text rank transport.
//!
//! The frame is never exposed as a variable-length plaintext. A bucket fixes the encrypted
//! plaintext size, while the actual payload length and synthetic random padding remain inside
//! the authenticated ciphertext. The 192-bit XChaCha nonce is supplied by the first 24 bytes of
//! the five-rank prelude seed; the complete seed is bound through `rho` and associated data.

use std::fmt;

use chacha20poly1305::{XChaCha20Poly1305, XNonce, aead::AeadInPlace, aead::KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::prelude::DocumentContext;
use super::resource::Resource;

pub(crate) const FRAME_VERSION: u8 = 1;
pub(crate) const FRAME_HEADER_BYTES: usize = 16;
pub(crate) const FRAME_TAG_BYTES: usize = 16;
pub(crate) const FRAME_KEY_BYTES: usize = 32;
pub(crate) const FRAME_BUCKETS: [BucketId; 3] =
    [BucketId::Small, BucketId::Medium, BucketId::Large];

const FRAME_MAGIC: &[u8; 4] = b"CVF1";
const FRAME_KEY_DOMAIN: &[u8] = b"cvt/text-steganography/frame-key/v1\0";
const FRAME_AAD_DOMAIN: &[u8] = b"cvt/text-steganography/frame-aad/v1\0";
const FRAME_PADDING_DOMAIN: &[u8] = b"cvt/text-steganography/frame-padding/v1\0";

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum BucketId {
    Small = 0,
    Medium = 1,
    Large = 2,
}

impl BucketId {
    pub const fn plaintext_bytes(self) -> usize {
        match self {
            Self::Small => 34,
            Self::Medium => 84,
            Self::Large => 134,
        }
    }

    pub const fn max_payload_bytes(self) -> usize {
        self.plaintext_bytes() - FRAME_HEADER_BYTES
    }

    pub const fn ciphertext_bytes(self) -> usize {
        self.plaintext_bytes() + FRAME_TAG_BYTES
    }

    pub const fn rank_blocks(self) -> usize {
        // Every supported ciphertext size is divisible by five, so every 40-bit rank spans the
        // complete candidate space without a biased partial block.
        self.ciphertext_bytes() / super::prelude::RANK_BYTES
    }

    pub const fn required_carriers(self) -> usize {
        (super::prelude::PRELUDE_BLOCKS + self.rank_blocks())
            * super::prelude::PRELUDE_WINDOW_CARRIERS
    }

    pub const fn from_payload_len(payload_len: usize) -> Option<Self> {
        if payload_len <= Self::Small.max_payload_bytes() {
            Some(Self::Small)
        } else if payload_len <= Self::Medium.max_payload_bytes() {
            Some(Self::Medium)
        } else if payload_len <= Self::Large.max_payload_bytes() {
            Some(Self::Large)
        } else {
            None
        }
    }

    pub const fn wire_id(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for BucketId {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Small),
            1 => Ok(Self::Medium),
            2 => Ok(Self::Large),
            _ => Err(FrameError::UnsupportedBucket),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FrameError {
    PayloadTooLarge,
    InvalidLength,
    UnsupportedBucket,
    KeyDerivation,
    AuthenticationFailed,
    CipherFailure,
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::PayloadTooLarge => "payload does not fit a supported fixed bucket",
            Self::InvalidLength => "authenticated frame has an invalid length",
            Self::UnsupportedBucket => "authenticated frame bucket is unsupported",
            Self::KeyDerivation => "authenticated frame key derivation failed",
            Self::AuthenticationFailed => "authenticated frame verification failed",
            Self::CipherFailure => "authenticated frame cipher operation failed",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for FrameError {}

pub(crate) fn seal(
    resource: &Resource<'_>,
    master_key: &[u8; 32],
    context: &DocumentContext,
    surface_digest: &[u8; 32],
    bucket: BucketId,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    if payload.len() > bucket.max_payload_bytes() {
        return Err(FrameError::PayloadTooLarge);
    }
    let key = derive_frame_key(resource, master_key, context, bucket)?;
    let mut plaintext = Zeroizing::new(vec![0_u8; bucket.plaintext_bytes()]);
    write_header(&mut plaintext, bucket, payload)?;
    derive_padding(
        &key,
        context,
        bucket,
        &mut plaintext[FRAME_HEADER_BYTES + payload.len()..],
    )?;

    let aad = associated_data(resource, context, surface_digest, bucket);
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| FrameError::KeyDerivation)?;
    let tag = cipher
        .encrypt_in_place_detached(
            XNonce::from_slice(context.frame_nonce()),
            &aad,
            &mut plaintext,
        )
        .map_err(|_| FrameError::CipherFailure)?;
    let mut output = Zeroizing::new(vec![0_u8; bucket.ciphertext_bytes()]);
    output[..bucket.plaintext_bytes()].copy_from_slice(&plaintext);
    output[bucket.plaintext_bytes()..].copy_from_slice(&tag);
    Ok(output)
}

pub(crate) fn open(
    resource: &Resource<'_>,
    master_key: &[u8; 32],
    context: &DocumentContext,
    surface_digest: &[u8; 32],
    bucket: BucketId,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    if ciphertext.len() != bucket.ciphertext_bytes() {
        return Err(FrameError::AuthenticationFailed);
    }
    let key = derive_frame_key(resource, master_key, context, bucket)?;
    let aad = associated_data(resource, context, surface_digest, bucket);
    let plaintext_len = bucket.plaintext_bytes();
    let (encrypted, tag_bytes) = ciphertext.split_at(plaintext_len);
    let mut plaintext = Zeroizing::new(encrypted.to_vec());
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| FrameError::KeyDerivation)?;
    let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(context.frame_nonce()),
            &aad,
            &mut plaintext,
            tag,
        )
        .map_err(|_| FrameError::AuthenticationFailed)?;
    read_payload(&plaintext, bucket)
}

fn derive_frame_key(
    resource: &Resource<'_>,
    master_key: &[u8; 32],
    context: &DocumentContext,
    bucket: BucketId,
) -> Result<Zeroizing<[u8; FRAME_KEY_BYTES]>, FrameError> {
    let mut info = Vec::with_capacity(256);
    info.extend_from_slice(FRAME_KEY_DOMAIN);
    append_field(&mut info, resource.profile_id().as_bytes());
    append_field(&mut info, resource.policy_id().as_bytes());
    append_field(&mut info, resource.sha256());
    append_field(&mut info, &context.binding);
    append_field(&mut info, &context.rho);
    info.push(FRAME_VERSION);
    info.push(bucket.wire_id());
    let mut key = Zeroizing::new([0_u8; FRAME_KEY_BYTES]);
    Hkdf::<Sha256>::new(Some(resource.sha256()), master_key)
        .expand(&info, &mut *key)
        .map_err(|_| FrameError::KeyDerivation)?;
    Ok(key)
}

fn derive_padding(
    key: &[u8; FRAME_KEY_BYTES],
    context: &DocumentContext,
    bucket: BucketId,
    padding: &mut [u8],
) -> Result<(), FrameError> {
    if padding.is_empty() {
        return Ok(());
    }
    let mut info = Vec::with_capacity(FRAME_PADDING_DOMAIN.len() + 64);
    info.extend_from_slice(FRAME_PADDING_DOMAIN);
    info.extend_from_slice(&context.rho);
    info.extend_from_slice(&context.seed);
    info.push(bucket.wire_id());
    Hkdf::<Sha256>::new(Some(&context.binding), key)
        .expand(&info, padding)
        .map_err(|_| FrameError::KeyDerivation)
}

fn associated_data(
    resource: &Resource<'_>,
    context: &DocumentContext,
    surface_digest: &[u8; 32],
    bucket: BucketId,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(256);
    aad.extend_from_slice(FRAME_AAD_DOMAIN);
    aad.push(FRAME_VERSION);
    append_field(&mut aad, resource.profile_id().as_bytes());
    append_field(&mut aad, resource.policy_id().as_bytes());
    append_field(&mut aad, resource.sha256());
    append_field(&mut aad, &context.binding);
    append_field(&mut aad, &context.rho);
    append_field(&mut aad, &context.seed);
    append_field(&mut aad, surface_digest);
    aad.push(bucket.wire_id());
    aad.extend_from_slice(&(bucket.plaintext_bytes() as u32).to_le_bytes());
    aad.extend_from_slice(&(bucket.ciphertext_bytes() as u32).to_le_bytes());
    aad
}

fn write_header(plaintext: &mut [u8], bucket: BucketId, payload: &[u8]) -> Result<(), FrameError> {
    if plaintext.len() < FRAME_HEADER_BYTES || payload.len() > bucket.max_payload_bytes() {
        return Err(FrameError::InvalidLength);
    }
    plaintext[..4].copy_from_slice(FRAME_MAGIC);
    plaintext[4] = FRAME_VERSION;
    plaintext[5] = bucket.wire_id();
    plaintext[6..8].fill(0);
    plaintext[8..12].copy_from_slice(
        &u32::try_from(payload.len())
            .map_err(|_| FrameError::PayloadTooLarge)?
            .to_le_bytes(),
    );
    plaintext[12..FRAME_HEADER_BYTES].fill(0);
    plaintext[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload.len()].copy_from_slice(payload);
    Ok(())
}

fn read_payload(plaintext: &[u8], bucket: BucketId) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    if plaintext.len() != bucket.plaintext_bytes()
        || plaintext[..4] != *FRAME_MAGIC
        || plaintext[4] != FRAME_VERSION
        || plaintext[5] != bucket.wire_id()
        || plaintext[6..8] != [0, 0]
        || plaintext[12..FRAME_HEADER_BYTES] != [0, 0, 0, 0]
    {
        return Err(FrameError::AuthenticationFailed);
    }
    let payload_len = u32::from_le_bytes(
        plaintext[8..12]
            .try_into()
            .map_err(|_| FrameError::InvalidLength)?,
    ) as usize;
    if payload_len > bucket.max_payload_bytes() {
        return Err(FrameError::AuthenticationFailed);
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(payload_len));
    payload.extend_from_slice(&plaintext[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + payload_len]);
    Ok(payload)
}

fn append_field(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::super::prelude::{PRELUDE_SEED_BYTES, context_from_seed};
    use super::*;
    use sha2::Digest;

    fn context() -> DocumentContext {
        context_from_seed([0x11; 32], [0x22; PRELUDE_SEED_BYTES])
    }

    #[test]
    fn supported_buckets_have_whole_rank_blocks_and_monotonic_capacity() {
        let mut previous = 0;
        for bucket in FRAME_BUCKETS {
            assert_eq!(
                0,
                bucket.ciphertext_bytes() % super::super::prelude::RANK_BYTES
            );
            assert!(bucket.max_payload_bytes() > previous);
            previous = bucket.max_payload_bytes();
        }
        assert_eq!(Some(BucketId::Small), BucketId::from_payload_len(0));
        assert_eq!(Some(BucketId::Large), BucketId::from_payload_len(118));
        assert_eq!(None, BucketId::from_payload_len(119));
    }

    #[test]
    fn fixed_bucket_round_trip_and_negative_authentication_cases() {
        let resource = Resource::bundled().unwrap();
        let master = [0x33; 32];
        let context = context();
        let surface_digest = [0x77; 32];
        let payload = b"authenticated text payload";
        let bucket = BucketId::Medium;
        let ciphertext = seal(
            &resource,
            &master,
            &context,
            &surface_digest,
            bucket,
            payload,
        )
        .unwrap();
        assert_eq!(ciphertext.len(), bucket.ciphertext_bytes());
        let opened = open(
            &resource,
            &master,
            &context,
            &surface_digest,
            bucket,
            &ciphertext,
        )
        .unwrap();
        assert_eq!(&*opened, payload);

        let mut tampered = ciphertext.clone();
        tampered[0] ^= 1;
        assert_eq!(
            Err(FrameError::AuthenticationFailed),
            open(
                &resource,
                &master,
                &context,
                &surface_digest,
                bucket,
                &tampered,
            )
        );
        assert_eq!(
            Err(FrameError::AuthenticationFailed),
            open(
                &resource,
                &master,
                &context,
                &surface_digest,
                bucket,
                &ciphertext[..ciphertext.len() - 1],
            )
        );
        assert_eq!(
            Err(FrameError::AuthenticationFailed),
            open(
                &resource,
                &[0x34; 32],
                &context,
                &surface_digest,
                bucket,
                &ciphertext,
            )
        );
        assert_eq!(
            Err(FrameError::AuthenticationFailed),
            open(
                &resource,
                &master,
                &context,
                &surface_digest,
                BucketId::Large,
                &ciphertext,
            )
        );
        let other_context = context_from_seed([0x12; 32], [0x22; PRELUDE_SEED_BYTES]);
        assert_eq!(
            Err(FrameError::AuthenticationFailed),
            open(
                &resource,
                &master,
                &other_context,
                &surface_digest,
                bucket,
                &ciphertext,
            )
        );
    }

    #[test]
    fn payload_size_is_hidden_inside_the_same_bucket() {
        let resource = Resource::bundled().unwrap();
        let master = [0x44; 32];
        let context = context();
        let surface_digest = [0x77; 32];
        let first = seal(
            &resource,
            &master,
            &context,
            &surface_digest,
            BucketId::Medium,
            b"a",
        )
        .unwrap();
        let second = seal(
            &resource,
            &master,
            &context,
            &surface_digest,
            BucketId::Medium,
            b"a much longer payload",
        )
        .unwrap();
        assert_eq!(first.len(), second.len());
        assert_ne!(first, second);
    }

    #[test]
    fn deterministic_frame_vector_is_frozen() {
        let resource = Resource::bundled().unwrap();
        let ciphertext = seal(
            &resource,
            &[0x33; 32],
            &context(),
            &[0x77; 32],
            BucketId::Medium,
            b"authenticated text payload",
        )
        .unwrap();
        let digest: [u8; 32] = sha2::Sha256::digest(&ciphertext).into();
        assert_eq!(
            [
                47, 21, 86, 9, 207, 253, 38, 33, 18, 45, 40, 111, 48, 42, 121, 252, 255, 214, 146,
                206, 185, 62, 11, 83, 163, 214, 52, 12, 150, 147, 30, 124,
            ],
            digest
        );
    }

    #[test]
    fn deterministic_longform_frame_vector_is_frozen() {
        let resource =
            Resource::bundled_for(super::super::TextSteganographyProfileId::ChineseLongform)
                .unwrap();
        let ciphertext = seal(
            &resource,
            &[0x33; 32],
            &context(),
            &[0x77; 32],
            BucketId::Medium,
            b"authenticated text payload",
        )
        .unwrap();
        let digest: [u8; 32] = sha2::Sha256::digest(&ciphertext).into();
        assert_eq!(
            [
                220, 181, 249, 195, 132, 240, 180, 24, 137, 8, 105, 15, 169, 193, 183, 89, 52, 13,
                136, 72, 139, 113, 28, 44, 221, 217, 204, 154, 145, 242, 239, 97,
            ],
            digest
        );
    }
}
