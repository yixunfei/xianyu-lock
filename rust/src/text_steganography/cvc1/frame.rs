use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::super::frame::{BucketId, FrameError};
use super::super::resource::Resource;

pub(crate) const WIRE_MAGIC: &[u8; 5] = b"CVC1\x01";
pub(crate) const SEED_BYTES: usize = 24;
pub(crate) const HEADER_BYTES: usize = 8;
pub(crate) const BOOTSTRAP_BYTES: usize = HEADER_BYTES + TAG_BYTES;
pub(crate) const FRAME_HEADER_BYTES: usize = 16;
pub(crate) const FRAME_TAG_BYTES: usize = TAG_BYTES;
const TAG_BYTES: usize = 16;
const KEY_DOMAIN: &[u8] = b"cvt/text-steganography/cvc1/key/v1\0";
const BOOTSTRAP_AAD: &[u8] = b"cvt/text-steganography/cvc1/bootstrap/v1\0";
const FRAME_AAD: &[u8] = b"cvt/text-steganography/cvc1/frame/v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Bootstrap {
    pub(crate) bucket: BucketId,
    pub(crate) payload_len: usize,
}

pub(crate) const PAYLOAD_LIMITS: [usize; 3] = [256, 512, 2048];

pub(crate) fn payload_limit(bucket: BucketId) -> usize {
    PAYLOAD_LIMITS[bucket.wire_id() as usize]
}

pub(crate) fn bucket_for_payload(payload_len: usize) -> Option<BucketId> {
    (payload_len <= 2048).then_some(match payload_len {
        0..=256 => BucketId::Small,
        257..=512 => BucketId::Medium,
        _ => BucketId::Large,
    })
}

#[derive(Clone)]
pub(crate) struct Protection {
    bootstrap: chacha20poly1305::XChaCha20Poly1305,
    frame: chacha20poly1305::XChaCha20Poly1305,
    nonce: chacha20poly1305::XNonce,
    bootstrap_aad: Vec<u8>,
    frame_aad: Vec<u8>,
}

impl Protection {
    pub(crate) fn new(
        resource: &Resource<'_>,
        master_key: &[u8; 32],
        binding: &[u8; 32],
        seed: &[u8; SEED_BYTES],
        surface_digest: &[u8; 32],
    ) -> Result<Self, FrameError> {
        let mut info = Vec::new();
        info.extend_from_slice(KEY_DOMAIN);
        info.extend_from_slice(resource.profile_id().as_bytes());
        info.push(0);
        info.extend_from_slice(resource.policy_id().as_bytes());
        info.push(0);
        info.extend_from_slice(resource.sha256());
        info.extend_from_slice(binding);
        info.extend_from_slice(seed);
        info.extend_from_slice(surface_digest);
        let mut material = Zeroizing::new([0_u8; 64]);
        Hkdf::<Sha256>::new(Some(resource.sha256()), master_key)
            .expand(&info, material.as_mut_slice())
            .map_err(|_| FrameError::KeyDerivation)?;
        use chacha20poly1305::aead::KeyInit;
        let bootstrap = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&material[..32])
            .map_err(|_| FrameError::KeyDerivation)?;
        let frame = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&material[32..])
            .map_err(|_| FrameError::KeyDerivation)?;
        Ok(Self {
            bootstrap,
            frame,
            nonce: *chacha20poly1305::XNonce::from_slice(seed),
            bootstrap_aad: authenticated_data(BOOTSTRAP_AAD, binding, seed, surface_digest),
            frame_aad: authenticated_data(FRAME_AAD, binding, seed, surface_digest),
        })
    }

    pub(crate) fn seal_bootstrap(
        &self,
        bucket: BucketId,
        payload_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        if payload_len > payload_limit(bucket) {
            return Err(FrameError::PayloadTooLarge);
        }
        let mut header = [0_u8; HEADER_BYTES];
        header[..5].copy_from_slice(WIRE_MAGIC);
        header[5] = bucket.wire_id();
        header[6..8].copy_from_slice(&(payload_len as u16).to_le_bytes());
        self.encrypt_bootstrap(header)
    }

    fn encrypt_bootstrap(
        &self,
        header: [u8; HEADER_BYTES],
    ) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        use chacha20poly1305::aead::AeadInPlace;
        let mut buffer = Zeroizing::new(header.to_vec());
        self.bootstrap
            .encrypt_in_place_detached(&self.nonce, &self.bootstrap_aad, &mut buffer)
            .map(|tag| buffer.extend_from_slice(&tag))
            .map_err(|_| FrameError::CipherFailure)?;
        debug_assert_eq!(BOOTSTRAP_BYTES, buffer.len());
        Ok(buffer)
    }

    pub(crate) fn open_bootstrap(&self, ciphertext: &[u8]) -> Result<Bootstrap, FrameError> {
        if ciphertext.len() != BOOTSTRAP_BYTES {
            return Err(FrameError::InvalidLength);
        }
        use chacha20poly1305::aead::AeadInPlace;
        let mut buffer = Zeroizing::new(ciphertext[..HEADER_BYTES].to_vec());
        self.bootstrap
            .decrypt_in_place_detached(
                &self.nonce,
                &self.bootstrap_aad,
                &mut buffer,
                chacha20poly1305::Tag::from_slice(&ciphertext[HEADER_BYTES..]),
            )
            .map_err(|_| FrameError::AuthenticationFailed)?;
        if buffer[..5] != WIRE_MAGIC[..5] {
            return Err(FrameError::AuthenticationFailed);
        }
        let bucket = BucketId::try_from(buffer[5]).map_err(|_| FrameError::AuthenticationFailed)?;
        let payload_len = u16::from_le_bytes(buffer[6..8].try_into().unwrap()) as usize;
        if payload_len > payload_limit(bucket) {
            return Err(FrameError::AuthenticationFailed);
        }
        Ok(Bootstrap {
            bucket,
            payload_len,
        })
    }

    pub(crate) fn seal_frame(
        &self,
        bootstrap: Bootstrap,
        payload: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        if payload.len() != bootstrap.payload_len || payload.len() > payload_limit(bootstrap.bucket)
        {
            return Err(FrameError::InvalidLength);
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(FRAME_HEADER_BYTES + payload.len()));
        plaintext.extend_from_slice(WIRE_MAGIC);
        plaintext.extend_from_slice(&[bootstrap.bucket.wire_id(), 0, 0]);
        plaintext.extend_from_slice(&[0; 4]);
        plaintext.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(payload);
        use chacha20poly1305::aead::AeadInPlace;
        let mut buffer = plaintext;
        self.frame
            .encrypt_in_place_detached(&self.nonce, &self.frame_aad, &mut buffer)
            .map(|tag| buffer.extend_from_slice(&tag))
            .map_err(|_| FrameError::CipherFailure)?;
        Ok(buffer)
    }

    pub(crate) fn open_frame(
        &self,
        bootstrap: Bootstrap,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        let payload_len = ciphertext
            .len()
            .checked_sub(FRAME_HEADER_BYTES + FRAME_TAG_BYTES)
            .filter(|length| *length == bootstrap.payload_len)
            .ok_or(FrameError::InvalidLength)?;
        use chacha20poly1305::aead::AeadInPlace;
        let split = FRAME_HEADER_BYTES + payload_len;
        let mut buffer = Zeroizing::new(ciphertext[..split].to_vec());
        self.frame
            .decrypt_in_place_detached(
                &self.nonce,
                &self.frame_aad,
                &mut buffer,
                chacha20poly1305::Tag::from_slice(&ciphertext[split..]),
            )
            .map_err(|_| FrameError::AuthenticationFailed)?;
        if buffer[..5] != WIRE_MAGIC[..5]
            || buffer[5] != bootstrap.bucket.wire_id()
            || buffer[6..12] != [0; 6]
            || u32::from_le_bytes(buffer[12..16].try_into().unwrap()) as usize != payload_len
        {
            return Err(FrameError::AuthenticationFailed);
        }
        buffer.drain(..FRAME_HEADER_BYTES);
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text_steganography::resource::TextSteganographyProfileId;

    #[test]
    fn bootstrap_binds_class_and_length_before_frame_allocation() {
        let protection = Protection::new(
            &Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
            &[0x42; 32],
            &[0x51; 32],
            &[0x33; SEED_BYTES],
            &[0x24; 32],
        )
        .unwrap();
        let bootstrap = protection
            .open_bootstrap(&protection.seal_bootstrap(BucketId::Large, 12).unwrap())
            .unwrap();
        assert_eq!(
            Bootstrap {
                bucket: BucketId::Large,
                payload_len: 12
            },
            bootstrap
        );
        let frame = protection.seal_frame(bootstrap, b"exact length").unwrap();
        assert_eq!(
            b"exact length",
            protection.open_frame(bootstrap, &frame).unwrap().as_slice()
        );
        assert!(
            protection
                .open_frame(
                    Bootstrap {
                        payload_len: 11,
                        ..bootstrap
                    },
                    &frame
                )
                .is_err()
        );
        assert!(protection.seal_bootstrap(BucketId::Small, 257).is_err());
        assert!(
            protection
                .open_frame(bootstrap, &frame[..frame.len() - 1])
                .is_err()
        );
    }
}

fn authenticated_data(
    domain: &[u8],
    binding: &[u8; 32],
    seed: &[u8; SEED_BYTES],
    surface: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + 96);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(binding);
    aad.extend_from_slice(seed);
    aad.extend_from_slice(surface);
    aad
}
