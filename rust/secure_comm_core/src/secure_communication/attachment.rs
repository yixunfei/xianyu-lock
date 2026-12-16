use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::application::RetentionPolicy;
use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{
    DOMAIN_ATTACHMENT_AAD, constant_time_equal, random_array, xchacha_decrypt, xchacha_encrypt,
};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{
    AEAD_TAG_BYTES, DEFAULT_ATTACHMENT_CHUNK_BYTES, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENT_CHUNKS,
    MAX_DISPLAY_NAME_BYTES, MAX_MIME_BYTES, MIN_ATTACHMENT_CHUNK_BYTES, SECRET_BYTES,
    WIRE_FORMAT_VERSION_U16, bucket_for_payload,
};

const MANIFEST_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const MAX_MANIFEST_BYTES: usize = 8 * 1024;
const NONCE_PREFIX_BYTES: usize = 16;

mod stream;
pub use stream::{AttachmentTransfer, AttachmentTransferStatus};

#[derive(Eq, PartialEq)]
pub struct AttachmentManifestV1 {
    pub file_id: [u8; 16],
    pub declared_length: u64,
    pub chunk_size: u32,
    pub chunk_count: u64,
    pub display_name: String,
    pub mime_type: String,
    pub retention: RetentionPolicy,
    pub plaintext_sha256: [u8; 32],
    /// Secret per-attachment encryption key.
    ///
    /// The per-attachment key is intentionally opaque to callers. It is only
    /// consumed by the chunk AEAD methods and the crate-private encrypted
    /// payload encoder; it must never cross a public carrier boundary.
    attachment_key: Zeroizing<[u8; SECRET_BYTES]>,
    pub nonce_prefix: [u8; NONCE_PREFIX_BYTES],
}

impl core::fmt::Debug for AttachmentManifestV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AttachmentManifestV1")
            .field("declared_length", &self.declared_length)
            .field("chunk_size", &self.chunk_size)
            .field("chunk_count", &self.chunk_count)
            .field("display_name_bytes", &self.display_name.len())
            .field("mime_type_bytes", &self.mime_type.len())
            .field("retention", &self.retention)
            .finish_non_exhaustive()
    }
}

impl AttachmentManifestV1 {
    /// Native-only inspection of an already MLS-decrypted protected envelope.
    pub fn decode_protected_payload(bytes: &[u8]) -> SecureResult<Self> {
        stream::decode_payload(bytes)
    }

    pub fn generate(
        declared_length: u64,
        chunk_size: u32,
        display_name: &str,
        mime_type: &str,
        retention: RetentionPolicy,
    ) -> SecureResult<Self> {
        let chunk_count = validate_geometry(declared_length, chunk_size)?;
        let display_name = sanitize_display_name(display_name)?;
        let mime_type = sanitize_mime_type(mime_type)?;
        Ok(Self {
            file_id: random_array()?,
            declared_length,
            chunk_size,
            chunk_count,
            display_name,
            mime_type,
            retention,
            plaintext_sha256: [0_u8; 32],
            attachment_key: Zeroizing::new(random_array()?),
            nonce_prefix: random_array()?,
        })
    }

    /// Encodes the complete manifest, including its secret `AttachmentKey`.
    ///
    /// The output is **not** a public metadata object and is not independently
    /// encrypted by this method. Pass it only as an MLS encrypted application
    /// payload (or into a local encrypted record). Never hand these bytes to a
    /// public-space provider, steganographic carrier, QR code, URL, clipboard,
    /// or transport adapter that can be observed without authenticated session
    /// protection.
    ///
    /// This compatibility-named entry point delegates to
    /// [`Self::encode_for_encrypted_payload`]. New call sites should use the
    /// explicit name so the secret-bearing boundary is visible in review.
    #[allow(dead_code)]
    pub(crate) fn encode(&self) -> SecureResult<Vec<u8>> {
        self.encode_for_encrypted_payload()
    }

    /// Encodes the complete manifest for insertion into an already encrypted
    /// application payload or local encrypted record.
    ///
    /// The returned bytes contain the per-attachment key and therefore must
    /// never be sent to a public carrier in the clear. This method performs
    /// canonical shape validation before allocating the bounded wire buffer.
    #[allow(dead_code)]
    pub(crate) fn encode_for_encrypted_payload(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_MANIFEST_BYTES);
        writer.put_u16(MANIFEST_VERSION)?;
        writer.put_fixed(&self.file_id)?;
        writer.put_u64(self.declared_length)?;
        writer.put_u32(self.chunk_size)?;
        writer.put_u64(self.chunk_count)?;
        writer.put_string(&self.display_name, MAX_DISPLAY_NAME_BYTES)?;
        writer.put_string(&self.mime_type, MAX_MIME_BYTES)?;
        writer.put_u8(self.retention as u8)?;
        writer.put_fixed(&self.plaintext_sha256)?;
        writer.put_fixed(&self.attachment_key[..])?;
        writer.put_fixed(&self.nonce_prefix)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != MANIFEST_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let value = Self {
            file_id: reader.fixed()?,
            declared_length: reader.u64()?,
            chunk_size: reader.u32()?,
            chunk_count: reader.u64()?,
            display_name: reader.string(MAX_DISPLAY_NAME_BYTES)?,
            mime_type: reader.string(MAX_MIME_BYTES)?,
            retention: RetentionPolicy::try_from(reader.u8()?)?,
            plaintext_sha256: reader.fixed()?,
            attachment_key: reader.secret_fixed()?,
            nonce_prefix: reader.fixed()?,
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    pub fn expected_chunk_len(&self, index: u64) -> SecureResult<usize> {
        if index >= self.chunk_count {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let start = index
            .checked_mul(u64::from(self.chunk_size))
            .ok_or(SecureCommunicationError::InvalidLength)?;
        let remaining = self
            .declared_length
            .checked_sub(start)
            .ok_or(SecureCommunicationError::InvalidLength)?;
        Ok(remaining.min(u64::from(self.chunk_size)) as usize)
    }

    pub fn seal_chunk(&self, index: u64, plaintext: &[u8]) -> SecureResult<Vec<u8>> {
        let expected = self.expected_chunk_len(index)?;
        if plaintext.len() != expected {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let nonce = self.chunk_nonce(index)?;
        let aad = self.chunk_aad(index, plaintext.len())?;
        let ciphertext = xchacha_encrypt(&self.attachment_key, &nonce, &aad, plaintext)?;
        if bucket_for_payload(ciphertext.len()).is_none() {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        Ok(ciphertext)
    }

    /// Decrypts one chunk into a zeroizing allocation. Callers should consume
    /// the bytes in-place and drop the result as soon as the authenticated
    /// write completes.
    pub fn open_chunk(&self, index: u64, ciphertext: &[u8]) -> SecureResult<Zeroizing<Vec<u8>>> {
        let expected = self.expected_chunk_len(index)?;
        if ciphertext.len() != expected + AEAD_TAG_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let nonce = self.chunk_nonce(index)?;
        let aad = self.chunk_aad(index, expected)?;
        xchacha_decrypt(&self.attachment_key, &nonce, &aad, ciphertext)
    }

    pub fn with_plaintext_hash(mut self, hash: [u8; 32]) -> Self {
        self.plaintext_sha256 = hash;
        self
    }

    pub fn hash_chunks(&self, chunks: &[&[u8]]) -> SecureResult<[u8; 32]> {
        if chunks.len() as u64 != self.chunk_count {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        for (index, chunk) in chunks.iter().enumerate() {
            let expected = self.expected_chunk_len(index as u64)?;
            if chunk.len() != expected {
                return Err(SecureCommunicationError::InvalidLength);
            }
            total = total
                .checked_add(chunk.len() as u64)
                .ok_or(SecureCommunicationError::InvalidLength)?;
            hasher.update(chunk);
        }
        if total != self.declared_length {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let digest = hasher.finalize();
        let mut output = [0_u8; 32];
        output.copy_from_slice(&digest);
        Ok(output)
    }

    /// Verifies the complete plaintext stream against the digest committed in
    /// the manifest. Chunk AEAD authenticates each chunk independently; this
    /// final check also binds ordering, count, and total length.
    pub fn verify_plaintext_hash(&self, chunks: &[&[u8]]) -> SecureResult {
        let digest = self.hash_chunks(chunks)?;
        if !constant_time_equal(&digest, &self.plaintext_sha256) {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }

    fn chunk_nonce(&self, index: u64) -> SecureResult<[u8; 24]> {
        let mut nonce = [0_u8; 24];
        nonce[..NONCE_PREFIX_BYTES].copy_from_slice(&self.nonce_prefix);
        nonce[NONCE_PREFIX_BYTES..].copy_from_slice(&index.to_be_bytes());
        Ok(nonce)
    }

    fn chunk_aad(&self, index: u64, plaintext_len: usize) -> SecureResult<Vec<u8>> {
        let plaintext_len =
            u32::try_from(plaintext_len).map_err(|_| SecureCommunicationError::InvalidLength)?;
        let mut writer = Writer::new(256);
        writer.put_fixed(DOMAIN_ATTACHMENT_AAD)?;
        writer.put_u16(MANIFEST_VERSION)?;
        writer.put_fixed(&self.file_id)?;
        writer.put_u64(self.declared_length)?;
        writer.put_u32(self.chunk_size)?;
        writer.put_u64(self.chunk_count)?;
        writer.put_fixed(&self.nonce_prefix)?;
        writer.put_u64(index)?;
        writer.put_u32(plaintext_len)?;
        Ok(writer.finish())
    }

    fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.file_id)?;
        let expected_count = validate_geometry(self.declared_length, self.chunk_size)?;
        if self.display_name.is_empty()
            || self.display_name.len() > MAX_DISPLAY_NAME_BYTES
            || self.mime_type.is_empty()
            || self.mime_type.len() > MAX_MIME_BYTES
            || self.attachment_key.iter().all(|byte| *byte == 0)
            || self.nonce_prefix.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        // `generate` accepts user input and returns the canonical display
        // form, while decode/struct construction may bypass that constructor.
        // Re-run the sanitizer here so every protocol boundary rejects a name
        // whose wire representation is not already canonical.
        if sanitize_display_name(&self.display_name)? != self.display_name {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self.chunk_count != expected_count {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

fn validate_geometry(declared_length: u64, chunk_size: u32) -> SecureResult<u64> {
    if declared_length > MAX_ATTACHMENT_BYTES
        || chunk_size == 0
        || chunk_size > DEFAULT_ATTACHMENT_CHUNK_BYTES
    {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let count = declared_length.div_ceil(u64::from(chunk_size));
    if count > MAX_ATTACHMENT_CHUNKS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    if count > 1 && chunk_size < MIN_ATTACHMENT_CHUNK_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    Ok(count)
}

fn sanitize_display_name(value: &str) -> SecureResult<String> {
    let mut output = String::with_capacity(value.len().min(MAX_DISPLAY_NAME_BYTES));
    for character in value.chars() {
        let bidi = matches!(
            character,
            '\u{202A}'
                | '\u{202B}'
                | '\u{202C}'
                | '\u{202D}'
                | '\u{202E}'
                | '\u{2066}'
                | '\u{2067}'
                | '\u{2068}'
                | '\u{2069}'
        );
        if character.is_control() || bidi {
            continue;
        }
        // Separators are removed for display compatibility, but characters
        // that can create Windows device names or alternate data streams are
        // rejected outright at the protocol boundary.
        if character == '/' || character == '\\' {
            continue;
        }
        if matches!(character, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        output.push(character);
        if output.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
    }
    if output.is_empty()
        || output == "."
        || output == ".."
        || output.ends_with('.')
        || output.ends_with(' ')
        || is_windows_reserved_name(&output)
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(output)
}

fn is_windows_reserved_name(value: &str) -> bool {
    let stem = value.split('.').next().unwrap_or(value);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn sanitize_mime_type(value: &str) -> SecureResult<String> {
    if value.is_empty()
        || value.len() > MAX_MIME_BYTES
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn adversarial_chunk_geometry_is_rejected_at_every_manifest_boundary() {
        let too_many = AttachmentManifestV1::generate(
            1024 * 1024,
            1,
            "tiny.bin",
            "application/octet-stream",
            RetentionPolicy::Persistent,
        );
        assert!(matches!(
            too_many,
            Err(SecureCommunicationError::CapacityExceeded)
        ));
        assert!(matches!(
            AttachmentManifestV1::generate(
                2,
                1,
                "tiny.bin",
                "application/octet-stream",
                RetentionPolicy::Persistent
            ),
            Err(SecureCommunicationError::InvalidLength)
        ));
        let mut manifest = AttachmentManifestV1::generate(
            1,
            1,
            "tiny.bin",
            "application/octet-stream",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        let mut encoded = manifest.encode().unwrap();
        encoded[18..26].copy_from_slice(&(1024 * 1024_u64).to_be_bytes());
        encoded[30..38].copy_from_slice(&(1024 * 1024_u64).to_be_bytes());
        assert!(matches!(
            AttachmentManifestV1::decode(&encoded),
            Err(SecureCommunicationError::CapacityExceeded)
        ));
        manifest.declared_length = 1024 * 1024;
        manifest.chunk_count = 1024 * 1024;
        assert!(matches!(
            manifest.encode(),
            Err(SecureCommunicationError::CapacityExceeded)
        ));
    }

    #[test]
    fn chunk_count_limit_is_inclusive_and_small_single_chunks_remain_valid() {
        let length = MAX_ATTACHMENT_CHUNKS * u64::from(MIN_ATTACHMENT_CHUNK_BYTES);
        assert_eq!(
            validate_geometry(length, MIN_ATTACHMENT_CHUNK_BYTES),
            Ok(MAX_ATTACHMENT_CHUNKS)
        );
        assert_eq!(
            validate_geometry(length + 1, MIN_ATTACHMENT_CHUNK_BYTES),
            Err(SecureCommunicationError::CapacityExceeded)
        );
        assert_eq!(validate_geometry(1, 1), Ok(1));
        assert_eq!(validate_geometry(0, 1), Ok(0));
    }

    #[test]
    fn attachment_aad_v1_matches_the_frozen_known_answer() {
        let manifest = AttachmentManifestV1 {
            file_id: [0x11; 16],
            declared_length: 5,
            chunk_size: 5,
            chunk_count: 1,
            display_name: "a.bin".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            retention: RetentionPolicy::Persistent,
            plaintext_sha256: [0; 32],
            attachment_key: Zeroizing::new([0x33; SECRET_BYTES]),
            nonce_prefix: [0x22; NONCE_PREFIX_BYTES],
        };
        assert_eq!(
            manifest.chunk_aad(0, 5).unwrap(),
            hex!(
                "6376742e7365637572652d636f6d6d2f6174746163686d656e742d6368756e6b2f7631\
                 000111111111111111111111111111111111000000000000000500000005000000000000\
                 000122222222222222222222222222222222000000000000000000000005"
            )
        );
    }

    #[test]
    fn attachment_chunks_round_trip_and_bind_geometry() {
        let manifest = AttachmentManifestV1::generate(
            u64::from(MIN_ATTACHMENT_CHUNK_BYTES) + 3,
            MIN_ATTACHMENT_CHUNK_BYTES,
            "photo/../safe.png",
            "image/png",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        let first_plaintext = vec![0x51; MIN_ATTACHMENT_CHUNK_BYTES as usize];
        let first = manifest.seal_chunk(0, &first_plaintext).unwrap();
        let second = manifest.seal_chunk(1, b"abc").unwrap();
        assert_eq!(
            manifest.open_chunk(0, &first).unwrap().as_slice(),
            first_plaintext.as_slice()
        );
        assert_eq!(manifest.open_chunk(1, &second).unwrap().as_slice(), b"abc");
        assert_eq!(manifest.display_name, "photo..safe.png");
        let hash = manifest
            .hash_chunks(&[first_plaintext.as_slice(), b"abc"])
            .unwrap();
        assert_ne!(hash, [0_u8; 32]);
        assert_eq!(
            manifest.verify_plaintext_hash(&[first_plaintext.as_slice(), b"abc"]),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
        let bound = manifest.with_plaintext_hash(hash);
        bound
            .verify_plaintext_hash(&[first_plaintext.as_slice(), b"abc"])
            .unwrap();
        assert_eq!(
            bound.verify_plaintext_hash(&[first_plaintext.as_slice(), b"abd"]),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
    }

    #[test]
    fn wrong_chunk_index_and_tampering_fail_closed() {
        let manifest = AttachmentManifestV1::generate(
            4,
            4,
            "a.bin",
            "application/octet-stream",
            RetentionPolicy::Ephemeral,
        )
        .unwrap();
        let mut ciphertext = manifest.seal_chunk(0, b"data").unwrap();
        ciphertext[0] ^= 1;
        assert_eq!(
            manifest.open_chunk(0, &ciphertext),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
        assert_eq!(
            manifest.seal_chunk(1, b"x"),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn display_name_rejects_platform_device_and_stream_names() {
        for value in ["CON.txt", "NUL", "report.txt.", "report.txt ", "a:b"] {
            assert_eq!(
                AttachmentManifestV1::generate(
                    1,
                    1,
                    value,
                    "application/octet-stream",
                    RetentionPolicy::Persistent,
                )
                .unwrap_err(),
                SecureCommunicationError::InvalidParameter
            );
        }
    }

    #[test]
    fn noncanonical_display_name_is_rejected_after_construction() {
        let mut manifest = AttachmentManifestV1::generate(
            1,
            1,
            "safe.bin",
            "application/octet-stream",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        manifest.display_name = "unsafe/name".to_owned();
        assert_eq!(
            manifest.encode(),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn noncanonical_display_name_is_rejected_when_decoded() {
        let manifest = AttachmentManifestV1::generate(
            1,
            1,
            "safe.bin",
            "application/octet-stream",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        let mut encoded = manifest.encode().unwrap();
        let name_offset = encoded
            .windows(manifest.display_name.len())
            .position(|window| window == manifest.display_name.as_bytes())
            .unwrap();
        encoded[name_offset + 4] = b'/';
        assert_eq!(
            AttachmentManifestV1::decode(&encoded),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn encrypted_payload_encoder_preserves_the_frozen_manifest_bytes() {
        let manifest = AttachmentManifestV1::generate(
            7,
            7,
            "secret.bin",
            "application/octet-stream",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        assert_eq!(
            manifest.encode().unwrap(),
            manifest.encode_for_encrypted_payload().unwrap()
        );
    }

    #[test]
    fn default_chunk_ciphertext_fits_the_256_kib_capsule_bucket_exactly() {
        let manifest = AttachmentManifestV1::generate(
            u64::from(DEFAULT_ATTACHMENT_CHUNK_BYTES),
            DEFAULT_ATTACHMENT_CHUNK_BYTES,
            "exact.bin",
            "application/octet-stream",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        let plaintext = vec![0x5a; DEFAULT_ATTACHMENT_CHUNK_BYTES as usize];
        let ciphertext = manifest.seal_chunk(0, &plaintext).unwrap();
        assert_eq!(
            ciphertext.len(),
            DEFAULT_ATTACHMENT_CHUNK_BYTES as usize + AEAD_TAG_BYTES
        );
        assert_eq!(bucket_for_payload(ciphertext.len()), Some(4));
    }
}
