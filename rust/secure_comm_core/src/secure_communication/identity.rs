use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
pub(crate) const MAX_DEVICE_VALIDITY_SLOTS: u64 = 366 * 24 * 60;

use zeroize::Zeroizing;

#[cfg(test)]
use super::codec::nonzero_id;
use super::codec::{Reader, SecretWriter, Writer};
use super::crypto::{
    DOMAIN_CERTIFICATE, DOMAIN_IDENTITY_VAULT, DOMAIN_SAFETY, append_length_prefixed, random_array,
    sha256, xchacha_decrypt, xchacha_encrypt,
};
use super::error::{SecureCommunicationError, SecureResult};
#[cfg(feature = "openmls-provider")]
use super::limits::SECRET_BYTES;
use super::limits::{
    MAX_DEVICE_CERTIFICATE_BYTES, MLS_SUITE_ID, PROTOCOL_MAJOR, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    WIRE_FORMAT_VERSION_U16,
};

const CERT_SCHEMA_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const CERTIFICATE_TYPE: u8 = 1;
const DEVICE_ID_BYTES: usize = 16;
const MAX_CERTIFICATE_BYTES: usize = MAX_DEVICE_CERTIFICATE_BYTES;
const IDENTITY_VAULT_NONCE_BYTES: usize = 24;
const IDENTITY_RECOVERY_NONCE_BYTES: usize = 24;
const IDENTITY_RECOVERY_SCHEMA_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const IDENTITY_RECOVERY_MAX_BYTES: usize = 4096;
const IDENTITY_RECOVERY_TYPE: u8 = 1;
const DOMAIN_IDENTITY_RECOVERY: &[u8] = b"cvt.secure-comm/identity-recovery/v1";

/// A root or device signing key. The underlying Dalek key is zeroized on drop.
pub struct IdentityKey {
    signing_key: SigningKey,
}

impl IdentityKey {
    pub fn generate() -> SecureResult<Self> {
        Ok(Self {
            signing_key: SigningKey::from_bytes(&Zeroizing::new(random_array()?)),
        })
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_secret_seed(&Zeroizing::new(seed))
    }

    fn from_secret_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    pub(crate) fn sign(
        &self,
        domain: &[u8],
        object_type: u8,
        message: &[u8],
    ) -> [u8; SIGNATURE_BYTES] {
        let input = signature_input(domain, object_type, message);
        self.signing_key.sign(&input).to_bytes()
    }

    #[cfg(feature = "openmls-provider")]
    fn sign_raw(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.signing_key.sign(message).to_bytes()
    }
}

impl core::fmt::Debug for IdentityKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IdentityKey(<redacted>)")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct DeviceCertificateV1 {
    pub serial: u64,
    pub predecessor_hash: [u8; 32],
    pub root_public_key: [u8; PUBLIC_KEY_BYTES],
    pub device_id: [u8; DEVICE_ID_BYTES],
    pub device_signing_public_key: [u8; PUBLIC_KEY_BYTES],
    pub mls_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    pub suite_id: u16,
    pub not_before_slot: u64,
    pub not_after_slot: u64,
    pub signature: [u8; SIGNATURE_BYTES],
}

/// A root public key that has been accepted by the local trust store.
///
/// The type is intentionally opaque so call sites cannot accidentally pass a
/// peer-provided root key to an admission API without first naming it as a
/// local trust anchor.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RootTrustAnchor {
    public_key: [u8; PUBLIC_KEY_BYTES],
}

impl RootTrustAnchor {
    /// Constructs an anchor only from the local trust-store boundary. Peer
    /// material must not be able to self-promote into this type.
    #[allow(dead_code)]
    pub(crate) fn new(public_key: [u8; PUBLIC_KEY_BYTES]) -> SecureResult<Self> {
        if public_key.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        VerifyingKey::from_bytes(&public_key)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        Ok(Self { public_key })
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.public_key
    }

    /// Imports a key that was read from the caller's local trust store.
    ///
    /// The name is intentionally explicit: this is not a peer-certificate
    /// parser and must only be called at a platform/application trust-store
    /// boundary. Keeping construction here lets every provider reuse the
    /// same non-zero and Ed25519 validation.
    pub fn from_trusted_public_key(public_key: [u8; PUBLIC_KEY_BYTES]) -> SecureResult<Self> {
        Self::new(public_key)
    }
}

impl core::fmt::Debug for RootTrustAnchor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RootTrustAnchor(<redacted>)")
    }
}

impl core::fmt::Debug for DeviceCertificateV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeviceCertificateV1")
            .field("serial", &self.serial)
            .field("suite_id", &self.suite_id)
            .field("not_before_slot", &self.not_before_slot)
            .field("not_after_slot", &self.not_after_slot)
            .finish_non_exhaustive()
    }
}

impl DeviceCertificateV1 {
    pub fn issue(
        root: &IdentityKey,
        device_signing: &IdentityKey,
        mls_leaf_signing: &IdentityKey,
        serial: u64,
        predecessor_hash: [u8; 32],
        not_before_slot: u64,
        not_after_slot: u64,
    ) -> SecureResult<Self> {
        let predecessor_is_zero = predecessor_hash.iter().all(|byte| *byte == 0);
        if serial == 0
            || (serial == 1 && !predecessor_is_zero)
            || (serial > 1 && predecessor_is_zero)
            || not_after_slot <= not_before_slot
            || not_after_slot - not_before_slot > MAX_DEVICE_VALIDITY_SLOTS
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let certificate = Self {
            serial,
            predecessor_hash,
            root_public_key: root.public_key(),
            device_id: random_array()?,
            device_signing_public_key: device_signing.public_key(),
            mls_leaf_signature_public_key: mls_leaf_signing.public_key(),
            suite_id: MLS_SUITE_ID,
            not_before_slot,
            not_after_slot,
            signature: [0_u8; SIGNATURE_BYTES],
        };
        let mut signed = certificate;
        signed.signature = root.sign(
            DOMAIN_CERTIFICATE,
            CERTIFICATE_TYPE,
            &signed.unsigned_bytes()?,
        );
        signed.validate_shape()?;
        Ok(signed)
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_CERTIFICATE_BYTES);
        self.write_unsigned(&mut writer)?;
        writer.put_fixed(&self.signature)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.len() > MAX_CERTIFICATE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != CERT_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let value = Self {
            serial: reader.u64()?,
            predecessor_hash: reader.fixed()?,
            root_public_key: reader.fixed()?,
            device_id: reader.fixed()?,
            device_signing_public_key: reader.fixed()?,
            mls_leaf_signature_public_key: reader.fixed()?,
            suite_id: reader.u16()?,
            not_before_slot: reader.u64()?,
            not_after_slot: reader.u64()?,
            signature: reader.fixed()?,
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    pub fn verify(&self) -> SecureResult {
        self.validate_shape()?;
        let key = VerifyingKey::from_bytes(&self.root_public_key)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        VerifyingKey::from_bytes(&self.device_signing_public_key)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        VerifyingKey::from_bytes(&self.mls_leaf_signature_public_key)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        let signature = Signature::from_bytes(&self.signature);
        let input = signature_input(
            DOMAIN_CERTIFICATE,
            CERTIFICATE_TYPE,
            &self.unsigned_bytes()?,
        );
        key.verify(&input, &signature)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)
    }

    pub fn verify_against(&self, expected_root: &[u8; PUBLIC_KEY_BYTES]) -> SecureResult {
        if &self.root_public_key != expected_root {
            return Err(SecureCommunicationError::SignatureInvalid);
        }
        self.verify()
    }

    /// Performs the complete local admission check for a certificate.  A
    /// self-consistent certificate is not sufficient: the caller must supply
    /// a root key already trusted by the local contact record, and rotated
    /// certificates must name their authenticated predecessor.
    pub fn verify_trusted_at(
        &self,
        anchor: &RootTrustAnchor,
        predecessor: Option<&Self>,
        current_slot: u64,
    ) -> SecureResult {
        self.verify_against(&anchor.public_key)?;
        if !self.valid_at(current_slot) {
            return Err(SecureCommunicationError::Expired);
        }
        if self.serial == 1 {
            if predecessor.is_some() || self.predecessor_hash != [0_u8; 32] {
                return Err(SecureCommunicationError::Conflict);
            }
            return Ok(());
        }
        let previous = predecessor.ok_or(SecureCommunicationError::Conflict)?;
        previous.verify_against(&anchor.public_key)?;
        // The predecessor is a locally authenticated historical lineage
        // anchor, not a second wall-clock credential. Its own validity window
        // may have ended before the successor is admitted; requiring it to be
        // current would make an otherwise root-authorized rotation impossible
        // after a routine certificate expiry. The successor's current window,
        // root signature, serial and exact predecessor hash remain mandatory.
        self.validate_successor(previous)
    }

    /// Checks the coarse validity window without treating wall-clock time as
    /// an authenticity signal. Signature and lineage verification remain
    /// separate operations and must be performed by the caller as well.
    pub fn valid_at(&self, slot: u64) -> bool {
        slot >= self.not_before_slot && slot < self.not_after_slot
    }

    pub fn canonical_hash(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn validate_successor(&self, previous: &Self) -> SecureResult {
        let expected_serial = previous
            .serial
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        if self.serial != expected_serial
            || self.root_public_key != previous.root_public_key
            || self.predecessor_hash != previous.canonical_hash()?
        {
            return Err(SecureCommunicationError::Conflict);
        }
        self.verify_against(&previous.root_public_key)
    }

    pub fn unsigned_bytes(&self) -> SecureResult<Vec<u8>> {
        let mut writer = Writer::new(MAX_CERTIFICATE_BYTES);
        self.write_unsigned(&mut writer)?;
        Ok(writer.finish())
    }

    fn write_unsigned(&self, writer: &mut Writer) -> SecureResult {
        writer.put_u16(CERT_SCHEMA_VERSION)?;
        writer.put_u64(self.serial)?;
        writer.put_fixed(&self.predecessor_hash)?;
        writer.put_fixed(&self.root_public_key)?;
        writer.put_fixed(&self.device_id)?;
        writer.put_fixed(&self.device_signing_public_key)?;
        writer.put_fixed(&self.mls_leaf_signature_public_key)?;
        writer.put_u16(self.suite_id)?;
        writer.put_u64(self.not_before_slot)?;
        writer.put_u64(self.not_after_slot)
    }

    fn validate_shape(&self) -> SecureResult {
        if self.serial == 0
            || (self.serial == 1 && self.predecessor_hash.iter().any(|byte| *byte != 0))
            || (self.serial > 1 && self.predecessor_hash.iter().all(|byte| *byte == 0))
            || self.suite_id != MLS_SUITE_ID
            || self.not_after_slot <= self.not_before_slot
            || self.not_after_slot - self.not_before_slot > MAX_DEVICE_VALIDITY_SLOTS
            || self.device_id.iter().all(|byte| *byte == 0)
            || self.root_public_key.iter().all(|byte| *byte == 0)
            || self.device_signing_public_key.iter().all(|byte| *byte == 0)
            || self
                .mls_leaf_signature_public_key
                .iter()
                .all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

/// A random wrapping key kept in a vault-key capability, separate from both
/// the sealed root identity and the daily device identity.
pub struct IdentityVaultKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl IdentityVaultKey {
    pub fn generate() -> SecureResult<Self> {
        let bytes = Zeroizing::new(random_array()?);
        if *bytes == [0_u8; 32] {
            return Err(SecureCommunicationError::RandomFailure);
        }
        Ok(Self { bytes })
    }

    /// Imports a platform-unwrapped vault key for a short recovery or issue
    /// operation. The key is copied into zeroizing storage immediately.
    pub fn from_bytes(bytes: [u8; 32]) -> SecureResult<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self { bytes })
    }

    #[cfg(test)]
    fn from_fixed(bytes: [u8; 32]) -> SecureResult<Self> {
        let bytes = Zeroizing::new(bytes);
        nonzero_id(&bytes)?;
        Ok(Self { bytes })
    }
}

impl Clone for IdentityVaultKey {
    fn clone(&self) -> Self {
        Self {
            bytes: Zeroizing::new(*self.bytes),
        }
    }
}

/// A separate platform-provided wrapping key for identity recovery. It is
/// intentionally distinct from [`IdentityVaultKey`] so exporting a recovery
/// package cannot silently turn the daily vault key into a user-facing
/// backup password.
pub struct IdentityRecoveryKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl IdentityRecoveryKey {
    pub fn generate() -> SecureResult<Self> {
        let bytes = Zeroizing::new(random_array()?);
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::RandomFailure);
        }
        Ok(Self { bytes })
    }

    pub fn from_bytes(bytes: [u8; 32]) -> SecureResult<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self { bytes })
    }
}

impl core::fmt::Debug for IdentityRecoveryKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IdentityRecoveryKey(<redacted>)")
    }
}

/// An encrypted, canonical identity recovery package. The package contains
/// no plaintext key material and is safe to hand to a storage adapter, but it
/// is not itself a platform anti-rollback or backup-integrity service.
pub struct IdentityRecoveryBlobV1 {
    root_public_key: [u8; PUBLIC_KEY_BYTES],
    device_id: [u8; DEVICE_ID_BYTES],
    nonce: [u8; IDENTITY_RECOVERY_NONCE_BYTES],
    ciphertext: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for IdentityRecoveryBlobV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IdentityRecoveryBlobV1")
            .field("root_public_key", &self.root_public_key)
            .field("device_id", &self.device_id)
            .field("sealed_bytes", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl IdentityRecoveryBlobV1 {
    pub fn create(
        recovery_key: &IdentityRecoveryKey,
        vault_key: &IdentityVaultKey,
        root_vault: &RootIdentityVault,
        device: &DeviceIdentity,
    ) -> SecureResult<Self> {
        let root = root_vault.open(vault_key)?;
        let certificate = device.certificate();
        certificate.verify_against(&root.public_key())?;
        if certificate.device_signing_public_key != device.device_signing.public_key()
            || certificate.mls_leaf_signature_public_key != device.mls_leaf_signing.public_key()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let mut payload = SecretWriter::new(IDENTITY_RECOVERY_MAX_BYTES);
        payload.put_u16(IDENTITY_RECOVERY_SCHEMA_VERSION)?;
        payload.put_fixed(&root.seed()[..])?;
        payload.put_fixed(&vault_key.bytes[..])?;
        payload.put_fixed(&device.device_signing.seed()[..])?;
        payload.put_fixed(&device.mls_leaf_signing.seed()[..])?;
        payload.put_vec(&certificate.encode()?, MAX_DEVICE_CERTIFICATE_BYTES)?;
        let payload = payload.finish();
        let nonce = random_array::<IDENTITY_RECOVERY_NONCE_BYTES>()?;
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::RandomFailure);
        }
        let aad = identity_recovery_aad(&certificate.root_public_key, &certificate.device_id);
        let ciphertext = xchacha_encrypt(&recovery_key.bytes, &nonce, &aad, &payload)?;
        let blob = Self {
            root_public_key: certificate.root_public_key,
            device_id: certificate.device_id,
            nonce,
            ciphertext: Zeroizing::new(ciphertext),
        };
        blob.validate_shape()?;
        Ok(blob)
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(IDENTITY_RECOVERY_MAX_BYTES);
        writer.put_u16(IDENTITY_RECOVERY_SCHEMA_VERSION)?;
        writer.put_fixed(&self.root_public_key)?;
        writer.put_fixed(&self.device_id)?;
        writer.put_fixed(&self.nonce)?;
        writer.put_vec(&self.ciphertext, IDENTITY_RECOVERY_MAX_BYTES)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > IDENTITY_RECOVERY_MAX_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != IDENTITY_RECOVERY_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let blob = Self {
            root_public_key: reader.fixed()?,
            device_id: reader.fixed()?,
            nonce: reader.fixed()?,
            ciphertext: Zeroizing::new(reader.vec(IDENTITY_RECOVERY_MAX_BYTES)?),
        };
        reader.finish()?;
        blob.validate_shape()?;
        Ok(blob)
    }

    /// Restores all identity objects after authenticated decryption. The
    /// certificate's validity window is intentionally not checked here: a
    /// historical identity may need to be restored solely to authorize a
    /// root-signed rotation. Callers that need an active credential must call
    /// `certificate().valid_at` before using it.
    pub fn restore(
        &self,
        recovery_key: &IdentityRecoveryKey,
    ) -> SecureResult<(IdentityVaultKey, RootIdentityVault, DeviceIdentity)> {
        self.validate_shape()?;
        let aad = identity_recovery_aad(&self.root_public_key, &self.device_id);
        let plaintext = xchacha_decrypt(&recovery_key.bytes, &self.nonce, &aad, &self.ciphertext)?;
        let mut reader = Reader::new(&plaintext);
        if reader.u16()? != IDENTITY_RECOVERY_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let root_seed = reader.secret_fixed::<32>()?;
        let vault_seed = reader.secret_fixed::<32>()?;
        let device_seed = reader.secret_fixed::<32>()?;
        let leaf_seed = reader.secret_fixed::<32>()?;
        let certificate = DeviceCertificateV1::decode(&reader.vec(MAX_DEVICE_CERTIFICATE_BYTES)?)?;
        reader.finish()?;
        if root_seed.iter().all(|byte| *byte == 0)
            || vault_seed.iter().all(|byte| *byte == 0)
            || device_seed.iter().all(|byte| *byte == 0)
            || leaf_seed.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        if certificate.root_public_key != self.root_public_key
            || certificate.device_id != self.device_id
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let root = IdentityKey::from_secret_seed(&root_seed);
        let vault_key = IdentityVaultKey { bytes: vault_seed };
        let device_signing = IdentityKey::from_secret_seed(&device_seed);
        let mls_leaf_signing = IdentityKey::from_secret_seed(&leaf_seed);
        if root.public_key() != certificate.root_public_key
            || device_signing.public_key() != certificate.device_signing_public_key
            || mls_leaf_signing.public_key() != certificate.mls_leaf_signature_public_key
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        certificate.verify_against(&root.public_key())?;
        let root_vault = RootIdentityVault::seal(&root, &vault_key)?;
        let device = DeviceIdentity {
            device_signing,
            mls_leaf_signing,
            certificate,
        };
        Ok((vault_key, root_vault, device))
    }

    pub fn root_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.root_public_key
    }

    pub fn device_id(&self) -> [u8; DEVICE_ID_BYTES] {
        self.device_id
    }

    fn validate_shape(&self) -> SecureResult {
        if self.root_public_key.iter().all(|byte| *byte == 0)
            || self.device_id.iter().all(|byte| *byte == 0)
            || self.nonce.iter().all(|byte| *byte == 0)
            || self.ciphertext.len() < 16
            || self.ciphertext.len() > IDENTITY_RECOVERY_MAX_BYTES
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

fn identity_recovery_aad(
    root_public_key: &[u8; PUBLIC_KEY_BYTES],
    device_id: &[u8; DEVICE_ID_BYTES],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DOMAIN_IDENTITY_RECOVERY.len() + 2 + 1 + PUBLIC_KEY_BYTES + DEVICE_ID_BYTES,
    );
    aad.extend_from_slice(DOMAIN_IDENTITY_RECOVERY);
    aad.extend_from_slice(&IDENTITY_RECOVERY_SCHEMA_VERSION.to_be_bytes());
    aad.push(IDENTITY_RECOVERY_TYPE);
    aad.extend_from_slice(root_public_key);
    aad.extend_from_slice(device_id);
    aad
}

impl core::fmt::Debug for IdentityVaultKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IdentityVaultKey(<redacted>)")
    }
}

/// The root signing seed is always sealed outside a short certificate-issue
/// operation. Its wrapping key is deliberately held by a different handle.
#[derive(Clone)]
pub struct RootIdentityVault {
    root_public_key: [u8; PUBLIC_KEY_BYTES],
    nonce: [u8; IDENTITY_VAULT_NONCE_BYTES],
    sealed_root_seed: Zeroizing<Vec<u8>>,
}

impl RootIdentityVault {
    pub fn generate() -> SecureResult<(IdentityVaultKey, Self)> {
        let root = IdentityKey::generate()?;
        let vault_key = IdentityVaultKey::generate()?;
        let vault = Self::seal(&root, &vault_key)?;
        Ok((vault_key, vault))
    }

    pub fn root_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.root_public_key
    }

    pub fn issue_device(
        &self,
        vault_key: &IdentityVaultKey,
        serial: u64,
        predecessor_hash: [u8; 32],
        not_before_slot: u64,
        not_after_slot: u64,
    ) -> SecureResult<DeviceIdentity> {
        let root = self.open(vault_key)?;
        let device_signing = IdentityKey::generate()?;
        let mls_leaf_signing = IdentityKey::generate()?;
        let certificate = DeviceCertificateV1::issue(
            &root,
            &device_signing,
            &mls_leaf_signing,
            serial,
            predecessor_hash,
            not_before_slot,
            not_after_slot,
        )?;
        Ok(DeviceIdentity {
            device_signing,
            mls_leaf_signing,
            certificate,
        })
    }

    fn seal(root: &IdentityKey, vault_key: &IdentityVaultKey) -> SecureResult<Self> {
        let nonce = random_array()?;
        if nonce == [0_u8; IDENTITY_VAULT_NONCE_BYTES] {
            return Err(SecureCommunicationError::RandomFailure);
        }
        let root_public_key = root.public_key();
        let aad = identity_vault_aad(&root_public_key);
        let root_seed = root.seed();
        let sealed_root_seed = xchacha_encrypt(&vault_key.bytes, &nonce, &aad, &root_seed[..])?;
        Ok(Self {
            root_public_key,
            nonce,
            sealed_root_seed: Zeroizing::new(sealed_root_seed),
        })
    }

    fn open(&self, vault_key: &IdentityVaultKey) -> SecureResult<IdentityKey> {
        let aad = identity_vault_aad(&self.root_public_key);
        let plaintext =
            xchacha_decrypt(&vault_key.bytes, &self.nonce, &aad, &self.sealed_root_seed)?;
        if plaintext.len() != 32 {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let mut seed = Zeroizing::new([0_u8; 32]);
        seed.copy_from_slice(&plaintext);
        let root = IdentityKey::from_secret_seed(&seed);
        if root.public_key() != self.root_public_key {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(root)
    }
}

impl core::fmt::Debug for RootIdentityVault {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RootIdentityVault")
            .field("root_public_key", &self.root_public_key)
            .field("sealed_bytes", &self.sealed_root_seed.len())
            .finish()
    }
}

/// Daily identity capability. It contains only device and MLS leaf signing
/// keys; the root seed and its wrapping key are not members of this object.
pub struct DeviceIdentity {
    device_signing: IdentityKey,
    mls_leaf_signing: IdentityKey,
    certificate: DeviceCertificateV1,
}

impl DeviceIdentity {
    pub fn root_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.certificate.root_public_key
    }

    pub fn certificate(&self) -> &DeviceCertificateV1 {
        &self.certificate
    }

    pub fn mls_leaf_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.mls_leaf_signing.public_key()
    }

    /// Signs an OpenMLS transcript/message through the device-owned MLS leaf
    /// key. The private seed never leaves this object; provider adapters only
    /// receive the fixed-size signature result.
    #[cfg(feature = "openmls-provider")]
    pub fn sign_mls(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.mls_leaf_signing.sign_raw(message)
    }

    /// Derives a domain-separated key for encrypting provider snapshots. The
    /// derivation is intentionally exposed only as a fixed-size result and is
    /// recomputed from the Rust-owned leaf key on restore.
    #[cfg(feature = "openmls-provider")]
    pub fn derive_session_snapshot_key(&self) -> zeroize::Zeroizing<[u8; SECRET_BYTES]> {
        use super::crypto::hmac_sha256;

        zeroize::Zeroizing::new(
            hmac_sha256(
                self.mls_leaf_signing.seed().as_ref(),
                b"cvt.secure-comm/mls-session-snapshot/v1",
            )
            .expect("fixed-size HMAC input cannot fail"),
        )
    }

    /// Derives a separate key for the durable OpenMLS runtime sidecar. The
    /// sidecar never contains provider rows, so it must not share the key or
    /// domain used by the standalone memory-provider snapshot format.
    #[cfg(feature = "openmls-provider")]
    pub fn derive_session_runtime_snapshot_key(&self) -> zeroize::Zeroizing<[u8; SECRET_BYTES]> {
        use super::crypto::hmac_sha256;

        zeroize::Zeroizing::new(
            hmac_sha256(
                self.mls_leaf_signing.seed().as_ref(),
                b"cvt.secure-comm/mls-runtime-snapshot/v1",
            )
            .expect("fixed-size HMAC input cannot fail"),
        )
    }

    pub(crate) fn sign_device(
        &self,
        domain: &[u8],
        object_type: u8,
        message: &[u8],
    ) -> [u8; SIGNATURE_BYTES] {
        self.device_signing.sign(domain, object_type, message)
    }
}

impl Clone for DeviceIdentity {
    fn clone(&self) -> Self {
        Self {
            device_signing: IdentityKey::from_secret_seed(&self.device_signing.seed()),
            mls_leaf_signing: IdentityKey::from_secret_seed(&self.mls_leaf_signing.seed()),
            certificate: self.certificate.clone(),
        }
    }
}

impl core::fmt::Debug for DeviceIdentity {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeviceIdentity")
            .field("root_public_key", &self.root_public_key())
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

pub fn provision_first_device(
    not_before_slot: u64,
    not_after_slot: u64,
) -> SecureResult<(IdentityVaultKey, RootIdentityVault, DeviceIdentity)> {
    let (vault_key, vault) = RootIdentityVault::generate()?;
    let device = vault.issue_device(&vault_key, 1, [0_u8; 32], not_before_slot, not_after_slot)?;
    Ok((vault_key, vault, device))
}

#[cfg(test)]
pub(crate) fn provision_fixed_first_device(
    root_seed: [u8; 32],
    device_seed: [u8; 32],
    mls_leaf_seed: [u8; 32],
    device_id: [u8; DEVICE_ID_BYTES],
    not_before_slot: u64,
    not_after_slot: u64,
) -> SecureResult<(IdentityVaultKey, RootIdentityVault, DeviceIdentity)> {
    nonzero_id(&device_id)?;
    let root = IdentityKey::from_seed(root_seed);
    let vault_key = IdentityVaultKey::from_fixed([0xa5; 32])?;
    let vault = RootIdentityVault::seal(&root, &vault_key)?;
    let device_signing = IdentityKey::from_seed(device_seed);
    let mls_leaf_signing = IdentityKey::from_seed(mls_leaf_seed);
    let mut certificate = DeviceCertificateV1::issue(
        &root,
        &device_signing,
        &mls_leaf_signing,
        1,
        [0_u8; 32],
        not_before_slot,
        not_after_slot,
    )?;
    certificate.device_id = device_id;
    certificate.signature = root.sign(
        DOMAIN_CERTIFICATE,
        CERTIFICATE_TYPE,
        &certificate.unsigned_bytes()?,
    );
    let device = DeviceIdentity {
        device_signing,
        mls_leaf_signing,
        certificate,
    };
    Ok((vault_key, vault, device))
}

fn identity_vault_aad(root_public_key: &[u8; PUBLIC_KEY_BYTES]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_IDENTITY_VAULT.len() + PUBLIC_KEY_BYTES);
    aad.extend_from_slice(DOMAIN_IDENTITY_VAULT);
    aad.extend_from_slice(root_public_key);
    aad
}

pub fn safety_code(
    left: &DeviceCertificateV1,
    right: &DeviceCertificateV1,
) -> SecureResult<[u8; 32]> {
    let left_root = left.root_public_key;
    let right_root = right.root_public_key;
    let left_hash = left.canonical_hash()?;
    let right_hash = right.canonical_hash()?;
    if left_hash == right_hash {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    let mut input = Vec::with_capacity(2 * (4 + 32 + 4 + 32) + 4);
    input.extend_from_slice(DOMAIN_SAFETY);
    input.extend_from_slice(&PROTOCOL_MAJOR.to_be_bytes());
    // Sort the complete identity tuple.  A root can legitimately issue more
    // than one device certificate, so comparing only the root key makes the
    // result depend on argument order for multi-device contacts.
    if (left_root, left_hash) <= (right_root, right_hash) {
        append_length_prefixed(&mut input, &left_root)?;
        append_length_prefixed(&mut input, &right_root)?;
        append_length_prefixed(&mut input, &left_hash)?;
        append_length_prefixed(&mut input, &right_hash)?;
    } else {
        append_length_prefixed(&mut input, &right_root)?;
        append_length_prefixed(&mut input, &left_root)?;
        append_length_prefixed(&mut input, &right_hash)?;
        append_length_prefixed(&mut input, &left_hash)?;
    }
    Ok(sha256(&input))
}

fn signature_input(domain: &[u8], object_type: u8, message: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(domain.len() + 6 + message.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(&PROTOCOL_MAJOR.to_be_bytes());
    input.push(object_type);
    input.extend_from_slice(message);
    input
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_device(seed: u8) -> DeviceIdentity {
        provision_fixed_first_device(
            [seed; 32],
            [seed.wrapping_add(1); 32],
            [seed.wrapping_add(2); 32],
            [seed.wrapping_add(3); 16],
            10,
            20,
        )
        .unwrap()
        .2
    }

    #[test]
    fn certificate_round_trips_and_rejects_tampering() {
        let device = fixed_device(1);
        let encoded = device.certificate().encode().unwrap();
        let decoded = DeviceCertificateV1::decode(&encoded).unwrap();
        decoded.verify().unwrap();
        let mut tampered = encoded;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            DeviceCertificateV1::decode(&tampered).unwrap().verify(),
            Err(SecureCommunicationError::SignatureInvalid)
        );
    }

    #[test]
    fn safety_code_is_symmetric_and_binds_certificates() {
        let first = fixed_device(1);
        let second = fixed_device(9);
        let left = safety_code(first.certificate(), second.certificate()).unwrap();
        let right = safety_code(second.certificate(), first.certificate()).unwrap();
        assert_eq!(left, right);
        assert_ne!(left, [0_u8; 32]);
    }

    #[test]
    fn safety_code_remains_symmetric_for_two_certificates_under_one_root() {
        let (vault_key, vault, first) =
            provision_fixed_first_device([31; 32], [32; 32], [33; 32], [34; 16], 1, 100).unwrap();
        let predecessor = first.certificate().canonical_hash().unwrap();
        let second = vault
            .issue_device(&vault_key, 2, predecessor, 1, 100)
            .unwrap();
        let forward = safety_code(first.certificate(), second.certificate()).unwrap();
        let reverse = safety_code(second.certificate(), first.certificate()).unwrap();
        assert_eq!(forward, reverse);
    }

    #[test]
    fn trusted_admission_requires_the_local_root_and_predecessor() {
        let (vault_key, vault, first) =
            provision_fixed_first_device([41; 32], [42; 32], [43; 32], [44; 16], 1, 100).unwrap();
        let predecessor_hash = first.certificate().canonical_hash().unwrap();
        let second = vault
            .issue_device(&vault_key, 2, predecessor_hash, 1, 100)
            .unwrap();
        let anchor = RootTrustAnchor::new(first.root_public_key()).unwrap();
        second
            .certificate()
            .verify_trusted_at(&anchor, Some(first.certificate()), 10)
            .unwrap();
        assert_eq!(
            second.certificate().verify_trusted_at(&anchor, None, 10),
            Err(SecureCommunicationError::Conflict)
        );
        let wrong_anchor = RootTrustAnchor::new(fixed_device(9).root_public_key()).unwrap();
        assert_eq!(
            second
                .certificate()
                .verify_trusted_at(&wrong_anchor, Some(first.certificate()), 10),
            Err(SecureCommunicationError::SignatureInvalid)
        );
    }

    #[test]
    fn trusted_admission_accepts_a_root_authorized_rotation_after_predecessor_expiry() {
        let (vault_key, vault, predecessor) =
            provision_fixed_first_device([51; 32], [52; 32], [53; 32], [54; 16], 1, 5).unwrap();
        let predecessor_hash = predecessor.certificate().canonical_hash().unwrap();
        let successor = vault
            .issue_device(&vault_key, 2, predecessor_hash, 1, 100)
            .unwrap();
        let anchor = RootTrustAnchor::new(predecessor.root_public_key()).unwrap();
        successor
            .certificate()
            .verify_trusted_at(&anchor, Some(predecessor.certificate()), 10)
            .unwrap();
    }

    #[test]
    fn certificate_serial_requires_matching_predecessor_shape() {
        let root = IdentityKey::from_seed([1; 32]);
        let device = IdentityKey::from_seed([2; 32]);
        let leaf = IdentityKey::from_seed([3; 32]);
        assert_eq!(
            DeviceCertificateV1::issue(&root, &device, &leaf, 1, [1; 32], 10, 20,),
            Err(SecureCommunicationError::InvalidParameter)
        );
        assert_eq!(
            DeviceCertificateV1::issue(&root, &device, &leaf, 2, [0; 32], 10, 20,),
            Err(SecureCommunicationError::InvalidParameter)
        );
        let mut malformed = fixed_device(1).certificate().clone();
        malformed.serial = 2;
        assert_eq!(
            malformed.validate_shape(),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn device_validity_bound_is_enforced_on_issue_and_decode() {
        let end = 10 + MAX_DEVICE_VALIDITY_SLOTS;
        let (_, _, identity) = provision_first_device(10, end).unwrap();
        let certificate = identity.certificate();
        let mut encoded = certificate.encode().unwrap();
        assert_eq!(DeviceCertificateV1::decode(&encoded).unwrap(), *certificate);
        assert!(provision_first_device(10, end + 1).is_err());
        // not_after is the last unsigned u64 immediately before the signature.
        let start = encoded.len() - SIGNATURE_BYTES - 8;
        encoded[start..start + 8].copy_from_slice(&(end + 1).to_be_bytes());
        assert!(DeviceCertificateV1::decode(&encoded).is_err());
        encoded[start..start + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(DeviceCertificateV1::decode(&encoded).is_err());
    }

    #[test]
    fn root_vault_requires_its_separate_wrapping_key() {
        let (vault_key, vault, device) = provision_first_device(10, 20).unwrap();
        assert_eq!(vault.root_public_key(), device.root_public_key());
        vault.open(&vault_key).unwrap();

        let wrong_key = IdentityVaultKey::from_fixed([0x5a; 32]).unwrap();
        assert_eq!(
            vault.open(&wrong_key).err(),
            Some(SecureCommunicationError::AuthenticationFailed)
        );
        assert!(!format!("{device:?}").contains("IdentityVaultKey"));
        assert!(!format!("{device:?}").contains("sealed_root_seed"));
    }

    #[test]
    fn identity_recovery_blob_round_trips_all_key_bindings() {
        let (vault_key, vault, device) =
            provision_fixed_first_device([61; 32], [62; 32], [63; 32], [64; 16], 1, 100).unwrap();
        let recovery_key = IdentityRecoveryKey::from_bytes([65; 32]).unwrap();
        let blob =
            IdentityRecoveryBlobV1::create(&recovery_key, &vault_key, &vault, &device).unwrap();
        let encoded = blob.encode().unwrap();
        let decoded = IdentityRecoveryBlobV1::decode(&encoded).unwrap();
        let (restored_vault_key, restored_vault, restored_device) =
            decoded.restore(&recovery_key).unwrap();
        assert_eq!(restored_device.certificate(), device.certificate());
        assert_eq!(
            restored_device.root_public_key(),
            restored_vault.root_public_key()
        );
        restored_vault.open(&restored_vault_key).unwrap();
        assert_eq!(
            restored_device.mls_leaf_public_key(),
            device.mls_leaf_public_key()
        );
    }

    #[test]
    fn identity_recovery_rejects_wrong_key_and_authenticated_metadata_fork() {
        let (vault_key, vault, device) =
            provision_fixed_first_device([71; 32], [72; 32], [73; 32], [74; 16], 1, 100).unwrap();
        let recovery_key = IdentityRecoveryKey::from_bytes([75; 32]).unwrap();
        let blob =
            IdentityRecoveryBlobV1::create(&recovery_key, &vault_key, &vault, &device).unwrap();
        let wrong_key = IdentityRecoveryKey::from_bytes([76; 32]).unwrap();
        assert!(matches!(
            blob.restore(&wrong_key),
            Err(SecureCommunicationError::AuthenticationFailed)
        ));
        let mut encoded = blob.encode().unwrap();
        // The outer root key is authenticated as AAD and cannot be changed
        // without making the package unusable.
        encoded[2] ^= 1;
        // Decoding shape is intentionally separate from AEAD authentication.
        assert!(IdentityRecoveryBlobV1::decode(&encoded).is_ok());
        let fork = IdentityRecoveryBlobV1::decode(&encoded).unwrap();
        assert!(matches!(
            fork.restore(&recovery_key),
            Err(SecureCommunicationError::AuthenticationFailed)
        ));
    }
}
