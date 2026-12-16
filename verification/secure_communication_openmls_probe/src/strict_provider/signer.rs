use ed25519_dalek::SigningKey;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    signatures::{Signer, SignerError},
    storage::{self, CURRENT_VERSION, StorageProvider},
    types::{CryptoError, SignatureScheme},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

use super::{EntropySource, StrictCrypto, crypto::sign_ed25519};

const STORAGE_ID_LABEL: &[u8] = b"CipherVaultStrictEd25519SignerV1";

/// Ed25519-only MLS signer. Deserialization re-derives and verifies the public
/// key before a persisted signer is admitted.
pub struct StrictSigner {
    private: [u8; ed25519_dalek::SECRET_KEY_LENGTH],
    public: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH],
}

impl StrictSigner {
    pub fn generate<E: EntropySource>(crypto: &StrictCrypto<E>) -> Result<Self, CryptoError> {
        let (private, public) = crypto.signature_key_gen(SignatureScheme::ED25519)?;
        Self::from_raw(private, public)
    }

    pub fn from_seed(private: [u8; ed25519_dalek::SECRET_KEY_LENGTH]) -> Self {
        let public = SigningKey::from_bytes(&private).verifying_key().to_bytes();
        Self { private, public }
    }

    pub fn from_raw(private: Vec<u8>, public: Vec<u8>) -> Result<Self, CryptoError> {
        let private = private.try_into().map_err(|_| CryptoError::InvalidLength)?;
        let public: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = public
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let signer = Self::from_seed(private);
        if signer.public != public {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(signer)
    }

    pub const fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn to_public_vec(&self) -> Vec<u8> {
        self.public.to_vec()
    }

    pub const fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }

    pub fn store<T: StorageProvider<CURRENT_VERSION>>(&self, store: &T) -> Result<(), T::Error> {
        store.write_signature_key_pair(&self.storage_id(), self)
    }

    pub fn read(store: &impl StorageProvider<CURRENT_VERSION>, public_key: &[u8]) -> Option<Self> {
        store
            .signature_key_pair(&StrictSignerId::new(public_key))
            .ok()
            .flatten()
    }

    pub fn delete<T: StorageProvider<CURRENT_VERSION>>(
        store: &T,
        public_key: &[u8],
    ) -> Result<(), T::Error> {
        store.delete_signature_key_pair(&StrictSignerId::new(public_key))
    }

    fn storage_id(&self) -> StrictSignerId {
        StrictSignerId::new(&self.public)
    }
}

impl Signer for StrictSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        sign_ed25519(payload, &self.private).map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl std::fmt::Debug for StrictSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StrictSigner")
            .field("private", &"***")
            .field("public", &self.public)
            .finish()
    }
}

impl Drop for StrictSigner {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

#[derive(Serialize)]
struct PersistedSignerRef<'a> {
    private: &'a [u8; ed25519_dalek::SECRET_KEY_LENGTH],
    public: &'a [u8; ed25519_dalek::PUBLIC_KEY_LENGTH],
}

#[derive(Deserialize)]
struct PersistedSigner {
    private: [u8; ed25519_dalek::SECRET_KEY_LENGTH],
    public: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH],
}

impl Serialize for StrictSigner {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PersistedSignerRef {
            private: &self.private,
            public: &self.public,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StrictSigner {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let persisted = PersistedSigner::deserialize(deserializer)?;
        let signer = Self::from_seed(persisted.private);
        if signer.public != persisted.public {
            return Err(serde::de::Error::custom(
                "persisted Ed25519 public key does not match its private seed",
            ));
        }
        Ok(signer)
    }
}

#[derive(Debug, Serialize)]
struct StrictSignerId {
    value: Vec<u8>,
}

impl StrictSignerId {
    fn new(public_key: &[u8]) -> Self {
        let mut value = Vec::with_capacity(STORAGE_ID_LABEL.len() + public_key.len());
        value.extend_from_slice(STORAGE_ID_LABEL);
        value.extend_from_slice(public_key);
        Self { value }
    }
}

impl storage::Key<CURRENT_VERSION> for StrictSignerId {}
impl storage::traits::SignaturePublicKey<CURRENT_VERSION> for StrictSignerId {}
impl storage::Entity<CURRENT_VERSION> for StrictSigner {}
impl storage::traits::SignatureKeyPair<CURRENT_VERSION> for StrictSigner {}

#[cfg(test)]
mod tests {
    use openmls_traits::crypto::OpenMlsCrypto;

    use super::*;
    use crate::strict_provider::SystemEntropy;

    #[test]
    fn rfc_8032_ed25519_vector_matches_and_mismatched_key_is_rejected() {
        let seed = hex_array("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let signer = StrictSigner::from_seed(seed);
        assert_eq!(
            signer.public(),
            hex_vec("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let signature = signer.sign(&[]).unwrap();
        assert_eq!(
            signature,
            hex_vec(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        StrictCrypto::new(SystemEntropy)
            .verify_signature(SignatureScheme::ED25519, &[], signer.public(), &signature)
            .unwrap();
        assert_eq!(
            StrictSigner::from_raw(seed.to_vec(), vec![0; 32]).unwrap_err(),
            CryptoError::InvalidPublicKey
        );
    }

    fn hex_array(input: &str) -> [u8; 32] {
        hex_vec(input).try_into().unwrap()
    }

    fn hex_vec(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
            .collect()
    }

    fn hex_nibble(value: u8) -> u8 {
        match value {
            b'0'..=b'9' => value - b'0',
            b'a'..=b'f' => value - b'a' + 10,
            _ => panic!("invalid test vector hex"),
        }
    }
}
