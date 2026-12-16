use chacha20poly1305_mls::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use hkdf_mls::Hkdf;
use hmac_mls::{Hmac, Mac as _};
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{
        AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig,
        HpkeKeyPair, KemOutput, SignatureScheme,
    },
};
use sha2_mls::{Digest, Sha256};
use tls_codec::SecretVLBytes;
use zeroize::Zeroizing;

use super::{
    EntropySource, SystemEntropy,
    hpke::{self, MAX_HPKE_EXPORTER_BYTES},
    random::fill_entropy,
};

pub const MAX_CRYPTO_INPUT_BYTES: usize = 1024 * 1024;
pub const MAX_HKDF_OUTPUT_BYTES: usize = 255 * 32;
pub const REQUIRED_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

#[cfg(test)]
mod signature_compatibility {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn verifies_rfc8032_section_7_1_empty_message() {
        let public_key = hex!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let signature = hex!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        let provider = StrictCrypto::system();
        provider
            .verify_signature(SignatureScheme::ED25519, b"", &public_key, &signature)
            .unwrap();
        assert!(
            provider
                .verify_signature(SignatureScheme::ED25519, b"x", &public_key, &signature)
                .is_err()
        );
    }
}

#[derive(Debug)]
pub struct StrictCrypto<E = SystemEntropy> {
    entropy: E,
}

impl StrictCrypto<SystemEntropy> {
    pub const fn system() -> Self {
        Self::new(SystemEntropy)
    }
}

impl Default for StrictCrypto<SystemEntropy> {
    fn default() -> Self {
        Self::system()
    }
}

impl<E> StrictCrypto<E> {
    pub const fn new(entropy: E) -> Self {
        Self { entropy }
    }

    pub(crate) const fn entropy(&self) -> &E {
        &self.entropy
    }
}

impl<E: EntropySource> OpenMlsCrypto for StrictCrypto<E> {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if ciphersuite == REQUIRED_CIPHERSUITE {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![REQUIRED_CIPHERSUITE]
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        require_sha256(hash_type)?;
        require_bounded(&[salt, ikm])?;
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        Ok(prk.as_slice().into())
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        require_sha256(hash_type)?;
        require_bounded(&[key, message])?;
        let mut mac = <Hmac<Sha256> as hmac_mls::KeyInit>::new_from_slice(key)
            .map_err(|_| CryptoError::InvalidLength)?;
        mac.update(message);
        Ok(mac.finalize().into_bytes().as_slice().into())
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        require_sha256(hash_type)?;
        require_bounded(&[prk, info])?;
        if okm_len > MAX_HKDF_OUTPUT_BYTES {
            return Err(CryptoError::HkdfOutputLengthInvalid);
        }
        let hkdf =
            Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        let mut output = vec![0u8; okm_len];
        hkdf.expand(info, &mut output)
            .map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        Ok(output.into())
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        require_sha256(hash_type)?;
        require_bounded(&[data])?;
        Ok(Sha256::digest(data).to_vec())
    }

    fn aead_encrypt(
        &self,
        algorithm: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (key, nonce) = prepare_aead(algorithm, key, nonce, data, aad)?;
        ChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| CryptoError::InvalidLength)?
            .encrypt(&nonce, Payload { msg: data, aad })
            .map_err(|_| CryptoError::CryptoLibraryError)
    }

    fn aead_decrypt(
        &self,
        algorithm: AeadType,
        key: &[u8],
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (key, nonce) = prepare_aead(algorithm, key, nonce, ciphertext, aad)?;
        ChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| CryptoError::InvalidLength)?
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadDecryptionError)
    }

    fn signature_key_gen(
        &self,
        algorithm: SignatureScheme,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        require_ed25519(algorithm)?;
        let mut seed = Zeroizing::new([0u8; ed25519_dalek::SECRET_KEY_LENGTH]);
        fill_entropy(self.entropy(), seed.as_mut())
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let signing_key = SigningKey::from_bytes(&seed);
        Ok((
            seed.to_vec(),
            signing_key.verifying_key().to_bytes().to_vec(),
        ))
    }

    fn verify_signature(
        &self,
        algorithm: SignatureScheme,
        data: &[u8],
        public_key: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        require_ed25519(algorithm)?;
        require_bounded(&[data])?;
        let public_key: &[u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = public_key
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let signature: &[u8; ed25519_dalek::SIGNATURE_LENGTH] = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let verifying_key =
            VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidPublicKey)?;
        verifying_key
            .verify_strict(data, &ed25519_dalek::Signature::from_bytes(signature))
            .map_err(|_| CryptoError::InvalidSignature)
    }

    fn sign(
        &self,
        algorithm: SignatureScheme,
        data: &[u8],
        key: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        require_ed25519(algorithm)?;
        sign_ed25519(data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        hpke::seal(self.entropy(), config, public_key, info, aad, plaintext)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        private_key: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        hpke::open(config, input, private_key, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        public_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        if exporter_length > MAX_HPKE_EXPORTER_BYTES {
            return Err(CryptoError::ExporterError);
        }
        hpke::setup_sender_and_export(
            self.entropy(),
            config,
            public_key,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        encapsulated_key: &[u8],
        private_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        if exporter_length > MAX_HPKE_EXPORTER_BYTES {
            return Err(CryptoError::ExporterError);
        }
        hpke::setup_receiver_and_export(
            config,
            encapsulated_key,
            private_key,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        hpke::derive_keypair(config, ikm)
    }
}

pub(crate) fn sign_ed25519(data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    require_bounded(&[data])?;
    let key: &[u8; ed25519_dalek::SECRET_KEY_LENGTH] =
        key.try_into().map_err(|_| CryptoError::InvalidLength)?;
    let signing_key = SigningKey::from_bytes(key);
    Ok(signing_key.sign(data).to_bytes().to_vec())
}

fn prepare_aead(
    algorithm: AeadType,
    key: &[u8],
    nonce: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Nonce), CryptoError> {
    if algorithm != AeadType::ChaCha20Poly1305 {
        return Err(CryptoError::UnsupportedAeadAlgorithm);
    }
    require_bounded(&[data, aad])?;
    let key: [u8; 32] = key.try_into().map_err(|_| CryptoError::InvalidLength)?;
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| CryptoError::InvalidLength)?;
    Ok((Zeroizing::new(key), Nonce::from(nonce)))
}

fn require_bounded(inputs: &[&[u8]]) -> Result<(), CryptoError> {
    if inputs
        .iter()
        .any(|input| input.len() > MAX_CRYPTO_INPUT_BYTES)
    {
        Err(CryptoError::TooMuchData)
    } else {
        Ok(())
    }
}

fn require_sha256(hash_type: HashType) -> Result<(), CryptoError> {
    if hash_type == HashType::Sha2_256 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedHashAlgorithm)
    }
}

fn require_ed25519(algorithm: SignatureScheme) -> Result<(), CryptoError> {
    if algorithm == SignatureScheme::ED25519 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedSignatureScheme)
    }
}
