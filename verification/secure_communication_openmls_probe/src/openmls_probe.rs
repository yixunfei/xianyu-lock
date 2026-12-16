use openmls::prelude::{BasicCredential, Ciphersuite, KeyPackageIn, ProtocolVersion};
use openmls_traits::crypto::OpenMlsCrypto;
use thiserror::Error;
use tls_codec::{Deserialize, Serialize};

pub const MAX_KEY_PACKAGE_BYTES: usize = 32 * 1024;
pub const KEY_PACKAGE_REF_BYTES: usize = 32;
pub const REQUIRED_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyPackageEvidence {
    pub ciphersuite: Ciphersuite,
    pub key_package_ref: Vec<u8>,
    pub mls_leaf_signing_key: Vec<u8>,
    pub credential_identity: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum KeyPackageInspectionError {
    #[error("key package input is empty")]
    Empty,
    #[error("key package exceeds the {MAX_KEY_PACKAGE_BYTES}-byte admission limit")]
    TooLarge,
    #[error("key package TLS decoding failed: {0}")]
    Decode(String),
    #[error("key package validation failed: {0}")]
    Validation(String),
    #[error("key package does not use the required ciphersuite")]
    WrongCiphersuite,
    #[error("key package does not contain a basic credential")]
    UnsupportedCredential,
    #[error("key package reference derivation failed: {0}")]
    Reference(String),
}

pub fn encode_required_ciphersuite() -> Result<Vec<u8>, tls_codec::Error> {
    REQUIRED_CIPHERSUITE.tls_serialize_detached()
}

pub fn decode_ciphersuite_exact(bytes: &[u8]) -> Result<Ciphersuite, tls_codec::Error> {
    Ciphersuite::tls_deserialize_exact(bytes)
}

pub fn provider_supports_required_ciphersuite(crypto: &impl OpenMlsCrypto) -> bool {
    crypto
        .supported_ciphersuites()
        .contains(&REQUIRED_CIPHERSUITE)
}

pub fn inspect_key_package(
    bytes: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<KeyPackageEvidence, KeyPackageInspectionError> {
    admit_key_package(bytes)?;
    let incoming = KeyPackageIn::tls_deserialize_exact(bytes)
        .map_err(|error| KeyPackageInspectionError::Decode(error.to_string()))?;
    let key_package = incoming
        .validate(crypto, ProtocolVersion::Mls10)
        .map_err(|error| KeyPackageInspectionError::Validation(error.to_string()))?;
    if key_package.ciphersuite() != REQUIRED_CIPHERSUITE {
        return Err(KeyPackageInspectionError::WrongCiphersuite);
    }
    let credential = BasicCredential::try_from(key_package.leaf_node().credential().clone())
        .map_err(|_| KeyPackageInspectionError::UnsupportedCredential)?;
    let key_package_ref = key_package
        .hash_ref(crypto)
        .map_err(|error| KeyPackageInspectionError::Reference(error.to_string()))?;
    if key_package_ref.as_slice().len() != KEY_PACKAGE_REF_BYTES {
        return Err(KeyPackageInspectionError::Reference(
            "unexpected hash-reference width".to_owned(),
        ));
    }
    Ok(KeyPackageEvidence {
        ciphersuite: key_package.ciphersuite(),
        key_package_ref: key_package_ref.as_slice().to_vec(),
        mls_leaf_signing_key: key_package.leaf_node().signature_key().as_slice().to_vec(),
        credential_identity: credential.identity().to_vec(),
    })
}

fn admit_key_package(bytes: &[u8]) -> Result<(), KeyPackageInspectionError> {
    if bytes.is_empty() {
        return Err(KeyPackageInspectionError::Empty);
    }
    if bytes.len() > MAX_KEY_PACKAGE_BYTES {
        return Err(KeyPackageInspectionError::TooLarge);
    }
    Ok(())
}
