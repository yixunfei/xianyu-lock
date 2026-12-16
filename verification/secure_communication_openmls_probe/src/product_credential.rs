//! Product-certificate admission checks layered on validated OpenMLS objects.
//!
//! This module exists only in the isolated Rust 1.91 probe. The dependency
//! direction remains probe -> dependency-minimal secure communication core, so
//! this evidence does not itself activate OpenMLS in the default product
//! feature graph.

use cipher_vault_secure_comm_core::secure_communication::{DeviceCertificateV1, limits};
use openmls_traits::crypto::OpenMlsCrypto;
use thiserror::Error;

use crate::openmls_probe::{KEY_PACKAGE_REF_BYTES, KeyPackageInspectionError, inspect_key_package};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductCredentialEvidence {
    pub certificate: DeviceCertificateV1,
    pub key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
}

#[derive(Debug, Error)]
pub enum ProductCredentialError {
    #[error("OpenMLS rejected the key package")]
    KeyPackage(#[source] KeyPackageInspectionError),
    #[error("the product device certificate is malformed or non-canonical")]
    CertificateEncoding,
    #[error("the product device certificate signature is invalid")]
    CertificateSignature,
    #[error("the product device certificate is outside its validity window")]
    CertificateExpired,
    #[error("the MLS leaf signing key is not bound to the product certificate")]
    LeafKeyMismatch,
}

pub fn inspect_product_key_package(
    bytes: &[u8],
    current_slot: u64,
    crypto: &impl OpenMlsCrypto,
) -> Result<ProductCredentialEvidence, ProductCredentialError> {
    let key_package =
        inspect_key_package(bytes, crypto).map_err(ProductCredentialError::KeyPackage)?;
    let certificate = DeviceCertificateV1::decode(&key_package.credential_identity)
        .map_err(|_| ProductCredentialError::CertificateEncoding)?;
    let canonical = certificate
        .encode()
        .map_err(|_| ProductCredentialError::CertificateEncoding)?;
    if canonical != key_package.credential_identity || certificate.suite_id != limits::MLS_SUITE_ID
    {
        return Err(ProductCredentialError::CertificateEncoding);
    }
    certificate
        .verify()
        .map_err(|_| ProductCredentialError::CertificateSignature)?;
    if !certificate.valid_at(current_slot) {
        return Err(ProductCredentialError::CertificateExpired);
    }
    if key_package.mls_leaf_signing_key != certificate.mls_leaf_signature_public_key.as_slice() {
        return Err(ProductCredentialError::LeafKeyMismatch);
    }
    let key_package_ref = key_package.key_package_ref.try_into().map_err(|_| {
        ProductCredentialError::KeyPackage(KeyPackageInspectionError::Reference(
            "unexpected hash-reference width".to_owned(),
        ))
    })?;
    Ok(ProductCredentialEvidence {
        certificate,
        key_package_ref,
    })
}
