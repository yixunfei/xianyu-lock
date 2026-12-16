#![cfg(feature = "product-credential-api")]

use cipher_vault_secure_comm_core::secure_communication::{DeviceCertificateV1, IdentityKey};
use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage, tls_codec::Serialize};
use openmls_traits::OpenMlsProvider;
use secure_communication_openmls_probe::{
    openmls_probe::{KEY_PACKAGE_REF_BYTES, REQUIRED_CIPHERSUITE},
    product_credential::{ProductCredentialError, inspect_product_key_package},
    strict_provider::{StrictOpenMlsProvider, StrictSigner},
};

const CURRENT_SLOT: u64 = 20;

#[test]
fn canonical_product_certificate_is_bound_to_the_validated_leaf_key() {
    let provider = StrictOpenMlsProvider::default();
    let (certificate, signer) = product_credential([3; 32], 10, 30);
    let wire = build_key_package(&provider, &signer, certificate.encode().unwrap());

    let evidence = inspect_product_key_package(&wire, CURRENT_SLOT, provider.crypto()).unwrap();
    assert_eq!(evidence.certificate, certificate);
    assert_eq!(evidence.key_package_ref.len(), KEY_PACKAGE_REF_BYTES);
}

#[test]
fn product_certificate_leaf_key_mismatch_is_rejected() {
    let provider = StrictOpenMlsProvider::default();
    let (certificate, _) = product_credential([13; 32], 10, 30);
    let (_, unrelated_signer) = product_credential([14; 32], 10, 30);
    let wire = build_key_package(&provider, &unrelated_signer, certificate.encode().unwrap());

    assert!(matches!(
        inspect_product_key_package(&wire, CURRENT_SLOT, provider.crypto()),
        Err(ProductCredentialError::LeafKeyMismatch)
    ));
}

#[test]
fn invalid_signature_expiry_and_noncanonical_certificate_fail_closed() {
    let provider = StrictOpenMlsProvider::default();
    let (certificate, signer) = product_credential([23; 32], 10, 30);

    let mut tampered = certificate.encode().unwrap();
    *tampered.last_mut().unwrap() ^= 1;
    let wire = build_key_package(&provider, &signer, tampered);
    assert!(matches!(
        inspect_product_key_package(&wire, CURRENT_SLOT, provider.crypto()),
        Err(ProductCredentialError::CertificateSignature)
    ));

    let expired_wire = build_key_package(&provider, &signer, certificate.encode().unwrap());
    assert!(matches!(
        inspect_product_key_package(&expired_wire, 30, provider.crypto()),
        Err(ProductCredentialError::CertificateExpired)
    ));

    let mut trailing = certificate.encode().unwrap();
    trailing.push(0);
    let trailing_wire = build_key_package(&provider, &signer, trailing);
    assert!(matches!(
        inspect_product_key_package(&trailing_wire, CURRENT_SLOT, provider.crypto()),
        Err(ProductCredentialError::CertificateEncoding)
    ));
}

fn product_credential(
    leaf_seed: [u8; 32],
    not_before_slot: u64,
    not_after_slot: u64,
) -> (DeviceCertificateV1, StrictSigner) {
    let root = IdentityKey::from_seed([1; 32]);
    let device = IdentityKey::from_seed([2; 32]);
    let leaf = IdentityKey::from_seed(leaf_seed);
    let certificate = DeviceCertificateV1::issue(
        &root,
        &device,
        &leaf,
        1,
        [0; 32],
        not_before_slot,
        not_after_slot,
    )
    .unwrap();
    let signer = StrictSigner::from_raw(leaf_seed.to_vec(), leaf.public_key().to_vec()).unwrap();
    (certificate, signer)
}

fn build_key_package(
    provider: &StrictOpenMlsProvider,
    signer: &StrictSigner,
    identity: Vec<u8>,
) -> Vec<u8> {
    signer.store(provider.storage()).unwrap();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(identity).into(),
        signature_key: signer.public().into(),
    };
    KeyPackage::builder()
        .build(REQUIRED_CIPHERSUITE, provider, signer, credential)
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap()
}
