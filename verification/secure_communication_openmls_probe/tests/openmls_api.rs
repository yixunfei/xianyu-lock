#![cfg(feature = "openmls-api")]

use openmls::prelude::{
    BasicCredential, Ciphersuite, Credential, CredentialWithKey, KeyPackage,
    tls_codec::{Deserialize, Serialize},
};
use openmls_traits::{OpenMlsProvider, crypto::OpenMlsCrypto};
use secure_communication_openmls_probe::{
    openmls_probe::{
        KEY_PACKAGE_REF_BYTES, KeyPackageInspectionError, MAX_KEY_PACKAGE_BYTES,
        REQUIRED_CIPHERSUITE, decode_ciphersuite_exact, encode_required_ciphersuite,
        inspect_key_package, provider_supports_required_ciphersuite,
    },
    strict_provider::{StrictOpenMlsProvider, StrictSigner},
};

#[test]
fn required_suite_is_wire_id_0003_and_is_the_only_supported_suite() {
    let provider = StrictOpenMlsProvider::default();
    assert_eq!(encode_required_ciphersuite().unwrap(), [0x00, 0x03]);
    assert_eq!(
        decode_ciphersuite_exact(&[0x00, 0x03]).unwrap(),
        REQUIRED_CIPHERSUITE
    );
    assert!(decode_ciphersuite_exact(&[0x00, 0x03, 0x00]).is_err());
    assert!(provider_supports_required_ciphersuite(provider.crypto()));
    assert_eq!(
        provider.crypto().supported_ciphersuites(),
        [REQUIRED_CIPHERSUITE]
    );
}

#[test]
fn key_package_inspection_validates_before_exposing_leaf_binding() {
    let provider = StrictOpenMlsProvider::default();
    let (wire, leaf_key) = generate_key_package(&provider);
    let evidence = inspect_key_package(&wire, provider.crypto()).unwrap();
    assert_eq!(evidence.ciphersuite, REQUIRED_CIPHERSUITE);
    assert_eq!(evidence.mls_leaf_signing_key, leaf_key);
    assert_eq!(evidence.key_package_ref.len(), KEY_PACKAGE_REF_BYTES);
    assert_eq!(evidence.credential_identity, b"phase-0.2-probe");

    let mut tampered = wire;
    let last = tampered.last_mut().unwrap();
    *last ^= 0x80;
    assert!(inspect_key_package(&tampered, provider.crypto()).is_err());
}

#[test]
fn tls_codec_0_5_basic_credential_schema_matches_the_frozen_answer() {
    let credential: Credential = BasicCredential::new(vec![0x0a, 0x0b, 0x0c]).into();
    let encoded = credential.tls_serialize_detached().unwrap();
    assert_eq!(encoded, [0x00, 0x01, 0x03, 0x0a, 0x0b, 0x0c]);
    assert_eq!(
        Credential::tls_deserialize_exact(&encoded).unwrap(),
        credential
    );
    let mut trailing = encoded;
    trailing.push(0);
    assert!(Credential::tls_deserialize_exact(&trailing).is_err());
}

#[test]
fn strict_provider_rejects_every_non_required_classic_suite() {
    let provider = StrictOpenMlsProvider::default();
    for ciphersuite in [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
        Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
        Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
        Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
    ] {
        assert_eq!(
            provider.crypto().supports(ciphersuite),
            Err(openmls_traits::types::CryptoError::UnsupportedCiphersuite)
        );
    }
}

#[test]
fn key_package_admission_is_bounded_and_exact() {
    let provider = StrictOpenMlsProvider::default();
    let empty = inspect_key_package(&[], provider.crypto()).unwrap_err();
    assert!(matches!(empty, KeyPackageInspectionError::Empty));

    let oversized = vec![0u8; MAX_KEY_PACKAGE_BYTES + 1];
    let error = inspect_key_package(&oversized, provider.crypto()).unwrap_err();
    assert!(matches!(error, KeyPackageInspectionError::TooLarge));

    let (mut wire, _) = generate_key_package(&provider);
    wire.push(0);
    let error = inspect_key_package(&wire, provider.crypto()).unwrap_err();
    assert!(matches!(error, KeyPackageInspectionError::Decode(_)));
}

fn generate_key_package(provider: &StrictOpenMlsProvider) -> (Vec<u8>, Vec<u8>) {
    let signer = StrictSigner::generate(provider.crypto()).unwrap();
    signer.store(provider.storage()).unwrap();
    let leaf_key = signer.to_public_vec();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(b"phase-0.2-probe".to_vec()).into(),
        signature_key: leaf_key.clone().into(),
    };
    let bundle = KeyPackage::builder()
        .build(REQUIRED_CIPHERSUITE, provider, &signer, credential)
        .unwrap();
    let wire = bundle.key_package().tls_serialize_detached().unwrap();
    (wire, leaf_key)
}
