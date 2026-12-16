use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{NativeError, NativeResult};

use super::key::AsymmetricKey;
use super::private_envelope;

const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";
const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const MAX_PEM_BYTES: usize = 96 * 1024;

pub(super) fn parse(pem: &[u8], passphrase: &[u8]) -> NativeResult<AsymmetricKey> {
    if pem.is_empty() || pem.len() > MAX_PEM_BYTES || passphrase.len() > 64 * 1024 {
        return Err(NativeError::InvalidParameter);
    }
    let (label, document) =
        pem_rfc7468::decode_vec(pem).map_err(|_| NativeError::InvalidParameter)?;
    let document = Zeroizing::new(document);
    match label {
        PUBLIC_KEY_LABEL => {
            if !passphrase.is_empty() {
                return Err(NativeError::InvalidParameter);
            }
            AsymmetricKey::from_public_der(&document)
        }
        PRIVATE_KEY_LABEL => AsymmetricKey::from_private_der(&document, false),
        private_envelope::PEM_LABEL => {
            let (algorithm, private_der) = private_envelope::decrypt(&document, passphrase)?;
            let parsed = AsymmetricKey::from_private_der(&private_der, true);
            let key = parsed?;
            if key.algorithm() != algorithm {
                return Err(NativeError::AuthenticationFailed);
            }
            Ok(key)
        }
        _ => Err(NativeError::InvalidParameter),
    }
}

pub(super) fn export_public(key: &AsymmetricKey) -> NativeResult<Vec<u8>> {
    let mut der = key.public_der()?;
    let pem = encode_pem(PUBLIC_KEY_LABEL, &der);
    der.zeroize();
    pem
}

pub(super) fn export_private(key: &AsymmetricKey, passphrase: &[u8]) -> NativeResult<Vec<u8>> {
    let der = Zeroizing::new(key.private_der()?);
    if passphrase.is_empty() {
        encode_pem(PRIVATE_KEY_LABEL, &der)
    } else {
        let envelope = Zeroizing::new(private_envelope::encrypt(
            key.algorithm(),
            &der,
            passphrase,
        )?);
        encode_pem(private_envelope::PEM_LABEL, &envelope)
    }
}

pub(super) fn fingerprint(key: &AsymmetricKey) -> NativeResult<[u8; 32]> {
    if let super::key::AsymmetricKeyKind::MlDsa65 { public, .. } = &key.kind {
        let bytes = public.encode();
        let mut hash = Sha256::new();
        for field in [b"CVT/KID/1".as_slice(), b"signer", b"ML-DSA-65", &bytes] {
            hash.update((field.len() as u32).to_be_bytes());
            hash.update(field);
        }
        return Ok(hash.finalize().into());
    }
    let mut der = key.public_der()?;
    let digest: [u8; 32] = Sha256::digest(&der).into();
    der.zeroize();
    Ok(digest)
}

fn encode_pem(label: &str, der: &[u8]) -> NativeResult<Vec<u8>> {
    pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, der)
        .map(String::into_bytes)
        .map_err(|_| NativeError::CryptoFailure)
}
