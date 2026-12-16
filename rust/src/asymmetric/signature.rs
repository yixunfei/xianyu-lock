use p256::ecdsa::signature::{Signer as EcSigner, Verifier as EcVerifier};
use p256::elliptic_curve::sec1::ToSec1Point;

use crate::error::{NativeError, NativeResult};

use super::key::{AsymmetricKey, AsymmetricKeyKind};

pub(super) const SM2_DISTINGUISHING_ID: &str = "1234567812345678";
const ML_DSA_CONTEXT: &[u8] = b"CVT/managed-signature/ML-DSA-65/v1";
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

pub(super) fn sign(key: &AsymmetricKey, message: &[u8]) -> NativeResult<Vec<u8>> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    match &key.kind {
        AsymmetricKeyKind::MlDsa65 {
            private: Some(key), ..
        } => key
            .expanded_key()
            .sign_randomized(
                message,
                ML_DSA_CONTEXT,
                &mut p256::elliptic_curve::common::getrandom::SysRng,
            )
            .map(|sig| sig.encode().to_vec())
            .map_err(|_| NativeError::CryptoFailure),
        AsymmetricKeyKind::P256 {
            private: Some(private),
            ..
        } => sign_p256(private, message),
        AsymmetricKeyKind::P384 {
            private: Some(private),
            ..
        } => sign_p384(private, message),
        AsymmetricKeyKind::P521 {
            private: Some(private),
            ..
        } => sign_p521(private, message),
        AsymmetricKeyKind::Sm2 {
            private: Some(private),
            ..
        } => {
            let signer = sm2::dsa::SigningKey::new(SM2_DISTINGUISHING_ID, private)
                .map_err(|_| NativeError::InvalidParameter)?;
            let signature: sm2::dsa::Signature = signer.sign(message);
            Ok(signature.to_bytes().to_vec())
        }
        _ => Err(NativeError::InvalidParameter),
    }
}

pub(super) fn verify(key: &AsymmetricKey, message: &[u8], signature: &[u8]) -> bool {
    if message.len() > MAX_MESSAGE_BYTES {
        return false;
    }
    match &key.kind {
        AsymmetricKeyKind::MlDsa65 { public, .. } => {
            ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature)
                .is_ok_and(|sig| public.verify_with_context(message, ML_DSA_CONTEXT, &sig))
        }
        AsymmetricKeyKind::P256 { public, .. } => verify_p256(public, message, signature),
        AsymmetricKeyKind::P384 { public, .. } => verify_p384(public, message, signature),
        AsymmetricKeyKind::P521 { public, .. } => verify_p521(public, message, signature),
        AsymmetricKeyKind::Sm2 { public, .. } => {
            let Ok(signature) = sm2::dsa::Signature::from_slice(signature) else {
                return false;
            };
            let Ok(verifier) = sm2::dsa::VerifyingKey::new(SM2_DISTINGUISHING_ID, *public) else {
                return false;
            };
            verifier.verify(message, &signature).is_ok()
        }
    }
}

fn sign_p256(private: &p256::SecretKey, message: &[u8]) -> NativeResult<Vec<u8>> {
    let signer = p256::ecdsa::SigningKey::from_bytes(&private.to_bytes())
        .map_err(|_| NativeError::InvalidParameter)?;
    let signature: p256::ecdsa::Signature = signer.sign(message);
    let signature = signature.normalize_s();
    Ok(signature.to_der().as_bytes().to_vec())
}

fn sign_p384(private: &p384::SecretKey, message: &[u8]) -> NativeResult<Vec<u8>> {
    let signer = p384::ecdsa::SigningKey::from_bytes(&private.to_bytes())
        .map_err(|_| NativeError::InvalidParameter)?;
    let signature: p384::ecdsa::Signature = signer.sign(message);
    let signature = signature.normalize_s();
    Ok(signature.to_der().as_bytes().to_vec())
}

fn sign_p521(private: &p521::SecretKey, message: &[u8]) -> NativeResult<Vec<u8>> {
    let signer = p521::ecdsa::SigningKey::from_bytes(&private.to_bytes())
        .map_err(|_| NativeError::InvalidParameter)?;
    let signature: p521::ecdsa::Signature = signer.sign(message);
    let signature = signature.normalize_s();
    Ok(signature.to_der().as_bytes().to_vec())
}

fn verify_p256(public: &p256::PublicKey, message: &[u8], encoded: &[u8]) -> bool {
    let Ok(signature) = p256::ecdsa::Signature::from_der(encoded) else {
        return false;
    };
    if signature.to_der().as_bytes() != encoded || signature != signature.normalize_s() {
        return false;
    }
    let Ok(verifier) =
        p256::ecdsa::VerifyingKey::from_sec1_bytes(public.to_sec1_point(false).as_ref())
    else {
        return false;
    };
    verifier.verify(message, &signature).is_ok()
}

fn verify_p384(public: &p384::PublicKey, message: &[u8], encoded: &[u8]) -> bool {
    let Ok(signature) = p384::ecdsa::Signature::from_der(encoded) else {
        return false;
    };
    if signature.to_der().as_bytes() != encoded || signature != signature.normalize_s() {
        return false;
    }
    let Ok(verifier) =
        p384::ecdsa::VerifyingKey::from_sec1_bytes(public.to_sec1_point(false).as_ref())
    else {
        return false;
    };
    verifier.verify(message, &signature).is_ok()
}

fn verify_p521(public: &p521::PublicKey, message: &[u8], encoded: &[u8]) -> bool {
    let Ok(signature) = p521::ecdsa::Signature::from_der(encoded) else {
        return false;
    };
    if signature.to_der().as_bytes() != encoded || signature != signature.normalize_s() {
        return false;
    }
    let Ok(verifier) =
        p521::ecdsa::VerifyingKey::from_sec1_bytes(public.to_sec1_point(false).as_ref())
    else {
        return false;
    };
    verifier.verify(message, &signature).is_ok()
}
