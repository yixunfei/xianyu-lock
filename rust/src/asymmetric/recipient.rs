use hkdf::Hkdf;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{NativeError, NativeResult};

use super::codec;
use super::key::{AsymmetricKey, AsymmetricKeyKind};

const SECRET_BYTES: usize = 32;
const DERIVATION_SALT_BYTES: usize = 16;
const MAX_CAPSULE_BYTES: usize = 2048;
const ECDH_INFO_DOMAIN: &[u8] = b"cipher-vault/ecdh-es/v1\0";

pub(super) struct PreparedRecipient {
    pub secret: Zeroizing<[u8; SECRET_BYTES]>,
    pub capsule: Vec<u8>,
    pub derivation_salt: Vec<u8>,
}

pub(super) fn prepare(key: &AsymmetricKey) -> NativeResult<PreparedRecipient> {
    match &key.kind {
        AsymmetricKeyKind::MlDsa65 { .. } => Err(NativeError::UnsupportedAlgorithm),
        AsymmetricKeyKind::P256 { public, .. } => prepare_p256(key, public),
        AsymmetricKeyKind::P384 { public, .. } => prepare_p384(key, public),
        AsymmetricKeyKind::P521 { public, .. } => prepare_p521(key, public),
        AsymmetricKeyKind::Sm2 { public, .. } => {
            let mut secret = Zeroizing::new([0_u8; SECRET_BYTES]);
            crate::random::fill_slice(secret.as_mut())?;
            let encryptor = sm2::pke::EncryptingKey::new(*public);
            let cipher = encryptor
                .encrypt_cipher::<_, sm3_new::Sm3>(
                    &mut sm2::elliptic_curve::common::getrandom::SysRng,
                    secret.as_ref(),
                )
                .map_err(|_| NativeError::CryptoFailure)?;
            let capsule = cipher
                .to_vec(sm2::pke::Mode::C1C3C2, false)
                .map_err(|_| NativeError::CryptoFailure)?;
            Ok(PreparedRecipient {
                secret,
                capsule,
                derivation_salt: Vec::new(),
            })
        }
    }
}

pub(super) fn recover(
    key: &AsymmetricKey,
    capsule: &[u8],
    derivation_salt: &[u8],
) -> NativeResult<Zeroizing<[u8; SECRET_BYTES]>> {
    if capsule.is_empty() || capsule.len() > MAX_CAPSULE_BYTES {
        return Err(NativeError::InvalidParameter);
    }
    match &key.kind {
        AsymmetricKeyKind::MlDsa65 { .. } => Err(NativeError::UnsupportedAlgorithm),
        AsymmetricKeyKind::P256 {
            private: Some(private),
            ..
        } => recover_p256(key, private, capsule, derivation_salt),
        AsymmetricKeyKind::P384 {
            private: Some(private),
            ..
        } => recover_p384(key, private, capsule, derivation_salt),
        AsymmetricKeyKind::P521 {
            private: Some(private),
            ..
        } => recover_p521(key, private, capsule, derivation_salt),
        AsymmetricKeyKind::Sm2 {
            private: Some(private),
            ..
        } => {
            if !derivation_salt.is_empty() {
                return Err(NativeError::InvalidParameter);
            }
            let decryptor = sm2::pke::DecryptingKey::new(private.clone());
            let mut recovered = decryptor
                .decrypt(capsule)
                .map_err(|_| NativeError::AuthenticationFailed)?;
            copy_secret(&mut recovered)
        }
        _ => Err(NativeError::InvalidParameter),
    }
}

fn prepare_p256(key: &AsymmetricKey, public: &p256::PublicKey) -> NativeResult<PreparedRecipient> {
    let ephemeral = p256::ecdh::EphemeralSecret::generate();
    let capsule = ephemeral
        .public_key()
        .to_sec1_point(false)
        .as_ref()
        .to_vec();
    let mut salt = vec![0_u8; DERIVATION_SALT_BYTES];
    crate::random::fill_slice(&mut salt)?;
    let shared = ephemeral.diffie_hellman(public);
    let secret = derive_ecdh_secret(key, shared.raw_secret_bytes().as_ref(), &salt)?;
    Ok(PreparedRecipient {
        secret,
        capsule,
        derivation_salt: salt,
    })
}

fn prepare_p384(key: &AsymmetricKey, public: &p384::PublicKey) -> NativeResult<PreparedRecipient> {
    let ephemeral = p384::ecdh::EphemeralSecret::generate();
    let capsule = ephemeral
        .public_key()
        .to_sec1_point(false)
        .as_ref()
        .to_vec();
    let mut salt = vec![0_u8; DERIVATION_SALT_BYTES];
    crate::random::fill_slice(&mut salt)?;
    let shared = ephemeral.diffie_hellman(public);
    let secret = derive_ecdh_secret(key, shared.raw_secret_bytes().as_ref(), &salt)?;
    Ok(PreparedRecipient {
        secret,
        capsule,
        derivation_salt: salt,
    })
}

fn prepare_p521(key: &AsymmetricKey, public: &p521::PublicKey) -> NativeResult<PreparedRecipient> {
    let ephemeral = p521::ecdh::EphemeralSecret::generate();
    let capsule = ephemeral
        .public_key()
        .to_sec1_point(false)
        .as_ref()
        .to_vec();
    let mut salt = vec![0_u8; DERIVATION_SALT_BYTES];
    crate::random::fill_slice(&mut salt)?;
    let shared = ephemeral.diffie_hellman(public);
    let secret = derive_ecdh_secret(key, shared.raw_secret_bytes().as_ref(), &salt)?;
    Ok(PreparedRecipient {
        secret,
        capsule,
        derivation_salt: salt,
    })
}

fn recover_p256(
    key: &AsymmetricKey,
    private: &p256::SecretKey,
    capsule: &[u8],
    salt: &[u8],
) -> NativeResult<Zeroizing<[u8; SECRET_BYTES]>> {
    validate_ecdh_salt(salt)?;
    let public =
        p256::PublicKey::from_sec1_bytes(capsule).map_err(|_| NativeError::InvalidParameter)?;
    let shared = p256::ecdh::diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
    derive_ecdh_secret(key, shared.raw_secret_bytes().as_ref(), salt)
}

fn recover_p384(
    key: &AsymmetricKey,
    private: &p384::SecretKey,
    capsule: &[u8],
    salt: &[u8],
) -> NativeResult<Zeroizing<[u8; SECRET_BYTES]>> {
    validate_ecdh_salt(salt)?;
    let public =
        p384::PublicKey::from_sec1_bytes(capsule).map_err(|_| NativeError::InvalidParameter)?;
    let shared = p384::ecdh::diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
    derive_ecdh_secret(key, shared.raw_secret_bytes().as_ref(), salt)
}

fn recover_p521(
    key: &AsymmetricKey,
    private: &p521::SecretKey,
    capsule: &[u8],
    salt: &[u8],
) -> NativeResult<Zeroizing<[u8; SECRET_BYTES]>> {
    validate_ecdh_salt(salt)?;
    let public =
        p521::PublicKey::from_sec1_bytes(capsule).map_err(|_| NativeError::InvalidParameter)?;
    let shared = p521::ecdh::diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
    derive_ecdh_secret(key, shared.raw_secret_bytes().as_ref(), salt)
}

fn derive_ecdh_secret(
    key: &AsymmetricKey,
    shared: &[u8],
    salt: &[u8],
) -> NativeResult<Zeroizing<[u8; SECRET_BYTES]>> {
    let fingerprint = codec::fingerprint(key)?;
    let mut info = Zeroizing::new(Vec::with_capacity(
        ECDH_INFO_DOMAIN.len() + fingerprint.len() * 2,
    ));
    info.extend_from_slice(ECDH_INFO_DOMAIN);
    append_lower_hex(&mut info, &fingerprint);
    let mut secret = Zeroizing::new([0_u8; SECRET_BYTES]);
    Hkdf::<Sha256>::new(Some(salt), shared)
        .expand(&info, secret.as_mut())
        .map_err(|_| NativeError::CryptoFailure)?;
    Ok(secret)
}

fn validate_ecdh_salt(salt: &[u8]) -> NativeResult {
    if salt.len() == DERIVATION_SALT_BYTES {
        Ok(())
    } else {
        Err(NativeError::InvalidParameter)
    }
}

fn copy_secret(recovered: &mut Vec<u8>) -> NativeResult<Zeroizing<[u8; SECRET_BYTES]>> {
    if recovered.len() != SECRET_BYTES {
        recovered.zeroize();
        return Err(NativeError::AuthenticationFailed);
    }
    let mut secret = Zeroizing::new([0_u8; SECRET_BYTES]);
    secret.copy_from_slice(recovered);
    recovered.zeroize();
    Ok(secret)
}

fn append_lower_hex(output: &mut Vec<u8>, input: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in input {
        output.push(HEX[usize::from(byte >> 4)]);
        output.push(HEX[usize::from(byte & 0x0f)]);
    }
}
