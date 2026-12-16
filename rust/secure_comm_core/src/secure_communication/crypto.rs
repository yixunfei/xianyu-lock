use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tls_codec::{Serialize as _, VLByteSlice};
use zeroize::Zeroizing;

use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{KEY_PACKAGE_REF_BYTES, MAX_KEY_PACKAGE_BYTES, SECRET_BYTES};

type HmacSha256 = Hmac<Sha256>;

const MLS_KEY_PACKAGE_REF_LABEL: &[u8] = b"MLS 1.0 KeyPackage Reference";

pub const DOMAIN_CERTIFICATE: &[u8] = b"cvt.secure-comm/device-cert/v1";
pub const DOMAIN_IDENTITY_VAULT: &[u8] = b"cvt.secure-comm/identity-vault/v1";
pub const DOMAIN_INVITATION: &[u8] = b"cvt.secure-comm/pairing-invitation/v1";
pub const DOMAIN_CONTACT_CARD: &[u8] = b"cvt.secure-comm/public-contact-card/v1";
pub const DOMAIN_SAFETY: &[u8] = b"cvt.secure-comm/safety/v1";
pub const DOMAIN_BOOTSTRAP: &[u8] = b"cvt.secure-comm/bootstrap/v1";
pub const DOMAIN_BOOTSTRAP_ROUTE: &[u8] = b"cvt.secure-comm/bootstrap-route/v1";
pub const DOMAIN_DELIVERY_CHAIN: &[u8] = b"cvt.secure-comm/delivery-chain/v1";
pub const DOMAIN_CAPSULE_KEY: &[u8] = b"cvt.secure-comm/capsule-key/v1";
pub const DOMAIN_CAPSULE_AAD: &[u8] = b"cvt.secure-comm/capsule-aad/v1";
pub const DOMAIN_ATTACHMENT_AAD: &[u8] = b"cvt.secure-comm/attachment-chunk/v1";

pub fn random_array<const N: usize>() -> SecureResult<[u8; N]> {
    let mut output = [0_u8; N];
    getrandom::getrandom(&mut output).map_err(|_| SecureCommunicationError::RandomFailure)?;
    Ok(output)
}

pub fn random_bytes(length: usize) -> SecureResult<Zeroizing<Vec<u8>>> {
    let mut output = Zeroizing::new(vec![0_u8; length]);
    getrandom::getrandom(&mut output).map_err(|_| SecureCommunicationError::RandomFailure)?;
    Ok(output)
}

pub fn sha256(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// Computes the RFC 9420 `KeyPackageRef` for the mandatory SHA-256 suite.
///
/// The input must already be the exact canonical TLS presentation bytes of a
/// KeyPackage.  This helper deliberately does not parse or normalize the
/// package; callers must never hash a re-encoded approximation of hostile
/// input.
pub fn compute_key_package_ref(key_package: &[u8]) -> SecureResult<[u8; KEY_PACKAGE_REF_BYTES]> {
    if key_package.is_empty() || key_package.len() > MAX_KEY_PACKAGE_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut input = VLByteSlice(MLS_KEY_PACKAGE_REF_LABEL)
        .tls_serialize_detached()
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    input.extend_from_slice(
        &VLByteSlice(key_package)
            .tls_serialize_detached()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
    );
    Ok(sha256(&input))
}

pub fn hmac_sha256(key: &[u8], input: &[u8]) -> SecureResult<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    mac.update(input);
    let digest = mac.finalize().into_bytes();
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    Ok(output)
}

pub fn hkdf_expand(
    salt: &[u8],
    input_key_material: &[u8],
    info: &[u8],
    output_len: usize,
) -> SecureResult<Zeroizing<Vec<u8>>> {
    if output_len == 0 || output_len > 255 * 32 {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let hkdf = Hkdf::<Sha256>::new(Some(salt), input_key_material);
    let mut output = Zeroizing::new(vec![0_u8; output_len]);
    hkdf.expand(info, &mut output)
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
    Ok(output)
}

pub fn xchacha_encrypt(
    key: &[u8; SECRET_BYTES],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> SecureResult<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SecureCommunicationError::CryptoFailure)
}

pub fn xchacha_decrypt(
    key: &[u8; SECRET_BYTES],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> SecureResult<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| SecureCommunicationError::AuthenticationFailed)
}

pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.ct_eq(right).into()
}

pub fn append_length_prefixed(output: &mut Vec<u8>, value: &[u8]) -> SecureResult {
    let length = u32::try_from(value.len()).map_err(|_| SecureCommunicationError::InvalidLength)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn hmac_sha256_matches_the_standard_vector() {
        let digest = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog").unwrap();
        assert_eq!(
            digest,
            hex!("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8")
        );
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_case_one() {
        let ikm = [0x0b_u8; 22];
        let salt = hex!("000102030405060708090a0b0c");
        let info = hex!("f0f1f2f3f4f5f6f7f8f9");
        let output = hkdf_expand(&salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            &output[..],
            &hex!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }
}
