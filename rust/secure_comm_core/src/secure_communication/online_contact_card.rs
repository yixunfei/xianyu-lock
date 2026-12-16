//! Signed online discovery envelope and HPKE return invitation. Inner cards
//! remain the MLS publication proof; neither signature creates peer trust.
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType},
};
use zeroize::Zeroizing;

use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{random_array, sha256};
use super::error::{SecureCommunicationError as Error, SecureResult};
use super::limits::PROTOCOL_MAJOR;
use super::openmls_provider::StrictCrypto;
use super::{DeviceIdentity, PublicContactCardV1};

const MAGIC: &[u8; 8] = b"CVTONC01";
const RETURN_MAGIC: &[u8; 8] = b"CVTORI01";
const DOMAIN: &[u8] = b"cvt.secure-comm/online-card/v1";
const RETURN_DOMAIN: &[u8] = b"cvt.secure-comm/online-return/v1";
const CARD_TYPE: u8 = 9;
pub const MAX_ONLINE_CARD_BYTES: usize = 128 * 1024;
pub const MAX_RETURN_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlineCardService {
    pub endpoint: String,
    pub certificate_pem: Vec<u8>,
}

impl OnlineCardService {
    pub fn validate(&self) -> SecureResult {
        let authority = self
            .endpoint
            .strip_prefix("https://")
            .and_then(|v| v.strip_suffix("/public-card/v1"))
            .ok_or(Error::InvalidParameter)?;
        let host = if let Some((host, port)) = authority.split_once(':') {
            let number = port.parse::<u16>().map_err(|_| Error::InvalidParameter)?;
            if number == 0 || number == 443 || number.to_string() != port {
                return Err(Error::InvalidParameter);
            }
            host
        } else {
            authority
        };
        if host.is_empty()
            || host.len() > 253
            || host
                .bytes()
                .any(|b| !b.is_ascii_lowercase() && !b.is_ascii_digit() && b != b'.' && b != b'-')
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
            })
            || self.certificate_pem.len() > 16384
            || !self
                .certificate_pem
                .starts_with(b"-----BEGIN CERTIFICATE-----\n")
            || !self
                .certificate_pem
                .ends_with(b"-----END CERTIFICATE-----\n")
            || self.certificate_pem[1..]
                .windows(28)
                .any(|s| s == b"-----BEGIN CERTIFICATE-----\n")
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct OnlineContactCard {
    pub card: PublicContactCardV1,
    pub service: OnlineCardService,
    pub encryption_public_key: [u8; 32],
    signature: [u8; 64],
}

fn config() -> HpkeConfig {
    HpkeConfig(
        HpkeKemType::DhKem25519,
        HpkeKdfType::HkdfSha256,
        HpkeAeadType::ChaCha20Poly1305,
    )
}

pub fn generate_return_key() -> SecureResult<(Zeroizing<Vec<u8>>, [u8; 32])> {
    let seed = Zeroizing::new(random_array::<32>()?);
    let pair = StrictCrypto::system()
        .derive_hpke_keypair(config(), seed.as_ref())
        .map_err(|_| Error::Unavailable)?;
    let public = pair
        .public
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength)?;
    Ok((Zeroizing::new(pair.private.to_vec()), public))
}

impl OnlineContactCard {
    pub fn create(
        identity: &DeviceIdentity,
        card: PublicContactCardV1,
        service: OnlineCardService,
        encryption_public_key: [u8; 32],
    ) -> SecureResult<Self> {
        service.validate()?;
        nonzero_id(&encryption_public_key)?;
        let certificate = card.verify()?;
        if certificate != *identity.certificate() {
            return Err(Error::AuthenticationFailed);
        }
        let mut value = Self {
            card,
            service,
            encryption_public_key,
            signature: [0; 64],
        };
        value.signature = identity.sign_device(DOMAIN, CARD_TYPE, &value.unsigned()?);
        Ok(value)
    }

    fn unsigned(&self) -> SecureResult<Vec<u8>> {
        self.service.validate()?;
        nonzero_id(&self.encryption_public_key)?;
        let mut writer = Writer::new(MAX_ONLINE_CARD_BYTES - 64);
        writer.put_fixed(MAGIC)?;
        writer.put_vec(&self.card.encode()?, MAX_ONLINE_CARD_BYTES)?;
        writer.put_string(&self.service.endpoint, 512)?;
        writer.put_vec(&self.service.certificate_pem, 16384)?;
        writer.put_fixed(&self.encryption_public_key)?;
        Ok(writer.finish())
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        let mut bytes = self.unsigned()?;
        bytes.extend_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.len() > MAX_ONLINE_CARD_BYTES {
            return Err(Error::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.fixed::<8>()? != *MAGIC {
            return Err(Error::UnsupportedVersion);
        }
        let card = PublicContactCardV1::decode(&reader.vec(MAX_ONLINE_CARD_BYTES)?)?;
        let endpoint = String::from_utf8(reader.vec(512)?).map_err(|_| Error::InvalidParameter)?;
        let certificate_pem = reader.vec(16384)?;
        let encryption_public_key = reader.fixed()?;
        let signature = reader.fixed()?;
        reader.finish()?;
        let value = Self {
            card,
            service: OnlineCardService {
                endpoint,
                certificate_pem,
            },
            encryption_public_key,
            signature,
        };
        value.verify()?;
        Ok(value)
    }

    pub fn verify(&self) -> SecureResult {
        let certificate = self.card.verify()?;
        let key = VerifyingKey::from_bytes(&certificate.device_signing_public_key)
            .map_err(|_| Error::SignatureInvalid)?;
        let mut input = DOMAIN.to_vec();
        input.extend_from_slice(&PROTOCOL_MAJOR.to_be_bytes());
        input.push(CARD_TYPE);
        input.extend_from_slice(&self.unsigned()?);
        key.verify(&input, &Signature::from_bytes(&self.signature))
            .map_err(|_| Error::SignatureInvalid)
    }

    fn return_context(&self, entry_id: [u8; 16], slot: u64) -> SecureResult<Vec<u8>> {
        self.verify()?;
        self.card.verify_at(slot)?;
        if !self
            .card
            .entries
            .iter()
            .any(|e| e.entry_id(self.card.card_id) == Ok(entry_id))
        {
            return Err(Error::AuthenticationFailed);
        }
        let mut context = RETURN_DOMAIN.to_vec();
        context.extend_from_slice(&sha256(&self.encode()?));
        context.extend_from_slice(&entry_id);
        Ok(context)
    }

    pub fn seal_return(
        &self,
        entry_id: [u8; 16],
        slot: u64,
        invitation: &[u8],
    ) -> SecureResult<Vec<u8>> {
        if invitation.is_empty() || invitation.len() > MAX_RETURN_BYTES - 60 {
            return Err(Error::InvalidLength);
        }
        let context = self.return_context(entry_id, slot)?;
        let encrypted = StrictCrypto::system()
            .hpke_seal(
                config(),
                &self.encryption_public_key,
                &context,
                &context,
                invitation,
            )
            .map_err(|_| Error::AuthenticationFailed)?;
        let mut writer = Writer::new(MAX_RETURN_BYTES);
        writer.put_fixed(RETURN_MAGIC)?;
        writer.put_fixed(encrypted.kem_output.as_slice())?;
        writer.put_vec(encrypted.ciphertext.as_slice(), MAX_RETURN_BYTES - 44)?;
        Ok(writer.finish())
    }

    pub fn open_return(
        &self,
        entry_id: [u8; 16],
        slot: u64,
        private: &[u8],
        sealed: &[u8],
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        if sealed.len() > MAX_RETURN_BYTES {
            return Err(Error::InvalidLength);
        }
        let context = self.return_context(entry_id, slot)?;
        let mut reader = Reader::new(sealed);
        if reader.fixed::<8>()? != *RETURN_MAGIC {
            return Err(Error::UnsupportedVersion);
        }
        let kem: [u8; 32] = reader.fixed()?;
        let ciphertext = reader.vec(MAX_RETURN_BYTES - 44)?;
        reader.finish()?;
        let input = HpkeCiphertext {
            kem_output: kem.as_slice().into(),
            ciphertext: ciphertext.into(),
        };
        StrictCrypto::system()
            .hpke_open(config(), &input, private, &context, &context)
            .map(Zeroizing::new)
            .map_err(|_| Error::AuthenticationFailed)
    }
}

pub fn generate_receiver_token() -> SecureResult<Zeroizing<[u8; 32]>> {
    random_array().map(Zeroizing::new)
}

#[cfg(test)]
#[path = "online_contact_card_tests.rs"]
mod tests;
