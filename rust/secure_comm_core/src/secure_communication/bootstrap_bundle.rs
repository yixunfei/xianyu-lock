//! Canonical two-member MLS bootstrap payload.

use super::capsule::{ObjectKind, OpenedCapsule};
use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::sha256;
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_BOOTSTRAP_BUNDLE_BYTES, MAX_MLS_WIRE_BYTES, OBJECT_ID_BYTES,
    WIRE_FORMAT_VERSION_U16,
};
use super::mls_boundary::{MlsHandshakeMessage, MlsWireMessage};

const BOOTSTRAP_SCHEMA_VERSION: u16 = WIRE_FORMAT_VERSION_U16;

/// The exact payload carried by an invitation/bootstrap capsule. Welcome
/// must carry the ratchet-tree extension and remains opaque until an approved
/// provider validates it. The Add Commit is intentionally not duplicated.
#[derive(Clone, Eq, PartialEq)]
pub struct BootstrapBundleV1 {
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    welcome: MlsHandshakeMessage,
    initial_message: Option<MlsWireMessage>,
}

impl core::fmt::Debug for BootstrapBundleV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("BootstrapBundleV1")
            .field("invitation_id", &"<redacted>")
            .field("key_package_ref", &"<redacted>")
            .field("welcome", &self.welcome)
            .field("has_initial_message", &self.initial_message.is_some())
            .finish()
    }
}

impl BootstrapBundleV1 {
    pub fn new(
        invitation_id: [u8; 16],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
        welcome: MlsHandshakeMessage,
        initial_message: Option<MlsWireMessage>,
    ) -> SecureResult<Self> {
        let bundle = Self {
            invitation_id,
            key_package_ref,
            welcome,
            initial_message,
        };
        bundle.validate_shape()?;
        Ok(bundle)
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BOOTSTRAP_BUNDLE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != BOOTSTRAP_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let invitation_id = reader.fixed()?;
        let key_package_ref = reader.fixed()?;
        let welcome = MlsHandshakeMessage::new(&reader.vec(MAX_MLS_WIRE_BYTES)?)?;
        let initial_message = match reader.u8()? {
            0 => None,
            1 => Some(MlsWireMessage::new(&reader.vec(MAX_MLS_WIRE_BYTES)?)?),
            _ => return Err(SecureCommunicationError::NonCanonical),
        };
        reader.finish()?;
        Self::new(invitation_id, key_package_ref, welcome, initial_message)
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_BOOTSTRAP_BUNDLE_BYTES);
        writer.put_u16(BOOTSTRAP_SCHEMA_VERSION)?;
        writer.put_fixed(&self.invitation_id)?;
        writer.put_fixed(&self.key_package_ref)?;
        writer.put_vec(self.welcome.as_bytes(), MAX_MLS_WIRE_BYTES)?;
        match &self.initial_message {
            Some(message) => {
                writer.put_u8(1)?;
                writer.put_vec(message.as_bytes(), MAX_MLS_WIRE_BYTES)?;
            }
            None => writer.put_u8(0)?,
        }
        Ok(writer.finish())
    }

    pub fn digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn invitation_id(&self) -> [u8; 16] {
        self.invitation_id
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub fn welcome(&self) -> &MlsHandshakeMessage {
        &self.welcome
    }

    pub fn initial_message(&self) -> Option<&MlsWireMessage> {
        self.initial_message.as_ref()
    }

    /// Converts an already authenticated capsule payload into a bundle and
    /// repeats the identifier binding before any provider work is attempted.
    pub fn from_opened(
        opened: &OpenedCapsule,
        expected_invitation_id: [u8; 16],
        expected_key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<Self> {
        if opened.object_kind != ObjectKind::Invitation
            || opened.object_id == [0_u8; OBJECT_ID_BYTES]
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let bundle = Self::decode(&opened.payload)?;
        if bundle.invitation_id != expected_invitation_id
            || bundle.key_package_ref != expected_key_package_ref
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(bundle)
    }

    pub(crate) fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.invitation_id)?;
        nonzero_id(&self.key_package_ref)?;
        if self.welcome.as_bytes().is_empty()
            || self.welcome.as_bytes().len() > MAX_MLS_WIRE_BYTES
            || self
                .initial_message
                .as_ref()
                .is_some_and(|message| message.as_bytes().is_empty())
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let encoded_len = 2_usize
            .checked_add(16)
            .and_then(|value| value.checked_add(KEY_PACKAGE_REF_BYTES))
            .and_then(|value| value.checked_add(4 + self.welcome.as_bytes().len()))
            .and_then(|value| {
                value.checked_add(
                    1 + self
                        .initial_message
                        .as_ref()
                        .map_or(0, |message| 4 + message.as_bytes().len()),
                )
            })
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if encoded_len > MAX_BOOTSTRAP_BUNDLE_BYTES {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        Ok(())
    }
}
