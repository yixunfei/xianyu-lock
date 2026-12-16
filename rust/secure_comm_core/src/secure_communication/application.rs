use super::codec::{Reader, Writer, nonzero_id};
use zeroize::{Zeroize, Zeroizing};

use super::control::{ControlKind, ControlMessageV1};
use super::crypto::{random_array, sha256};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{
    CONVERSATION_GENERATION_BYTES, MAX_APPLICATION_BYTES, MAX_APPLICATION_EXTENSION_BYTES,
    MAX_APPLICATION_EXTENSIONS, MAX_CONTROL_BYTES, MAX_CRITICAL_FEATURES, MAX_MLS_WIRE_BYTES,
    OBJECT_ID_BYTES, WIRE_FORMAT_VERSION_U32,
};

const MESSAGE_SCHEMA_VERSION: u32 = WIRE_FORMAT_VERSION_U32;
const MAX_BODY_BYTES: usize = MAX_APPLICATION_BYTES - 128;
const SUPPORTED_CRITICAL_FEATURES: &[u32] = &[];
const SUPPORTED_CRITICAL_EXTENSIONS: &[u32] = &[];
const READ_ACK_ENABLED: bool = false;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    Text = 1,
    AttachmentManifest = 2,
    DeliveryAck = 3,
    ReadAck = 4,
    UpdateRequest = 5,
    TransportOffer = 6,
    DeliveryChainRekey = 7,
    SessionClose = 8,
    ArtifactManifest = 9,
    MlsOpaque = 10,
    BootstrapAck = 11,
    CommitAck = 12,
}

impl TryFrom<u8> for MessageKind {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Text),
            2 => Ok(Self::AttachmentManifest),
            3 => Ok(Self::DeliveryAck),
            4 => Ok(Self::ReadAck),
            5 => Ok(Self::UpdateRequest),
            6 => Ok(Self::TransportOffer),
            7 => Ok(Self::DeliveryChainRekey),
            8 => Ok(Self::SessionClose),
            9 => Ok(Self::ArtifactManifest),
            10 => Ok(Self::MlsOpaque),
            11 => Ok(Self::BootstrapAck),
            12 => Ok(Self::CommitAck),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

impl MessageKind {
    pub fn control_kind(self) -> Option<ControlKind> {
        match self {
            Self::DeliveryAck => Some(ControlKind::DeliveryAck),
            Self::BootstrapAck => Some(ControlKind::BootstrapAck),
            Self::CommitAck => Some(ControlKind::CommitAck),
            Self::UpdateRequest => Some(ControlKind::UpdateRequest),
            Self::TransportOffer => Some(ControlKind::TransportOffer),
            Self::DeliveryChainRekey => Some(ControlKind::DeliveryChainRekey),
            Self::SessionClose => Some(ControlKind::SessionClose),
            _ => None,
        }
    }

    pub fn requires_delivery_ack(self) -> bool {
        !matches!(
            self,
            Self::DeliveryAck | Self::ReadAck | Self::BootstrapAck | Self::CommitAck
        )
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionPolicy {
    Persistent = 1,
    Ephemeral = 2,
    ViewOnce = 3,
}

impl TryFrom<u8> for RetentionPolicy {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Persistent),
            2 => Ok(Self::Ephemeral),
            3 => Ok(Self::ViewOnce),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

/// An explicitly versioned application extension. Unknown non-critical
/// extensions are retained byte-for-byte; unknown critical extensions fail
/// closed during validation.
#[derive(Clone, Eq, PartialEq)]
pub struct ApplicationExtension {
    pub extension_type: u32,
    pub critical: bool,
    pub value: Vec<u8>,
}

impl Drop for ApplicationExtension {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl core::fmt::Debug for ApplicationExtension {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ApplicationExtension")
            .field("extension_type", &self.extension_type)
            .field("critical", &self.critical)
            .field("value_bytes", &self.value.len())
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum ApplicationBody {
    Text(String),
    Opaque(Vec<u8>),
}

impl Drop for ApplicationBody {
    fn drop(&mut self) {
        match self {
            Self::Text(value) => value.zeroize(),
            Self::Opaque(value) => value.zeroize(),
        }
    }
}

impl core::fmt::Debug for ApplicationBody {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (kind, length) = match self {
            Self::Text(value) => ("text", value.len()),
            Self::Opaque(value) => ("opaque", value.len()),
        };
        formatter
            .debug_struct("ApplicationBody")
            .field("kind", &kind)
            .field("length", &length)
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ApplicationMessageV1 {
    pub conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
    pub message_id: [u8; OBJECT_ID_BYTES],
    pub kind: MessageKind,
    pub client_time_slot: Option<u64>,
    pub reply_to: Option<[u8; OBJECT_ID_BYTES]>,
    pub retention: RetentionPolicy,
    pub body: ApplicationBody,
    pub critical_features: Vec<u32>,
    pub extensions: Vec<ApplicationExtension>,
}

impl core::fmt::Debug for ApplicationMessageV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ApplicationMessageV1")
            .field("kind", &self.kind)
            .field("retention", &self.retention)
            .field("critical_feature_count", &self.critical_features.len())
            .field("extension_count", &self.extensions.len())
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl ApplicationMessageV1 {
    pub fn new_text(
        conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
        text: &str,
        retention: RetentionPolicy,
    ) -> SecureResult<Self> {
        if text.is_empty() || text.len() > MAX_BODY_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self {
            conversation_generation,
            message_id: random_array()?,
            kind: MessageKind::Text,
            client_time_slot: None,
            reply_to: None,
            retention,
            body: ApplicationBody::Text(text.to_owned()),
            critical_features: Vec::new(),
            extensions: Vec::new(),
        })
    }

    pub fn new_opaque(
        conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
        kind: MessageKind,
        payload: &[u8],
        retention: RetentionPolicy,
    ) -> SecureResult<Self> {
        if kind == MessageKind::ReadAck && !READ_ACK_ENABLED {
            return Err(SecureCommunicationError::UnsupportedValue);
        }
        if kind == MessageKind::Text || kind.control_kind().is_some() {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if payload.len() > body_limit(kind) {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self {
            conversation_generation,
            message_id: random_array()?,
            kind,
            client_time_slot: None,
            reply_to: None,
            retention,
            body: ApplicationBody::Opaque(payload.to_vec()),
            critical_features: Vec::new(),
            extensions: Vec::new(),
        })
    }

    pub fn new_control(
        conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
        control: ControlMessageV1,
        retention: RetentionPolicy,
    ) -> SecureResult<Self> {
        let kind = message_kind_for_control(control.kind());
        let payload = control.encode()?;
        Ok(Self {
            conversation_generation,
            message_id: random_array()?,
            kind,
            client_time_slot: None,
            reply_to: None,
            retention,
            body: ApplicationBody::Opaque(payload),
            critical_features: Vec::new(),
            extensions: Vec::new(),
        })
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_APPLICATION_BYTES);
        writer.put_u32(MESSAGE_SCHEMA_VERSION)?;
        writer.put_fixed(&self.conversation_generation)?;
        writer.put_fixed(&self.message_id)?;
        writer.put_u8(self.kind as u8)?;
        writer.put_option_u64(self.client_time_slot)?;
        writer.put_option_fixed(self.reply_to.as_ref())?;
        writer.put_u8(self.retention as u8)?;
        match &self.body {
            ApplicationBody::Text(text) => writer.put_string(text, MAX_BODY_BYTES)?,
            ApplicationBody::Opaque(bytes) => {
                writer.put_vec(bytes, body_limit(self.kind))?;
            }
        }
        writer.put_u16(self.critical_features.len() as u16)?;
        for feature in &self.critical_features {
            writer.put_u32(*feature)?;
        }
        writer.put_u16(self.extensions.len() as u16)?;
        for extension in &self.extensions {
            writer.put_u32(extension.extension_type)?;
            writer.put_u8(u8::from(extension.critical))?;
            writer.put_vec(&extension.value, MAX_APPLICATION_EXTENSION_BYTES)?;
        }
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_APPLICATION_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        let schema = reader.u32()?;
        if schema != MESSAGE_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let conversation_generation = reader.fixed()?;
        let message_id = reader.fixed()?;
        let kind = MessageKind::try_from(reader.u8()?)?;
        let client_time_slot = reader.option_u64()?;
        let reply_to = reader.option_fixed()?;
        let retention = RetentionPolicy::try_from(reader.u8()?)?;
        // Keep decoder scratch zeroizing while it is converted into the
        // typed body. This also covers malformed UTF-8/error paths.
        let raw_body = Zeroizing::new(reader.vec(body_limit(kind))?);
        let feature_count = reader.u16()? as usize;
        if feature_count > MAX_CRITICAL_FEATURES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut critical_features = Vec::with_capacity(feature_count);
        for _ in 0..feature_count {
            critical_features.push(reader.u32()?);
        }
        let extension_count = reader.u16()? as usize;
        if extension_count > MAX_APPLICATION_EXTENSIONS {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut extensions = Vec::with_capacity(extension_count);
        for _ in 0..extension_count {
            let extension_type = reader.u32()?;
            let flags = reader.u8()?;
            if extension_type == 0 || flags & !1 != 0 {
                return Err(SecureCommunicationError::NonCanonical);
            }
            extensions.push(ApplicationExtension {
                extension_type,
                critical: flags & 1 == 1,
                value: reader.vec(MAX_APPLICATION_EXTENSION_BYTES)?,
            });
        }
        reader.finish()?;
        let body = if kind == MessageKind::Text {
            let text = match String::from_utf8(raw_body.as_slice().to_vec()) {
                Ok(text) => text,
                Err(error) => {
                    let mut bytes = error.into_bytes();
                    bytes.zeroize();
                    return Err(SecureCommunicationError::InvalidUtf8);
                }
            };
            ApplicationBody::Text(text)
        } else {
            ApplicationBody::Opaque(raw_body.to_vec())
        };
        let value = Self {
            conversation_generation,
            message_id,
            kind,
            client_time_slot,
            reply_to,
            retention,
            body,
            critical_features,
            extensions,
        };
        value.validate_shape()?;
        Ok(value)
    }

    pub fn ciphertext_identity(&self, encoded_mls_ciphertext: &[u8]) -> SecureResult<[u8; 32]> {
        if encoded_mls_ciphertext.len() > MAX_MLS_WIRE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let message = self.encode()?;
        let mut input = Vec::with_capacity(message.len() + encoded_mls_ciphertext.len());
        input.extend_from_slice(&message);
        input.extend_from_slice(encoded_mls_ciphertext);
        Ok(sha256(&input))
    }

    pub fn decoded_control(&self) -> SecureResult<Option<ControlMessageV1>> {
        let Some(expected_kind) = self.kind.control_kind() else {
            return Ok(None);
        };
        let ApplicationBody::Opaque(bytes) = &self.body else {
            return Err(SecureCommunicationError::InvalidParameter);
        };
        let control = ControlMessageV1::decode(bytes)?;
        if control.kind() != expected_kind {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(Some(control))
    }

    pub fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.conversation_generation)?;
        nonzero_id(&self.message_id)?;
        if let Some(reply_to) = &self.reply_to {
            nonzero_id(reply_to)?;
        }
        if self.critical_features.len() > MAX_CRITICAL_FEATURES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        for pair in self.critical_features.windows(2) {
            if pair[0] >= pair[1] {
                return Err(SecureCommunicationError::NonCanonical);
            }
        }
        for feature in &self.critical_features {
            if SUPPORTED_CRITICAL_FEATURES.binary_search(feature).is_err() {
                return Err(SecureCommunicationError::UnsupportedValue);
            }
        }
        if self.extensions.len() > MAX_APPLICATION_EXTENSIONS {
            return Err(SecureCommunicationError::InvalidLength);
        }
        for pair in self.extensions.windows(2) {
            // Extension type is the semantic key. Allowing the same type
            // twice with different critical bits would make interpretation
            // depend on which duplicate a consumer chooses.
            if pair[0].extension_type >= pair[1].extension_type {
                return Err(SecureCommunicationError::NonCanonical);
            }
        }
        for extension in &self.extensions {
            if extension.extension_type == 0
                || extension.value.len() > MAX_APPLICATION_EXTENSION_BYTES
            {
                return Err(SecureCommunicationError::InvalidParameter);
            }
            if extension.critical
                && SUPPORTED_CRITICAL_EXTENSIONS
                    .binary_search(&extension.extension_type)
                    .is_err()
            {
                return Err(SecureCommunicationError::UnsupportedValue);
            }
        }
        if self.kind == MessageKind::ReadAck && !READ_ACK_ENABLED {
            return Err(SecureCommunicationError::UnsupportedValue);
        }
        let body_result = match (&self.kind, &self.body) {
            (MessageKind::Text, ApplicationBody::Text(text))
                if !text.is_empty() && text.len() <= MAX_BODY_BYTES =>
            {
                Ok(())
            }
            (MessageKind::Text, _) => Err(SecureCommunicationError::InvalidParameter),
            (_, ApplicationBody::Text(_)) => Err(SecureCommunicationError::InvalidParameter),
            (_, ApplicationBody::Opaque(bytes)) if bytes.len() <= body_limit(self.kind) => Ok(()),
            _ => Err(SecureCommunicationError::InvalidLength),
        };
        body_result?;
        self.decoded_control().map(|_| ())
    }
}

fn message_kind_for_control(kind: ControlKind) -> MessageKind {
    match kind {
        ControlKind::DeliveryAck => MessageKind::DeliveryAck,
        ControlKind::BootstrapAck => MessageKind::BootstrapAck,
        ControlKind::CommitAck => MessageKind::CommitAck,
        ControlKind::UpdateRequest => MessageKind::UpdateRequest,
        ControlKind::TransportOffer => MessageKind::TransportOffer,
        ControlKind::DeliveryChainRekey => MessageKind::DeliveryChainRekey,
        ControlKind::SessionClose => MessageKind::SessionClose,
    }
}

fn body_limit(kind: MessageKind) -> usize {
    match kind {
        MessageKind::DeliveryAck
        | MessageKind::ReadAck
        | MessageKind::UpdateRequest
        | MessageKind::TransportOffer
        | MessageKind::DeliveryChainRekey
        | MessageKind::SessionClose
        | MessageKind::BootstrapAck
        | MessageKind::CommitAck => MAX_CONTROL_BYTES,
        _ => MAX_BODY_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::{CommitAckV1, ControlMessageV1};

    #[test]
    fn text_message_round_trips_and_preserves_exact_bytes() {
        let message =
            ApplicationMessageV1::new_text([7; 16], "安全消息", RetentionPolicy::Persistent)
                .unwrap();
        let encoded = message.encode().unwrap();
        let decoded = ApplicationMessageV1::decode(&encoded).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn decoder_rejects_unknown_enum_and_trailing_bytes() {
        let message = ApplicationMessageV1::new_control(
            [8; 16],
            ControlMessageV1::CommitAck(CommitAckV1 {
                epoch: 2,
                commit_digest: [3; 32],
                transcript_hash: [4; 32],
            }),
            RetentionPolicy::Ephemeral,
        )
        .unwrap();
        let mut encoded = message.encode().unwrap();
        encoded[36] = 0xff;
        assert_eq!(
            ApplicationMessageV1::decode(&encoded),
            Err(SecureCommunicationError::UnsupportedValue)
        );
        let mut trailing = message.encode().unwrap();
        trailing.push(0);
        assert_eq!(
            ApplicationMessageV1::decode(&trailing),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn critical_features_must_be_strictly_sorted() {
        let mut message = ApplicationMessageV1::new_opaque(
            [9; 16],
            MessageKind::ArtifactManifest,
            b"artifact",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        message.critical_features = vec![2, 2];
        assert_eq!(
            message.validate_shape(),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn unknown_critical_features_fail_closed() {
        let mut message = ApplicationMessageV1::new_opaque(
            [12; 16],
            MessageKind::ArtifactManifest,
            b"artifact",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        message.critical_features = vec![1];
        assert_eq!(
            message.validate_shape(),
            Err(SecureCommunicationError::UnsupportedValue)
        );
    }

    #[test]
    fn unknown_non_critical_extensions_round_trip_and_critical_extensions_fail() {
        let mut message = ApplicationMessageV1::new_opaque(
            [13; 16],
            MessageKind::ArtifactManifest,
            b"artifact",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        message.extensions = vec![ApplicationExtension {
            extension_type: 9,
            critical: false,
            value: vec![1, 2, 3],
        }];
        let decoded = ApplicationMessageV1::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(decoded.extensions, message.extensions);
        message.extensions[0].critical = true;
        assert_eq!(
            message.validate_shape(),
            Err(SecureCommunicationError::UnsupportedValue)
        );
    }

    #[test]
    fn extension_type_cannot_be_repeated_with_a_different_critical_bit() {
        let mut message = ApplicationMessageV1::new_opaque(
            [15; 16],
            MessageKind::ArtifactManifest,
            b"artifact",
            RetentionPolicy::Persistent,
        )
        .unwrap();
        message.extensions = vec![
            ApplicationExtension {
                extension_type: 9,
                critical: false,
                value: vec![1],
            },
            ApplicationExtension {
                extension_type: 9,
                critical: true,
                value: vec![2],
            },
        ];
        assert_eq!(
            message.validate_shape(),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn read_ack_is_disabled_until_a_policy_explicitly_enables_it() {
        assert_eq!(
            ApplicationMessageV1::new_opaque(
                [14; 16],
                MessageKind::ReadAck,
                b"ack",
                RetentionPolicy::Ephemeral,
            ),
            Err(SecureCommunicationError::UnsupportedValue)
        );
    }

    #[test]
    fn control_messages_use_the_smaller_resource_budget() {
        let oversized = vec![0_u8; MAX_CONTROL_BYTES + 1];
        assert_eq!(
            ApplicationMessageV1::new_opaque(
                [10; 16],
                MessageKind::TransportOffer,
                &oversized,
                RetentionPolicy::Ephemeral,
            ),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn typed_control_kind_cannot_be_reinterpreted_or_acknowledged_recursively() {
        let control = ControlMessageV1::CommitAck(CommitAckV1 {
            epoch: 3,
            commit_digest: [21; 32],
            transcript_hash: [22; 32],
        });
        let message = ApplicationMessageV1::new_control(
            [20; 16],
            control.clone(),
            RetentionPolicy::Ephemeral,
        )
        .unwrap();
        assert_eq!(message.decoded_control().unwrap(), Some(control));
        assert!(!message.kind.requires_delivery_ack());

        let mut mismatched = message;
        mismatched.kind = MessageKind::BootstrapAck;
        assert_eq!(
            mismatched.validate_shape(),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn ciphertext_identity_rejects_unbounded_mls_input() {
        let message =
            ApplicationMessageV1::new_text([11; 16], "bounded", RetentionPolicy::Persistent)
                .unwrap();
        let oversized = vec![0_u8; MAX_MLS_WIRE_BYTES + 1];
        assert_eq!(
            message.ciphertext_identity(&oversized),
            Err(SecureCommunicationError::InvalidLength)
        );
    }
}
