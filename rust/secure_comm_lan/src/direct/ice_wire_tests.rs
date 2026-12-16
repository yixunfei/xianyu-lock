use super::*;
use crate::direct::ice::IceRole;

#[test]
fn request_round_trip_authenticates_and_preserves_attributes() {
    let message = IceWireMessage::binding_request([7; 12], 123, IceRole::Controlling, 9, true);
    let bytes = encode(&message, "peer-a", b"shared-password", true).unwrap();
    let decoded = decode(&bytes, "peer-a", b"shared-password").unwrap();
    assert_eq!(decoded, message);
}

#[test]
fn tampering_and_wrong_credentials_are_rejected() {
    let message = IceWireMessage::binding_request([1; 12], 1, IceRole::Controlled, 2, false);
    let mut bytes = encode(&message, "peer-a", b"password", true).unwrap();
    let index = bytes.len() - 12;
    bytes[index] ^= 1;
    assert_eq!(
        decode(&bytes, "peer-a", b"password"),
        Err(LanError::Rejected)
    );
    let bytes = encode(&message, "peer-a", b"password", true).unwrap();
    assert_eq!(
        decode(&bytes, "wrong", b"password"),
        Err(LanError::Rejected)
    );
    assert_eq!(decode(&bytes, "peer-a", b"other"), Err(LanError::Rejected));
}

#[test]
fn success_round_trip_supports_ipv4_and_ipv6_xor_mapping() {
    for value in [
        "8.8.8.8:4433".parse().unwrap(),
        "[2001:4860:4860::8888]:4433".parse().unwrap(),
    ] {
        let message = IceWireMessage::binding_success([4; 12], value);
        let bytes = encode(&message, "peer-a", b"password", true).unwrap();
        assert_eq!(decode(&bytes, "peer-a", b"password").unwrap(), message);
    }
}

#[test]
fn malformed_unknown_required_attribute_is_rejected() {
    let message = IceWireMessage::binding_request([2; 12], 1, IceRole::Controlling, 2, false);
    let mut bytes = encode(&message, "peer-a", b"password", false).unwrap();
    let integrity_start = bytes.len() - 24;
    bytes.splice(integrity_start..integrity_start, [0x00, 0x03, 0, 0]);
    let length = (bytes.len() - 20) as u16;
    bytes[2..4].copy_from_slice(&length.to_be_bytes());
    assert_eq!(
        decode(&bytes, "peer-a", b"password"),
        Err(LanError::Rejected)
    );
}

#[test]
fn duplicate_attributes_and_non_terminal_fingerprint_are_rejected() {
    let request = IceWireMessage::binding_request([3; 12], 1, IceRole::Controlling, 2, false);
    let original = encode(&request, "peer-a", b"password", false).unwrap();
    let mut duplicate_username = header(
        MessageClass::Request,
        request.transaction,
        original.len() - HEADER_LEN + 12,
    );
    append_attr(&mut duplicate_username, ATTR_USERNAME, b"peer-a");
    duplicate_username.extend_from_slice(&original[HEADER_LEN..]);
    let length = (duplicate_username.len() - HEADER_LEN) as u16;
    duplicate_username[2..4].copy_from_slice(&length.to_be_bytes());
    assert_eq!(
        decode(&duplicate_username, "peer-a", b"password"),
        Err(LanError::InvalidInput)
    );

    let success = IceWireMessage::binding_success([4; 12], "8.8.8.8:4433".parse().unwrap());
    let original = encode(&success, "peer-a", b"password", false).unwrap();
    let mut duplicate_mapping = header(
        MessageClass::Success,
        success.transaction,
        original.len() - HEADER_LEN + 12,
    );
    append_attr(
        &mut duplicate_mapping,
        ATTR_XOR_MAPPED_ADDRESS,
        &encode_xor_address("8.8.8.8:4433".parse().unwrap(), &success.transaction),
    );
    duplicate_mapping.extend_from_slice(&original[HEADER_LEN..]);
    let length = (duplicate_mapping.len() - HEADER_LEN) as u16;
    duplicate_mapping[2..4].copy_from_slice(&length.to_be_bytes());
    assert_eq!(
        decode(&duplicate_mapping, "peer-a", b"password"),
        Err(LanError::InvalidInput)
    );

    let mut trailing = encode(&request, "peer-a", b"password", true).unwrap();
    append_attr(&mut trailing, 0x8020, &[]);
    let length = (trailing.len() - HEADER_LEN) as u16;
    trailing[2..4].copy_from_slice(&length.to_be_bytes());
    assert_eq!(
        decode(&trailing, "peer-a", b"password"),
        Err(LanError::InvalidInput)
    );

    let mut after_integrity = encode(&request, "peer-a", b"password", false).unwrap();
    append_attr(&mut after_integrity, ATTR_PRIORITY, &1u32.to_be_bytes());
    let length = (after_integrity.len() - HEADER_LEN) as u16;
    after_integrity[2..4].copy_from_slice(&length.to_be_bytes());
    assert_eq!(
        decode(&after_integrity, "peer-a", b"password"),
        Err(LanError::InvalidInput)
    );
}

#[test]
fn message_classes_require_their_expected_attributes() {
    let request = IceWireMessage {
        class: MessageClass::Request,
        transaction: [5; 12],
        priority: Some(1),
        use_candidate: false,
        role: Some((IceRole::Controlling, 2)),
        mapped_address: Some("8.8.8.8:4433".parse().unwrap()),
        error_code: None,
    };
    assert_eq!(
        encode(&request, "peer-a", b"password", false),
        Err(LanError::InvalidInput)
    );

    let success = IceWireMessage {
        class: MessageClass::Success,
        transaction: [6; 12],
        priority: None,
        use_candidate: false,
        role: None,
        mapped_address: None,
        error_code: None,
    };
    assert_eq!(
        encode(&success, "peer-a", b"password", false),
        Err(LanError::InvalidInput)
    );

    for code in [200, 700] {
        let error = IceWireMessage::binding_error([7; 12], code);
        assert_eq!(
            encode(&error, "peer-a", b"password", false),
            Err(LanError::InvalidInput)
        );
    }
}

#[test]
fn message_integrity_uses_the_rfc4231_hmac_sha1_vector() {
    let key = [0x0b; 20];
    assert_eq!(
        hmac_sha1(&key, b"Hi There"),
        [
            0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
            0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00,
        ]
    );
}

#[test]
fn rfc5769_ipv4_response_vector_is_accepted_without_username() {
    let bytes = [
        0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6,
        0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76,
        0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1,
        0x12, 0xa6, 0x43, 0x00, 0x08, 0x00, 0x14, 0x2b, 0x91, 0xf5, 0x99, 0xfd, 0x9e, 0x90, 0xc3,
        0x8c, 0x74, 0x89, 0xf9, 0x2a, 0xf9, 0xba, 0x53, 0xf0, 0x6b, 0xe7, 0xd7, 0x80, 0x28, 0x00,
        0x04, 0xc0, 0x7d, 0x4c, 0x96,
    ];
    let decoded = decode(&bytes, "unused-for-response", b"VOkJxbRl1RmTxUk/WvJxBt").unwrap();
    assert_eq!(decoded.class, MessageClass::Success);
    assert_eq!(
        decoded.mapped_address,
        Some("192.0.2.1:32853".parse().unwrap())
    );
}
