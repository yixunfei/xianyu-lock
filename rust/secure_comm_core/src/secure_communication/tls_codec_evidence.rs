//! Byte-equivalence checks for the protocol wrapper around `tls_codec`.
//!
//! The wrapper now delegates primitive integers, options, and U32-prefixed
//! byte vectors to the pinned implementation. These tests cover the primitive
//! and representative certificate layer only; protocol-level field order,
//! collection invariants, and the complete interoperability matrix remain
//! separate approval gates.

#[cfg(test)]
mod tests {
    use tls_codec::{Deserialize, Serialize, TlsByteVecU32};

    use super::super::codec::{Reader, Writer};
    use super::super::identity::provision_fixed_first_device;

    #[test]
    fn integer_and_option_encodings_match_tls_codec() {
        let mut ours = Writer::new(128);
        ours.put_u16(0x1234).unwrap();
        ours.put_u32(0x1234_5678).unwrap();
        ours.put_u64(0x0123_4567_89ab_cdef).unwrap();
        ours.put_option_u64(Some(0xfeed_beef)).unwrap();
        ours.put_option_u64(None).unwrap();
        let ours = ours.finish();

        let mut expected = Vec::new();
        expected.extend_from_slice(&0x1234_u16.tls_serialize_detached().unwrap());
        expected.extend_from_slice(&0x1234_5678_u32.tls_serialize_detached().unwrap());
        expected.extend_from_slice(&0x0123_4567_89ab_cdef_u64.tls_serialize_detached().unwrap());
        expected.extend_from_slice(&Some(0xfeed_beef_u64).tls_serialize_detached().unwrap());
        expected.extend_from_slice(&Option::<u64>::None.tls_serialize_detached().unwrap());
        assert_eq!(ours, expected);

        let mut reader = Reader::new(&ours);
        assert_eq!(reader.u16().unwrap(), 0x1234);
        assert_eq!(reader.u32().unwrap(), 0x1234_5678);
        assert_eq!(reader.u64().unwrap(), 0x0123_4567_89ab_cdef);
        assert_eq!(reader.option_u64().unwrap(), Some(0xfeed_beef));
        assert_eq!(reader.option_u64().unwrap(), None);
        reader.finish().unwrap();
        assert_eq!(u16::tls_deserialize_exact(&ours[..2]).unwrap(), 0x1234);
    }

    #[test]
    fn u32_length_prefixed_vectors_match_tls_codec() {
        let bytes = b"canonical-vector";
        let mut ours = Writer::new(128);
        ours.put_vec(bytes, 128).unwrap();
        let ours = ours.finish();
        let expected = TlsByteVecU32::from_slice(bytes)
            .tls_serialize_detached()
            .unwrap();
        assert_eq!(ours, expected);
        assert_eq!(
            TlsByteVecU32::tls_deserialize_exact(&ours)
                .unwrap()
                .as_slice(),
            bytes
        );
        let mut trailing = ours.clone();
        trailing.push(0);
        assert!(matches!(
            TlsByteVecU32::tls_deserialize_exact(&trailing),
            Err(tls_codec::Error::TrailingData)
        ));
    }

    #[test]
    fn device_certificate_fields_have_tls_codec_equivalent_bytes() {
        let device = provision_fixed_first_device([91; 32], [92; 32], [93; 32], [94; 16], 1, 100)
            .unwrap()
            .2;
        let certificate = device.certificate();
        let ours = certificate.encode().unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&1_u16.tls_serialize_detached().unwrap());
        for bytes in [
            certificate.serial.tls_serialize_detached().unwrap(),
            certificate.predecessor_hash.to_vec(),
            certificate.root_public_key.to_vec(),
            certificate.device_id.to_vec(),
            certificate.device_signing_public_key.to_vec(),
            certificate.mls_leaf_signature_public_key.to_vec(),
            certificate.suite_id.tls_serialize_detached().unwrap(),
            certificate
                .not_before_slot
                .tls_serialize_detached()
                .unwrap(),
            certificate.not_after_slot.tls_serialize_detached().unwrap(),
            certificate.signature.to_vec(),
        ] {
            expected.extend_from_slice(&bytes);
        }
        assert_eq!(ours, expected);
    }
}
