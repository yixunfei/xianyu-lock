use super::*;
use cipher_vault_secure_comm_core::secure_communication::{
    IdentityRecoveryBlobV1, provision_first_device,
};

#[test]
fn protected_key_roundtrip_rejects_wrong_key_and_modified_package() {
    let first = key::generate().unwrap();
    let other = key::generate().unwrap();
    let (vault_key, vault, device) = provision_first_device(1, 100).unwrap();
    let mut encoded = key::with_recovery_key(first, |key| {
        Ok(
            IdentityRecoveryBlobV1::create(key, &vault_key, &vault, &device)
                .unwrap()
                .encode()
                .unwrap(),
        )
    })
    .unwrap();
    let blob = IdentityRecoveryBlobV1::decode(&encoded).unwrap();
    key::with_recovery_key(first, |key| {
        let (_, _, restored) = blob.restore(key).unwrap();
        assert_eq!(restored.root_public_key(), device.root_public_key());
        Ok(())
    })
    .unwrap();
    key::with_recovery_key(other, |key| {
        assert!(blob.restore(key).is_err());
        Ok(())
    })
    .unwrap();
    let last = encoded.len() - 1;
    encoded[last] ^= 1;
    let damaged = IdentityRecoveryBlobV1::decode(&encoded).unwrap();
    key::with_recovery_key(first, |key| {
        assert!(damaged.restore(key).is_err());
        Ok(())
    })
    .unwrap();
    crate::protected_secret::destroy(first).unwrap();
    crate::protected_secret::destroy(other).unwrap();
    assert!(key::with_raw_key(first, |_| Ok(())).is_err());
}

#[test]
fn imported_key_requires_exact_random_key_encoding_not_a_password() {
    for text in [b"password".as_slice(), &[b'0'; 64], &[b'G'; 64]] {
        let (mut handle, mut protection) = (0, 0);
        crate::protected_secret::create_credential_utf8(
            text.as_ptr(),
            text.len(),
            text.len(),
            &mut handle,
            &mut protection,
        )
        .unwrap();
        assert!(key::with_raw_key(handle, |_| Ok(())).is_err());
        crate::protected_secret::destroy(handle).unwrap();
    }
}

#[test]
fn malformed_request_clears_every_output_before_rejection() {
    let request = PortableRecoveryRequest {
        size: size_of::<PortableRecoveryRequest>() as u32,
        version: 9,
        operation: 1,
        reserved: 0,
        identity: u64::MAX,
        recovery_key: 0,
        directory: std::ptr::null(),
        directory_len: 0,
        input: std::ptr::null(),
        input_len: 0,
        output: std::ptr::null_mut(),
        capacity: 0,
    };
    let mut result: PortableRecoveryResult = unsafe { std::mem::zeroed() };
    result.size = size_of::<PortableRecoveryResult>() as u32;
    result.version = 1;
    result.recovery_key = u64::MAX;
    result.output_len = usize::MAX;
    result.identity.identity_handle = u64::MAX;
    assert_eq!(
        unsafe { cvt_secure_communication_protected_identity_recovery(&request, &mut result) },
        NativeError::InvalidParameter.code()
    );
    assert_eq!(result.recovery_key, 0);
    assert_eq!(result.output_len, 0);
    assert_eq!(result.identity.identity_handle, 0);
}

#[test]
fn revoked_runtime_cannot_export_even_with_a_well_formed_request() {
    crate::secure_communication::runtime_capabilities::cvt_secure_communication_runtime_revoke();
    let mut bytes = [0x55; 4096];
    let request = PortableRecoveryRequest {
        size: size_of::<PortableRecoveryRequest>() as u32,
        version: 1,
        operation: 1,
        reserved: 0,
        identity: 1,
        recovery_key: 0,
        directory: std::ptr::null(),
        directory_len: 0,
        input: std::ptr::null(),
        input_len: 0,
        output: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let mut result: PortableRecoveryResult = unsafe { std::mem::zeroed() };
    result.size = size_of::<PortableRecoveryResult>() as u32;
    result.version = 1;
    assert_eq!(
        unsafe { cvt_secure_communication_protected_identity_recovery(&request, &mut result) },
        NativeError::Unavailable.code()
    );
    assert_eq!(result.recovery_key, 0);
    assert_eq!(result.output_len, 0);
    assert!(bytes.iter().all(|byte| *byte == 0x55));
}
