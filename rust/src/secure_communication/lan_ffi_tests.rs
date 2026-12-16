use super::*;
use cipher_vault_secure_comm_lan::LanEndpoint;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn request(operation: u32, handle: u64, send_id: u64) -> LanRequest {
    LanRequest {
        size: size_of::<LanRequest>() as u32,
        version: 1,
        operation,
        reserved: 0,
        handle,
        input: std::ptr::null(),
        input_length: 0,
        peer: std::ptr::null(),
        peer_length: 0,
        output: std::ptr::null_mut(),
        output_capacity: 0,
        send_id,
        idle_timeout_ms: 0,
        total_timeout_ms: 0,
    }
}

fn invoke_request(request: &LanRequest) -> (i32, LanOutput) {
    let mut output = unsafe { std::mem::zeroed() };
    let code = unsafe { cvt_secure_communication_lan(request, &mut output) };
    (code, output)
}

#[test]
fn lan_abi_rejects_old_layout_unbound_ids_and_timeout_fields_on_controls() {
    let mut value = request(7, 1, 1);
    value.version = 2;
    assert_eq!(
        invoke_request(&value).0,
        NativeError::InvalidParameter.code()
    );
    value.version = 1;
    value.send_id = 0;
    assert_eq!(
        invoke_request(&value).0,
        NativeError::InvalidParameter.code()
    );
    value.send_id = 1;
    value.idle_timeout_ms = 1;
    assert_eq!(
        invoke_request(&value).0,
        NativeError::InvalidParameter.code()
    );
}

#[test]
fn lan_listener_start_requires_current_strict_native_evidence() {
    let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
    super::super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
    let address = b"127.0.0.1:0";
    let mut bytes = [0x55; 4096];
    let mut value = request(1, 0, 0);
    value.input = address.as_ptr();
    value.input_length = address.len();
    value.output = bytes.as_mut_ptr();
    value.output_capacity = bytes.len();
    let (code, output) = invoke_request(&value);
    assert_eq!(code, NativeError::Unavailable.code());
    assert_eq!(output.handle, 0);
    assert_eq!(output.output_length, 0);
    assert!(bytes.iter().all(|byte| *byte == 0x55));
}

#[test]
fn lan_abi_controls_keep_send_ownership_and_allow_cleanup_without_core_proofs() {
    let sender = Arc::new(
        LanEndpoint::start(
            "127.0.0.1:0".parse().unwrap(),
            Duration::from_secs(120),
            Arc::new(|| false),
        )
        .unwrap(),
    );
    let receiver = LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap();
    // Inject only the transport fixture; production send admission is not altered.
    let handle = backend::register_test_endpoint(sender.clone());
    let passive = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut offer = receiver.offer().unwrap().clone();
    offer.address = passive.local_addr().unwrap();
    let id = sender
        .start_send(
            &offer,
            b"ABI ciphertext fixture",
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(
        invoke_request(&request(8, handle, id + 1)).0,
        NativeError::InvalidParameter.code()
    );
    assert_eq!(invoke_request(&request(8, handle, id)).0, 0);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, snapshot) = invoke_request(&request(7, handle, id));
        assert_eq!(code, 0);
        assert_eq!(snapshot.version, 1);
        assert_eq!(snapshot.size as usize, size_of::<LanOutput>());
        assert_eq!(snapshot.send_id, id);
        assert!(snapshot.bytes_transferred <= b"ABI ciphertext fixture".len() as u64);
        if snapshot.send_status != 1 {
            assert_eq!(snapshot.send_status, 4);
            assert_eq!(snapshot.send_error, 9);
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(invoke_request(&request(9, handle, id)).0, 0);
    assert_eq!(invoke_request(&request(2, handle, 0)).0, 0);
    assert_eq!(invoke_request(&request(6, handle, 0)).0, 0);
}
