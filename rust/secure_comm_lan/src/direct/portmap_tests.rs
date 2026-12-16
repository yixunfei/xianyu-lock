//! RFC 6887 fixed vectors and gateway policy regressions. No real gateway IO.
use super::*;

// Independently transcribed RFC 6887 sections 7.1/11.1 response: success,
// 120-second lease, epoch 7, nonce 00..0b, UDP, internal 5000,
// external 40000 at 203.0.114.7 (IPv4-mapped IPv6).
const RFC_RESPONSE: [u8; 60] = [
    2, 130, 0, 0, 0, 0, 0, 120, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5,
    6, 7, 8, 9, 10, 11, 17, 0, 0, 0, 19, 136, 156, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 203,
    0, 114, 7,
];
const RFC_REQUEST: [u8; 60] = [
    2, 2, 0, 0, 0, 0, 0, 120, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 168, 1, 20, 0, 1, 2, 3,
    4, 5, 6, 7, 8, 9, 10, 11, 17, 0, 0, 0, 19, 136, 19, 136, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0,
];

fn internal() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 5000)
}
fn nonce() -> [u8; 12] {
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
}

#[test]
fn pcp_request_and_response_match_independent_rfc_vectors() {
    assert_eq!(pcp_request(&nonce(), internal(), 120), RFC_REQUEST);
    let (external, lease) = pcp_response(&RFC_RESPONSE, &nonce(), internal()).unwrap();
    assert_eq!(external, "203.0.114.7:40000".parse().unwrap());
    assert_eq!(lease, Duration::from_secs(120));
    let deletion = pcp_request(&nonce(), internal(), 0);
    assert_eq!(&deletion[4..8], &[0; 4]);
}

#[test]
fn pcp_response_rejects_wrong_fields_and_unbounded_lease() {
    for index in [0, 1, 2, 12, 24, 36, 37, 40, 44] {
        let mut packet = RFC_RESPONSE;
        packet[index] ^= 1;
        assert!(
            pcp_response(&packet, &nonce(), internal()).is_err(),
            "field {index}"
        );
    }
    for lifetime in [0, PCP_LIFETIME + 1, u32::MAX] {
        let mut packet = RFC_RESPONSE;
        packet[4..8].copy_from_slice(&lifetime.to_be_bytes());
        assert!(pcp_response(&packet, &nonce(), internal()).is_err());
    }
    let mut packet = RFC_RESPONSE;
    packet[3] = 2;
    assert_eq!(
        pcp_response(&packet, &nonce(), internal()),
        Err(LanError::Rejected)
    );
    assert!(pcp_response(&RFC_RESPONSE[..59], &nonce(), internal()).is_err());
}

#[test]
fn pcp_network_fixture_uses_rfc_response_layout() {
    let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
    responder
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = responder.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut request = [0; 60];
        let (size, from) = responder.recv_from(&mut request).unwrap();
        assert_eq!(size, 60);
        assert_eq!(&request[42..44], &5000u16.to_be_bytes());
        let mut response = RFC_RESPONSE;
        response[24..36].copy_from_slice(&request[24..36]);
        responder.send_to(&response, from).unwrap();
    });
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mapping = pcp_map(
        &socket,
        Ipv4Addr::LOCALHOST,
        internal(),
        &|| false,
        Instant::now() + Duration::from_secs(2),
        server,
    )
    .unwrap();
    assert_eq!(mapping.external.port(), 40000);
    worker.join().unwrap();
}

#[test]
fn probe_rejects_public_gateway_and_cancelled_unspecified_local_address() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        probe(&socket, Ipv4Addr::new(8, 8, 8, 8), &|| false).unwrap_err(),
        LanError::InvalidInput
    );
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    assert_eq!(
        probe(&socket, Ipv4Addr::new(192, 168, 1, 1), &|| true).unwrap_err(),
        LanError::Closed
    );
}

#[test]
fn description_resolves_only_matching_service_on_same_origin() {
    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    let location = GatewayUrl::parse("http://192.168.1.1:8080/igd/root.xml", gateway).unwrap();
    let search = ServiceKind::WanIp.service_type();
    for path in [
        "/ctl/IPConn",
        "../ctl/IPConn",
        "http://192.168.1.1:8080/ctl",
    ] {
        let xml = format!(
            "<root><service><serviceType>{search}</serviceType><controlURL>{path}</controlURL></service></root>"
        );
        assert!(resolve_control_url(&location, search, &xml).is_ok());
    }
    let xml = format!(
        "<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><service><serviceType>{search}</serviceType><controlURL>../ctl</controlURL></service></root>"
    );
    assert!(resolve_control_url(&location, search, &xml).is_ok());
    for path in [
        "http://127.0.0.1/ctl",
        "http://192.168.1.2/ctl",
        "http://192.168.1.1:9090/ctl",
        "//192.168.1.2/ctl",
        "/ctl&#13;&#10;Injected: yes",
    ] {
        let xml = format!(
            "<root><service><serviceType>{search}</serviceType><controlURL>{path}</controlURL></service></root>"
        );
        assert!(
            resolve_control_url(&location, search, &xml).is_err(),
            "{path}"
        );
    }
    let xml = format!(
        "<root><service><serviceType>{search}</serviceType></service><service><controlURL>/ctl</controlURL></service></root>"
    );
    assert!(resolve_control_url(&location, search, &xml).is_err());
}

#[test]
fn ssdp_location_requires_matching_service_and_valid_response() {
    let search = ServiceKind::WanIp.service_type();
    let packet = format!(
        "HTTP/1.1 200 OK\r\nST: {search}\r\nLOCATION: http://192.168.1.1:8080/root.xml\r\n\r\n"
    );
    assert!(parse_ssdp_location(packet.as_bytes(), search).is_some());
    assert!(parse_ssdp_location(packet.as_bytes(), ServiceKind::WanPpp.service_type()).is_none());
    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    assert!(
        ssdp_description(
            packet.as_bytes(),
            "192.168.1.1:1900".parse().unwrap(),
            gateway,
            search
        )
        .is_ok()
    );
    assert!(
        ssdp_description(
            packet.as_bytes(),
            "192.168.1.2:1900".parse().unwrap(),
            gateway,
            search
        )
        .is_err()
    );
    let hostile = packet.replace("http://192.168.1.1:", "http://192.168.1.2:");
    assert!(
        ssdp_description(
            hostile.as_bytes(),
            "192.168.1.1:1900".parse().unwrap(),
            gateway,
            search
        )
        .is_err()
    );
}

#[test]
fn upnp_http_description_soap_and_drop_have_bounded_real_exchanges() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let worker = std::thread::spawn(move || {
        for stage in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut request = [0; 4096];
            let size = stream.read(&mut request).unwrap();
            let request = std::str::from_utf8(&request[..size]).unwrap();
            assert!(request.starts_with(if stage == 0 {
                "GET /igd/desc.xml "
            } else {
                "POST /igd/ctl "
            }));
            let body = if stage == 0 {
                "<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>ctl</controlURL></service></root>"
            } else {
                "<Envelope><Body><NewExternalIPAddress>203.0.114.9</NewExternalIPAddress></Body></Envelope>"
            };
            let response = format!(
                "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            if stage < 3 {
                stream.write_all(response.as_bytes()).unwrap();
            } else {
                for byte in response.bytes() {
                    if stream.write_all(&[byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
        }
    });
    let description = GatewayUrl::fixture(address, "/igd/desc.xml");
    let deadline = Instant::now() + Duration::from_secs(2);
    let control = fetch_control_url(
        &description,
        ServiceKind::WanIp.service_type(),
        deadline,
        &|| false,
    )
    .unwrap();
    assert_eq!(
        soap_call(
            &control,
            ServiceKind::WanIp,
            "GetExternalIPAddress",
            &[],
            "NewExternalIPAddress",
            deadline,
            &|| false
        )
        .unwrap(),
        "203.0.114.9"
    );
    soap_call(
        &control,
        ServiceKind::WanIp,
        "AddPortMapping",
        &[],
        "",
        deadline,
        &|| false,
    )
    .unwrap();
    let mapping = PortMapping {
        external: "203.0.114.9:5000".parse().unwrap(),
        lease: Duration::from_secs(120),
        cleanup: Some(Cleanup::Upnp {
            control,
            service: ServiceKind::WanIp,
            external_port: 5000,
        }),
    };
    let started = Instant::now();
    drop(mapping);
    assert!(started.elapsed() < Duration::from_millis(600));
    worker.join().unwrap();
}
