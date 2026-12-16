//! Bounded IPv4 port mapping discovery: PCP (RFC 6887) first, UPnP IGD
//! (WANIPConnection/WANPPPConnection) as fallback. This is not a general NAT
//! traversal engine; it produces at most one additional public candidate for
//! the existing direct endpoint, with every exchange bounded and revocable.
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use crate::{LanError, LanResult};

#[path = "portmap_http.rs"]
mod http;
use http::GatewayUrl;

const PCP_PORT: u16 = 5351;
const PCP_VERSION: u8 = 2;
const PCP_OP_MAP: u8 = 2;
// Mapping can support an admitted transfer after the two-minute offer closes.
const PCP_LIFETIME: u32 = 32 * 60;
const PCP_BUDGET_MS: [u64; 3] = [250, 500, 1000];
const SSDP_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const TOTAL_BUDGET: Duration = Duration::from_secs(5);
const MAX_UDP_BYTES: usize = 1100;

/// A successfully established port mapping owned by one probe. Dropping it
/// sends a best-effort delete for UPnP mappings; PCP mappings are deleted by a
/// zero-lifetime request on drop as well.
#[derive(Debug)]
pub struct PortMapping {
    pub external: SocketAddrV4,
    lease: Duration,
    cleanup: Option<Cleanup>,
}

#[derive(Debug)]
enum Cleanup {
    Pcp {
        gateway: Ipv4Addr,
        nonce: [u8; 12],
        internal: SocketAddrV4,
    },
    Upnp {
        control: GatewayUrl,
        service: ServiceKind,
        external_port: u16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServiceKind {
    WanIp,
    WanPpp,
}

impl ServiceKind {
    fn service_type(self) -> &'static str {
        match self {
            Self::WanIp => "urn:schemas-upnp-org:service:WANIPConnection:1",
            Self::WanPpp => "urn:schemas-upnp-org:service:WANPPPConnection:1",
        }
    }
    fn soap_action(self, action: &str) -> String {
        format!("\"{}#{}\"", self.service_type(), action)
    }
}

impl Drop for PortMapping {
    fn drop(&mut self) {
        match self.cleanup.take() {
            Some(Cleanup::Pcp {
                gateway,
                nonce,
                internal,
            }) => {
                let _ = pcp_delete(gateway, nonce, internal);
            }
            Some(Cleanup::Upnp {
                control,
                service,
                external_port,
            }) => {
                let _ = upnp_delete(&control, service, external_port);
            }
            None => {}
        }
    }
}

impl PortMapping {
    /// Remaining lease; mappings are single-shot and never renewed by the
    /// transport. The maximum includes the bounded transfer drain window.
    pub fn lease(&self) -> Duration {
        self.lease
    }
}

/// Probe the gateway for a port mapping for `socket`'s local UDP address.
/// `gateway` must be an explicitly configured private IPv4 gateway; no DHCP
/// or routing-table discovery is performed here.
pub fn probe(
    socket: &UdpSocket,
    gateway: Ipv4Addr,
    revoked: &dyn Fn() -> bool,
) -> LanResult<PortMapping> {
    let mut local = match socket.local_addr().map_err(|_| LanError::Unavailable)? {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => return Err(LanError::InvalidInput),
    };
    if !gateway.is_private() {
        return Err(LanError::InvalidInput);
    }
    if revoked() {
        return Err(LanError::Closed);
    }
    if *local.ip() == Ipv4Addr::UNSPECIFIED {
        // Resolve the OS-selected LAN interface without sending a packet or
        // connecting the shared candidate socket to just one destination.
        let route = UdpSocket::bind("0.0.0.0:0").map_err(|_| LanError::Unavailable)?;
        route
            .connect(SocketAddrV4::new(gateway, PCP_PORT))
            .map_err(|_| LanError::Connection)?;
        let SocketAddr::V4(address) = route.local_addr().map_err(|_| LanError::Unavailable)? else {
            return Err(LanError::InvalidInput);
        };
        local.set_ip(*address.ip());
        if !local.ip().is_private() {
            return Err(LanError::InvalidInput);
        }
    }
    let deadline = Instant::now() + TOTAL_BUDGET;
    let server = SocketAddr::new(IpAddr::V4(gateway), PCP_PORT);
    match pcp_map(socket, gateway, local, revoked, deadline, server) {
        Ok(mapping) => Ok(mapping),
        Err(LanError::Closed) => Err(LanError::Closed),
        Err(_) => upnp_map(gateway, local, revoked, deadline),
    }
}

// ---------------------------------------------------------------------------
// PCP (RFC 6887)

fn pcp_map(
    socket: &UdpSocket,
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    revoked: &dyn Fn() -> bool,
    deadline: Instant,
    server: SocketAddr,
) -> LanResult<PortMapping> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| LanError::Unavailable)?;
    let request = pcp_request(&nonce, local, PCP_LIFETIME);
    let mut last = LanError::Unavailable;
    for budget in PCP_BUDGET_MS {
        if revoked() {
            return Err(LanError::Closed);
        }
        let round = (Instant::now() + Duration::from_millis(budget)).min(deadline);
        if round <= Instant::now() {
            return Err(LanError::Timeout);
        }
        socket
            .set_write_timeout(Some(http::remaining(round, revoked)?))
            .map_err(|_| LanError::Unavailable)?;
        socket
            .send_to(&request, server)
            .map_err(|_| LanError::Connection)?;
        while Instant::now() < round {
            if revoked() {
                return Err(LanError::Closed);
            }
            let remaining = round.saturating_duration_since(Instant::now());
            socket
                .set_read_timeout(Some(
                    remaining.clamp(Duration::from_millis(1), Duration::from_millis(100)),
                ))
                .map_err(|_| LanError::Unavailable)?;
            let mut buffer = [0u8; MAX_UDP_BYTES];
            match socket.recv_from(&mut buffer) {
                Ok((size, from)) if from == server => {
                    match pcp_response(&buffer[..size], &nonce, local) {
                        Ok((external, lease)) => {
                            return Ok(PortMapping {
                                external,
                                lease,
                                cleanup: Some(Cleanup::Pcp {
                                    gateway,
                                    nonce,
                                    internal: local,
                                }),
                            });
                        }
                        Err(error) => last = error,
                    }
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return Err(LanError::Connection),
            }
        }
    }
    Err(last)
}

fn pcp_request(nonce: &[u8; 12], internal: SocketAddrV4, lifetime: u32) -> [u8; 60] {
    let mut request = [0u8; 60];
    request[0] = PCP_VERSION;
    request[1] = PCP_OP_MAP;
    request[4..8].copy_from_slice(&lifetime.to_be_bytes());
    // Client IPv4 address as IPv4-mapped IPv6 (8..24), nonce at 24..36.
    request[8..24].copy_from_slice(&internal.ip().to_ipv6_mapped().octets());
    request[24..36].copy_from_slice(nonce);
    request[36] = 17; // UDP
    request[40..42].copy_from_slice(&internal.port().to_be_bytes());
    // Suggested external address: unspecified (any), port = internal port.
    request[42..44].copy_from_slice(&internal.port().to_be_bytes());
    request
}

fn pcp_response(
    packet: &[u8],
    nonce: &[u8; 12],
    internal: SocketAddrV4,
) -> LanResult<(SocketAddrV4, Duration)> {
    if packet.len() != 60 || packet[0] != PCP_VERSION || packet[1] != PCP_OP_MAP | 0x80 {
        return Err(LanError::InvalidInput);
    }
    if packet[3] != 0 {
        return Err(match packet[3] {
            2 => LanError::Rejected, // NOT_AUTHORIZED
            _ => LanError::Unavailable,
        });
    }
    if &packet[24..36] != nonce
        || packet[40..42] != internal.port().to_be_bytes()
        || packet[36] != 17
        || packet[2] != 0
        || packet[12..24].iter().any(|b| *b != 0)
        || packet[37..40].iter().any(|b| *b != 0)
    {
        return Err(LanError::InvalidInput);
    }
    let lifetime = u32::from_be_bytes(
        packet[4..8]
            .try_into()
            .map_err(|_| LanError::InvalidInput)?,
    );
    if lifetime == 0 || lifetime > PCP_LIFETIME {
        return Err(LanError::Rejected);
    }
    // RFC 6887 section 11.1: external port 42..44, mapped address 44..60.
    let ip_bytes: [u8; 16] = packet[44..60]
        .try_into()
        .map_err(|_| LanError::InvalidInput)?;
    let ip = std::net::Ipv6Addr::from(ip_bytes)
        .to_ipv4_mapped()
        .ok_or(LanError::InvalidInput)?;
    let port = u16::from_be_bytes(
        packet[42..44]
            .try_into()
            .map_err(|_| LanError::InvalidInput)?,
    );
    let address = SocketAddrV4::new(ip, port);
    if !super::is_public_address(SocketAddr::V4(address)) {
        return Err(LanError::InvalidInput);
    }
    Ok((address, Duration::from_secs(lifetime as u64)))
}

fn pcp_delete(gateway: Ipv4Addr, nonce: [u8; 12], internal: SocketAddrV4) -> LanResult<()> {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|_| LanError::Unavailable)?;
    socket
        .set_write_timeout(Some(Duration::from_millis(100)))
        .map_err(|_| LanError::Unavailable)?;
    // A MAP request with lifetime 0 deletes the mapping.
    let mut request = pcp_request(&nonce, internal, 0);
    // RFC 6887: deletion requests suggest no external port.
    request[42..44].copy_from_slice(&[0, 0]);
    let _ = socket.send_to(&request, SocketAddr::new(IpAddr::V4(gateway), PCP_PORT));
    Ok(())
}

// ---------------------------------------------------------------------------
// UPnP IGD

fn upnp_map(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    revoked: &dyn Fn() -> bool,
    deadline: Instant,
) -> LanResult<PortMapping> {
    let (control, service) = ssdp_discover(gateway, revoked, deadline)?;
    if revoked() {
        return Err(LanError::Closed);
    }
    let external_ip = soap_call(
        &control,
        service,
        "GetExternalIPAddress",
        &[],
        "NewExternalIPAddress",
        deadline,
        revoked,
    )?;
    let external_ip: Ipv4Addr = external_ip.parse().map_err(|_| LanError::InvalidInput)?;
    let external = SocketAddrV4::new(external_ip, local.port());
    if !super::is_public_address(SocketAddr::V4(external)) {
        return Err(LanError::InvalidInput);
    }
    soap_call(
        &control,
        service,
        "AddPortMapping",
        &[
            ("NewRemoteHost", ""),
            ("NewExternalPort", &local.port().to_string()),
            ("NewProtocol", "UDP"),
            ("NewInternalPort", &local.port().to_string()),
            ("NewInternalClient", &local.ip().to_string()),
            ("NewEnabled", "1"),
            ("NewLeaseDuration", &PCP_LIFETIME.to_string()),
        ],
        "",
        deadline,
        revoked,
    )?;
    Ok(PortMapping {
        external,
        lease: Duration::from_secs(u64::from(PCP_LIFETIME)),
        cleanup: Some(Cleanup::Upnp {
            control,
            service,
            external_port: local.port(),
        }),
    })
}

fn ssdp_discover(
    gateway: Ipv4Addr,
    revoked: &dyn Fn() -> bool,
    deadline: Instant,
) -> LanResult<(GatewayUrl, ServiceKind)> {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|_| LanError::Unavailable)?;
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|_| LanError::Unavailable)?;
    let multicast = SocketAddr::new(IpAddr::V4(SSDP_ADDR), SSDP_PORT);
    for (search, kind) in [
        (
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            ServiceKind::WanIp,
        ),
        (
            "urn:schemas-upnp-org:service:WANPPPConnection:1",
            ServiceKind::WanPpp,
        ),
    ] {
        if revoked() {
            return Err(LanError::Closed);
        }
        if Instant::now() >= deadline {
            return Err(LanError::Timeout);
        }
        let request = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}:{SSDP_PORT}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {search}\r\n\r\n"
        );
        socket
            .set_write_timeout(Some(http::remaining(deadline, revoked)?))
            .map_err(|_| LanError::Unavailable)?;
        socket
            .send_to(request.as_bytes(), multicast)
            .map_err(|_| LanError::Connection)?;
        let round = (Instant::now() + Duration::from_millis(900)).min(deadline);
        while Instant::now() < round {
            if revoked() {
                return Err(LanError::Closed);
            }
            let budget = match http::remaining(round, revoked) {
                Ok(budget) => budget,
                // One search round may expire between the loop guard and IO.
                // Continue to the next service while the total budget remains.
                Err(LanError::Timeout) => break,
                Err(error) => return Err(error),
            };
            socket
                .set_read_timeout(Some(budget))
                .map_err(|_| LanError::Unavailable)?;
            let mut buffer = [0u8; MAX_UDP_BYTES];
            match socket.recv_from(&mut buffer) {
                Ok((size, from)) => {
                    if let Ok(location) = ssdp_description(&buffer[..size], from, gateway, search)
                        && let Ok(control) = fetch_control_url(&location, search, deadline, revoked)
                    {
                        return Ok((control, kind));
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
    }
    Err(LanError::Unavailable)
}

fn ssdp_description(
    packet: &[u8],
    from: SocketAddr,
    gateway: Ipv4Addr,
    search: &str,
) -> LanResult<GatewayUrl> {
    if from.ip() != IpAddr::V4(gateway) {
        return Err(LanError::Rejected);
    }
    let location = parse_ssdp_location(packet, search).ok_or(LanError::InvalidInput)?;
    GatewayUrl::parse(&location, gateway)
}

/// Parses an SSDP search response for the LOCATION header of the requested
/// service type. Exposed (without I/O) so the F-018 fuzz target can drive the
/// same byte-level parser the network path uses; it never opens a socket.
#[cfg(any(test, feature = "fuzzing"))]
pub fn parse_ssdp_location_for_fuzz(packet: &[u8], search: &str) -> Option<String> {
    parse_ssdp_location(packet, search)
}

fn parse_ssdp_location(packet: &[u8], search: &str) -> Option<String> {
    if packet.len() > MAX_UDP_BYTES {
        return None;
    }
    let mut headers = [httparse::EMPTY_HEADER; 24];
    let mut response = httparse::Response::new(&mut headers);
    if !matches!(response.parse(packet).ok()?, httparse::Status::Complete(_))
        || response.code != Some(200)
        || response.version != Some(1)
    {
        return None;
    }
    let mut location = None;
    let mut matched = false;
    for header in response.headers.iter() {
        let value = std::str::from_utf8(header.value).ok()?;
        if header.name.eq_ignore_ascii_case("location") {
            if location.is_some() || value.len() > 512 || !value.starts_with("http://") {
                return None;
            }
            location = Some(value.to_string());
        }
        if header.name.eq_ignore_ascii_case("st") {
            if matched || value != search {
                return None;
            }
            matched = true;
        }
    }
    if matched { location } else { None }
}

/// Parse a bounded XML description and bind the selected service to its own
/// controlURL. URLBase is intentionally ignored: the HTTP description origin
/// is the sole authority and relative URLs resolve against its path.
fn fetch_control_url(
    location: &GatewayUrl,
    search: &str,
    deadline: Instant,
    revoked: &dyn Fn() -> bool,
) -> LanResult<GatewayUrl> {
    let body = location.get(deadline, revoked)?;
    resolve_control_url(location, search, &body)
}

fn resolve_control_url(location: &GatewayUrl, search: &str, body: &str) -> LanResult<GatewayUrl> {
    let document = roxmltree::Document::parse(body).map_err(|_| LanError::InvalidInput)?;
    for service in document
        .descendants()
        .filter(|node| node.has_tag_name("service"))
    {
        let kind = service
            .children()
            .find(|node| node.has_tag_name("serviceType"));
        if kind.and_then(|node| node.text()) != Some(search) {
            continue;
        }
        let control = service
            .children()
            .find(|node| node.has_tag_name("controlURL"))
            .and_then(|node| node.text())
            .ok_or(LanError::InvalidInput)?;
        // Do not trim: raw XML CR/LF must fail before URL parser normalization.
        return location.resolve(control);
    }
    Err(LanError::Unavailable)
}

fn soap_call(
    control: &GatewayUrl,
    service: ServiceKind,
    action: &str,
    args: &[(&str, &str)],
    result_field: &str,
    deadline: Instant,
    revoked: &dyn Fn() -> bool,
) -> LanResult<String> {
    let arguments = args
        .iter()
        .map(|(name, value)| format!("<{name}>{}</{name}>", xml_escape(value)))
        .collect::<String>();
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{}\">{arguments}</u:{action}></s:Body></s:Envelope>",
        service.service_type()
    );
    let text = control.post(&service.soap_action(action), &body, deadline, revoked)?;
    let document = roxmltree::Document::parse(&text).map_err(|_| LanError::InvalidInput)?;
    if document
        .descendants()
        .any(|node| node.has_tag_name("Fault"))
    {
        return Err(LanError::Rejected);
    }
    if result_field.is_empty() {
        return Ok(String::new());
    }
    let field = document
        .descendants()
        .find(|node| node.has_tag_name(result_field))
        .and_then(|node| node.text())
        .ok_or(LanError::Unavailable)?;
    Ok(field.trim().to_string())
}

fn upnp_delete(control: &GatewayUrl, service: ServiceKind, external_port: u16) -> LanResult<()> {
    // Drop may run under a host handle lock. Both connect and every IO obey
    // this single budget; drip-fed cleanup cannot extend endpoint destruction.
    soap_call(
        control,
        service,
        "DeletePortMapping",
        &[
            ("NewRemoteHost", ""),
            ("NewExternalPort", &external_port.to_string()),
            ("NewProtocol", "UDP"),
        ],
        "",
        Instant::now() + Duration::from_millis(250),
        &|| false,
    )?;
    Ok(())
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
#[path = "portmap_tests.rs"]
mod tests;
