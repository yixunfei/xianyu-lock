//! Gateway-bound URL policy and bounded HTTP/1.x exchanges for IGD.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use url::{Host, Url};

use crate::{LanError, LanResult};

const MAX_BYTES: usize = 16 * 1024;
const IO_SLICE: Duration = Duration::from_millis(100);

#[derive(Clone, Debug)]
pub(super) struct GatewayUrl {
    url: Url,
    address: SocketAddrV4,
}

impl GatewayUrl {
    #[cfg(test)]
    pub(super) fn fixture(address: SocketAddrV4, path: &str) -> Self {
        // Test-only loopback transport fixture. Product parsing always applies
        // the private, explicit gateway policy before creating this type.
        Self {
            url: Url::parse(&format!("http://{address}{path}")).unwrap(),
            address,
        }
    }
    pub(super) fn parse(value: &str, gateway: Ipv4Addr) -> LanResult<Self> {
        validate_text(value)?;
        if !gateway.is_private() {
            return Err(LanError::InvalidInput);
        }
        let url = Url::parse(value).map_err(|_| LanError::InvalidInput)?;
        Self::from_url(url, gateway)
    }

    fn from_url(url: Url, gateway: Ipv4Addr) -> LanResult<Self> {
        if url.scheme() != "http"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.host() != Some(Host::Ipv4(gateway))
            || url.port_or_known_default() == Some(0)
        {
            return Err(LanError::InvalidInput);
        }
        let port = url.port_or_known_default().ok_or(LanError::InvalidInput)?;
        Ok(Self {
            url,
            address: SocketAddrV4::new(gateway, port),
        })
    }

    pub(super) fn resolve(&self, value: &str) -> LanResult<Self> {
        validate_text(value)?;
        let url = self.url.join(value).map_err(|_| LanError::InvalidInput)?;
        if url.scheme() != "http" || url.origin() != self.url.origin() {
            return Err(LanError::InvalidInput);
        }
        Self::from_url(url, *self.address.ip())
    }

    fn target(&self) -> &str {
        &self.url[url::Position::BeforePath..url::Position::AfterQuery]
    }

    pub(super) fn get(&self, deadline: Instant, revoked: &dyn Fn() -> bool) -> LanResult<String> {
        let request = format!(
            "GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.target(),
            self.address
        );
        self.exchange(request.as_bytes(), deadline, revoked)
    }

    pub(super) fn post(
        &self,
        action: &str,
        body: &str,
        deadline: Instant,
        revoked: &dyn Fn() -> bool,
    ) -> LanResult<String> {
        let request = format!(
            "POST {} HTTP/1.0\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.target(),
            self.address,
            action,
            body.len(),
            body
        );
        self.exchange(request.as_bytes(), deadline, revoked)
    }

    fn exchange(
        &self,
        request: &[u8],
        deadline: Instant,
        revoked: &dyn Fn() -> bool,
    ) -> LanResult<String> {
        let budget = remaining(deadline, revoked)?;
        // A connect has no separately cancellable handle; keep that interval short.
        let mut stream = TcpStream::connect_timeout(&SocketAddr::V4(self.address), budget)
            .map_err(|_| LanError::Connection)?;
        let mut sent = 0;
        while sent < request.len() {
            stream
                .set_write_timeout(Some(remaining(deadline, revoked)?))
                .map_err(|_| LanError::Unavailable)?;
            match stream.write(&request[sent..]) {
                Ok(0) => return Err(LanError::Connection),
                Ok(size) => sent += size,
                Err(error) if retryable(&error) => {}
                Err(_) => return Err(LanError::Connection),
            }
        }
        let mut response = Vec::new();
        loop {
            stream
                .set_read_timeout(Some(remaining(deadline, revoked)?))
                .map_err(|_| LanError::Unavailable)?;
            let mut chunk = [0; 2048];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(size) => response.extend_from_slice(&chunk[..size]),
                Err(error) if retryable(&error) => continue,
                Err(_) => return Err(LanError::Connection),
            }
            if response.len() > MAX_BYTES {
                return Err(LanError::InvalidInput);
            }
        }
        remaining(deadline, revoked)?;
        parse_response(&response)
    }
}

fn validate_text(value: &str) -> LanResult<()> {
    let encoded = value.to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 512
        || value.chars().any(|c| c.is_control() || c == '\\')
        || (0..=32)
            .chain([127])
            .any(|byte| encoded.contains(&format!("%{byte:02x}")))
    {
        return Err(LanError::InvalidInput);
    }
    Ok(())
}

pub(super) fn remaining(deadline: Instant, revoked: &dyn Fn() -> bool) -> LanResult<Duration> {
    if revoked() {
        return Err(LanError::Closed);
    }
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        return Err(LanError::Timeout);
    }
    Ok(budget.min(IO_SLICE))
}

fn retryable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}

fn parse_response(bytes: &[u8]) -> LanResult<String> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let size = match response.parse(bytes).map_err(|_| LanError::InvalidInput)? {
        httparse::Status::Complete(size) => size,
        httparse::Status::Partial => return Err(LanError::InvalidInput),
    };
    if response.code != Some(200) {
        return Err(LanError::Rejected);
    }
    let mut content_length = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            // HTTP/1.0 close-delimited exchanges never negotiate chunking.
            return Err(LanError::InvalidInput);
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(LanError::InvalidInput);
            }
            content_length = Some(
                std::str::from_utf8(header.value)
                    .map_err(|_| LanError::InvalidInput)?
                    .parse::<usize>()
                    .map_err(|_| LanError::InvalidInput)?,
            );
        }
    }
    if content_length.is_some_and(|length| length != bytes.len() - size) {
        return Err(LanError::InvalidInput);
    }
    String::from_utf8(bytes[size..].to_vec()).map_err(|_| LanError::InvalidInput)
}

#[cfg(test)]
#[path = "portmap_http_tests.rs"]
mod tests;
