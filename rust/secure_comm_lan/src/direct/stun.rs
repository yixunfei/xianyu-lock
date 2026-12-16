use super::is_public_address;
use crate::{LanError, LanResult};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub(super) fn discover(
    socket: &UdpSocket,
    server: SocketAddr,
    revoked: &dyn Fn() -> bool,
) -> LanResult<SocketAddr> {
    if !is_public_address(server)
        || socket
            .local_addr()
            .map_err(|_| LanError::Unavailable)?
            .is_ipv4()
            != server.is_ipv4()
    {
        return Err(LanError::InvalidInput);
    }
    exchange(socket, server, revoked)
}

fn exchange(
    socket: &UdpSocket,
    server: SocketAddr,
    revoked: &dyn Fn() -> bool,
) -> LanResult<SocketAddr> {
    let mut transaction = [0; 12];
    getrandom::getrandom(&mut transaction).map_err(|_| LanError::Unavailable)?;
    let mut request = [0u8; 20];
    request[..2].copy_from_slice(&[0, 1]);
    request[4..8].copy_from_slice(&COOKIE);
    request[8..].copy_from_slice(&transaction);
    let deadline = Instant::now() + Duration::from_secs(3);
    // RFC 5389 retransmission on the same socket. No DNS, redirects or fallback.
    for budget in [500, 1000, 1500] {
        if revoked() {
            return Err(LanError::Closed);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        socket
            .set_write_timeout(Some(remaining.min(Duration::from_millis(100))))
            .map_err(|_| LanError::Unavailable)?;
        socket
            .send_to(&request, server)
            .map_err(|_| LanError::Connection)?;
        let round = (Instant::now() + Duration::from_millis(budget)).min(deadline);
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
            let mut buffer = [0u8; 513];
            match socket.recv_from(&mut buffer) {
                Ok((size, sender)) if sender == server && size <= 512 => {
                    if let Ok(address) = decode(&buffer[..size], &transaction) {
                        if !is_public_address(address) || address.is_ipv4() != server.is_ipv4() {
                            return Err(LanError::InvalidInput);
                        }
                        return Ok(address);
                    }
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(LanError::Connection),
            }
        }
    }
    Err(LanError::Timeout)
}

#[cfg(test)]
#[path = "stun_io_tests.rs"]
mod io_tests;

pub(super) fn decode(bytes: &[u8], transaction: &[u8; 12]) -> LanResult<SocketAddr> {
    if bytes.len() < 20
        || bytes.len() > 512
        || bytes[..2] != [1, 1]
        || bytes[4..8] != COOKIE
        || bytes[8..20] != *transaction
    {
        return Err(LanError::InvalidInput);
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if !length.is_multiple_of(4) || length + 20 != bytes.len() {
        return Err(LanError::InvalidInput);
    }
    let mut cursor = 20;
    let mut mapped = None;
    while cursor < bytes.len() {
        if cursor + 4 > bytes.len() {
            return Err(LanError::InvalidInput);
        }
        let kind = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]);
        let size = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        cursor += 4;
        let end = cursor.checked_add(size).ok_or(LanError::InvalidInput)?;
        if end > bytes.len() {
            return Err(LanError::InvalidInput);
        }
        if kind == 0x0020 {
            if mapped.is_some() {
                return Err(LanError::InvalidInput);
            }
            mapped = Some(xor_address(&bytes[cursor..end], transaction)?);
        } else if kind < 0x8000 && kind != 1 {
            // Reject unknown comprehension-required and redirect/error attributes.
            return Err(LanError::InvalidInput);
        }
        cursor = end + (4 - size % 4) % 4;
        if cursor > bytes.len() {
            return Err(LanError::InvalidInput);
        }
    }
    mapped.ok_or(LanError::InvalidInput)
}

fn xor_address(value: &[u8], transaction: &[u8; 12]) -> LanResult<SocketAddr> {
    if value.len() < 4 || value[0] != 0 {
        return Err(LanError::InvalidInput);
    }
    let port = u16::from_be_bytes([value[2] ^ COOKIE[0], value[3] ^ COOKIE[1]]);
    match (value[1], value.len()) {
        (1, 8) => Ok(SocketAddr::new(
            Ipv4Addr::new(
                value[4] ^ COOKIE[0],
                value[5] ^ COOKIE[1],
                value[6] ^ COOKIE[2],
                value[7] ^ COOKIE[3],
            )
            .into(),
            port,
        )),
        (2, 20) => {
            let mut mask = [0; 16];
            mask[..4].copy_from_slice(&COOKIE);
            mask[4..].copy_from_slice(transaction);
            for index in 0..16 {
                mask[index] ^= value[index + 4];
            }
            Ok(SocketAddr::new(Ipv6Addr::from(mask).into(), port))
        }
        _ => Err(LanError::InvalidInput),
    }
}
