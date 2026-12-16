//! Minimal RFC 5389/8445 ICE Binding wire codec.
//!
//! The codec deliberately accepts only the attributes required by this crate.
//! Unknown comprehension-required attributes are rejected so callers cannot
//! accidentally process a message with semantics they do not understand.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sha1::{Digest, Sha1};

use crate::{LanError, LanResult};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const HEADER_LEN: usize = 20;
const MAX_MESSAGE: usize = 2048;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const BINDING_ERROR: u16 = 0x0111;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_PRIORITY: u16 = 0x0024;
const ATTR_USE_CANDIDATE: u16 = 0x0025;
const ATTR_ICE_CONTROLLED: u16 = 0x8029;
const ATTR_ICE_CONTROLLING: u16 = 0x802A;
const ATTR_FINGERPRINT: u16 = 0x8028;
const MESSAGE_INTEGRITY_LEN: usize = 20;

pub fn is_stun_datagram(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_LEN
        && bytes.len() <= MAX_MESSAGE
        && bytes[0] & 0xC0 == 0
        && bytes[4..8] == MAGIC_COOKIE.to_be_bytes()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageClass {
    Request,
    Success,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IceWireMessage {
    pub class: MessageClass,
    pub transaction: [u8; 12],
    pub priority: Option<u32>,
    pub use_candidate: bool,
    pub role: Option<(crate::direct::ice::IceRole, u64)>,
    pub mapped_address: Option<SocketAddr>,
    pub error_code: Option<u16>,
}

impl IceWireMessage {
    pub fn binding_request(
        transaction: [u8; 12],
        priority: u32,
        role: crate::direct::ice::IceRole,
        tie_breaker: u64,
        use_candidate: bool,
    ) -> Self {
        Self {
            class: MessageClass::Request,
            transaction,
            priority: Some(priority),
            use_candidate,
            role: Some((role, tie_breaker)),
            mapped_address: None,
            error_code: None,
        }
    }

    pub fn binding_success(transaction: [u8; 12], mapped_address: SocketAddr) -> Self {
        Self {
            class: MessageClass::Success,
            transaction,
            priority: None,
            use_candidate: false,
            role: None,
            mapped_address: Some(mapped_address),
            error_code: None,
        }
    }

    pub fn binding_error(transaction: [u8; 12], error_code: u16) -> Self {
        Self {
            class: MessageClass::Error,
            transaction,
            priority: None,
            use_candidate: false,
            role: None,
            mapped_address: None,
            error_code: Some(error_code),
        }
    }
}

pub fn encode(
    message: &IceWireMessage,
    username: &str,
    password: &[u8],
    fingerprint: bool,
) -> LanResult<Vec<u8>> {
    if username.is_empty() || username.len() > 513 || !username.is_ascii() || password.is_empty() {
        return Err(LanError::InvalidInput);
    }
    let mut attrs = Vec::new();
    match message.class {
        MessageClass::Request => {
            append_attr(&mut attrs, ATTR_USERNAME, username.as_bytes());
            if message.mapped_address.is_some() || message.error_code.is_some() {
                return Err(LanError::InvalidInput);
            }
            append_attr(
                &mut attrs,
                ATTR_PRIORITY,
                &message
                    .priority
                    .ok_or(LanError::InvalidInput)?
                    .to_be_bytes(),
            );
            if message.use_candidate {
                append_attr(&mut attrs, ATTR_USE_CANDIDATE, &[]);
            }
            let (role, tie) = message.role.ok_or(LanError::InvalidInput)?;
            append_attr(
                &mut attrs,
                match role {
                    crate::direct::ice::IceRole::Controlling => ATTR_ICE_CONTROLLING,
                    crate::direct::ice::IceRole::Controlled => ATTR_ICE_CONTROLLED,
                },
                &tie.to_be_bytes(),
            );
        }
        MessageClass::Success => {
            if message.priority.is_some()
                || message.use_candidate
                || message.role.is_some()
                || message.error_code.is_some()
            {
                return Err(LanError::InvalidInput);
            }
            let address = message.mapped_address.ok_or(LanError::InvalidInput)?;
            append_attr(
                &mut attrs,
                ATTR_XOR_MAPPED_ADDRESS,
                &encode_xor_address(address, &message.transaction),
            );
        }
        MessageClass::Error => {
            if message.priority.is_some()
                || message.use_candidate
                || message.role.is_some()
                || message.mapped_address.is_some()
            {
                return Err(LanError::InvalidInput);
            }
            let code = message.error_code.ok_or(LanError::InvalidInput)?;
            append_error_code(&mut attrs, code)?;
        }
    }
    let mut bytes = header(
        message.class,
        message.transaction,
        attrs.len() + 4 + MESSAGE_INTEGRITY_LEN,
    );
    bytes.extend_from_slice(&attrs);
    let digest = hmac_sha1(password, &bytes);
    append_attr(&mut bytes, ATTR_MESSAGE_INTEGRITY, &digest);
    if fingerprint {
        let length = (bytes.len() - HEADER_LEN + 8) as u16;
        bytes[2..4].copy_from_slice(&length.to_be_bytes());
        let crc = crc32(&bytes) ^ 0x5354_554e;
        append_attr(&mut bytes, ATTR_FINGERPRINT, &crc.to_be_bytes());
    }
    Ok(bytes)
}

pub fn decode(bytes: &[u8], username: &str, password: &[u8]) -> LanResult<IceWireMessage> {
    if bytes.len() < HEADER_LEN || bytes.len() > MAX_MESSAGE || bytes[0] & 0xC0 != 0 {
        return Err(LanError::InvalidInput);
    }
    let kind = u16::from_be_bytes([bytes[0], bytes[1]]);
    let class = match kind {
        BINDING_REQUEST => MessageClass::Request,
        BINDING_SUCCESS => MessageClass::Success,
        BINDING_ERROR => MessageClass::Error,
        _ => return Err(LanError::Rejected),
    };
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if !length.is_multiple_of(4)
        || length + HEADER_LEN != bytes.len()
        || u32::from_be_bytes(bytes[4..8].try_into().unwrap()) != MAGIC_COOKIE
    {
        return Err(LanError::InvalidInput);
    }
    let mut transaction = [0; 12];
    transaction.copy_from_slice(&bytes[8..20]);
    let mut cursor = HEADER_LEN;
    let mut found_username = None;
    let mut integrity = None;
    let mut integrity_start = None;
    let mut integrity_end = None;
    let mut fingerprint = None;
    let mut fingerprint_start = None;
    let mut priority = None;
    let mut use_candidate = false;
    let mut role = None;
    let mut mapped_address = None;
    let mut error_code = None;
    while cursor < bytes.len() {
        if cursor + 4 > bytes.len() {
            return Err(LanError::InvalidInput);
        }
        let kind = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]);
        let size = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        let value_start = cursor + 4;
        let value_end = value_start
            .checked_add(size)
            .ok_or(LanError::InvalidInput)?;
        let padded_end = (value_end + 3) & !3;
        if padded_end > bytes.len() {
            return Err(LanError::InvalidInput);
        }
        let value = &bytes[value_start..value_end];
        if fingerprint.is_some() {
            // FINGERPRINT is required to be the final attribute. Rejecting
            // anything after it also prevents ambiguous integrity coverage.
            return Err(LanError::InvalidInput);
        }
        if integrity.is_some() && kind != ATTR_FINGERPRINT {
            return Err(LanError::InvalidInput);
        }
        match kind {
            ATTR_USERNAME => {
                if found_username.is_some()
                    || value.is_empty()
                    || value.len() > 513
                    || !value.is_ascii()
                {
                    return Err(LanError::InvalidInput);
                }
                found_username = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| LanError::InvalidInput)?
                        .to_owned(),
                )
            }
            ATTR_MESSAGE_INTEGRITY => {
                if size != MESSAGE_INTEGRITY_LEN || integrity.is_some() {
                    return Err(LanError::InvalidInput);
                }
                let mut digest = [0; MESSAGE_INTEGRITY_LEN];
                digest.copy_from_slice(value);
                integrity = Some(digest);
                integrity_start = Some(cursor);
                integrity_end = Some(value_end);
            }
            ATTR_FINGERPRINT => {
                if size != 4 || fingerprint.is_some() {
                    return Err(LanError::InvalidInput);
                }
                fingerprint = Some(u32::from_be_bytes(value.try_into().unwrap()));
                fingerprint_start = Some(cursor);
            }
            ATTR_PRIORITY => {
                if size != 4 || priority.is_some() {
                    return Err(LanError::InvalidInput);
                }
                priority = Some(u32::from_be_bytes(value.try_into().unwrap()));
            }
            ATTR_USE_CANDIDATE => {
                if size != 0 || use_candidate {
                    return Err(LanError::InvalidInput);
                }
                use_candidate = true;
            }
            ATTR_ICE_CONTROLLING | ATTR_ICE_CONTROLLED => {
                if size != 8 || role.is_some() {
                    return Err(LanError::InvalidInput);
                }
                let tie = u64::from_be_bytes(value.try_into().unwrap());
                let parsed = if kind == ATTR_ICE_CONTROLLING {
                    crate::direct::ice::IceRole::Controlling
                } else {
                    crate::direct::ice::IceRole::Controlled
                };
                role = Some((parsed, tie));
            }
            ATTR_XOR_MAPPED_ADDRESS => {
                if mapped_address.is_some() {
                    return Err(LanError::InvalidInput);
                }
                mapped_address = Some(decode_xor_address(value, &transaction)?)
            }
            ATTR_ERROR_CODE => {
                if error_code.is_some() || size != 4 || value[0] != 0 || value[1] != 0 {
                    return Err(LanError::InvalidInput);
                }
                let code = (value[2] as u16) * 100 + value[3] as u16;
                validate_error_code(code)?;
                error_code = Some(code);
            }
            _ if kind < 0x8000 => return Err(LanError::Rejected),
            _ => {}
        }
        cursor = padded_end;
    }
    if let Some(expected) = fingerprint {
        let fp_offset = bytes.len().checked_sub(8).ok_or(LanError::InvalidInput)?;
        if fingerprint_start != Some(fp_offset)
            || u16::from_be_bytes([bytes[fp_offset], bytes[fp_offset + 1]]) != ATTR_FINGERPRINT
            || crc32(&bytes[..fp_offset]) ^ 0x5354_554e != expected
        {
            return Err(LanError::Rejected);
        }
    }
    match (class, found_username) {
        (MessageClass::Request, Some(value)) if value == username => {}
        (MessageClass::Request, _) => return Err(LanError::Rejected),
        (_, Some(value)) if value != username => return Err(LanError::Rejected),
        (_, _) => {}
    }
    let digest = integrity.ok_or(LanError::Rejected)?;
    let start = integrity_start.ok_or(LanError::Rejected)?;
    let end = integrity_end.ok_or(LanError::Rejected)?;
    let mut signed = bytes[..start].to_vec();
    let length_through_mi = (end - HEADER_LEN) as u16;
    signed[2..4].copy_from_slice(&length_through_mi.to_be_bytes());
    if hmac_sha1(password, &signed) != digest {
        return Err(LanError::Rejected);
    }
    match class {
        MessageClass::Request
            if priority.is_none()
                || role.is_none()
                || mapped_address.is_some()
                || error_code.is_some() =>
        {
            return Err(LanError::Rejected);
        }
        MessageClass::Success
            if priority.is_some()
                || use_candidate
                || role.is_some()
                || error_code.is_some()
                || mapped_address.is_none() =>
        {
            return Err(LanError::Rejected);
        }
        MessageClass::Error
            if priority.is_some()
                || use_candidate
                || role.is_some()
                || mapped_address.is_some()
                || error_code.is_none() =>
        {
            return Err(LanError::Rejected);
        }
        _ => {}
    }
    Ok(IceWireMessage {
        class,
        transaction,
        priority,
        use_candidate,
        role,
        mapped_address,
        error_code,
    })
}

fn header(class: MessageClass, transaction: [u8; 12], length: usize) -> Vec<u8> {
    let kind = match class {
        MessageClass::Request => BINDING_REQUEST,
        MessageClass::Success => BINDING_SUCCESS,
        MessageClass::Error => BINDING_ERROR,
    };
    let mut bytes = Vec::with_capacity(HEADER_LEN + length);
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&(length as u16).to_be_bytes());
    bytes.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    bytes.extend_from_slice(&transaction);
    bytes
}

fn append_attr(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
    bytes.extend_from_slice(value);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; MESSAGE_INTEGRITY_LEN] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..MESSAGE_INTEGRITY_LEN].copy_from_slice(&Sha1::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    for index in 0..64 {
        inner[index] ^= block[index];
        outer[index] ^= block[index];
    }
    let mut digest = Sha1::new();
    digest.update(inner);
    digest.update(message);
    let inner_digest = digest.finalize();
    let mut digest = Sha1::new();
    digest.update(outer);
    digest.update(inner_digest);
    digest.finalize().into()
}

fn append_error_code(bytes: &mut Vec<u8>, code: u16) -> LanResult<()> {
    validate_error_code(code)?;
    append_attr(
        bytes,
        ATTR_ERROR_CODE,
        &[0, 0, (code / 100) as u8, (code % 100) as u8],
    );
    Ok(())
}

fn validate_error_code(code: u16) -> LanResult<()> {
    if (300..=699).contains(&code) && code % 100 <= 99 {
        Ok(())
    } else {
        Err(LanError::InvalidInput)
    }
}

fn encode_xor_address(address: SocketAddr, transaction: &[u8; 12]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&[0, if address.is_ipv4() { 1 } else { 2 }]);
    value.extend_from_slice(&(address.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
    match address.ip() {
        IpAddr::V4(ip) => {
            for (octet, mask) in ip.octets().into_iter().zip(MAGIC_COOKIE.to_be_bytes()) {
                value.push(octet ^ mask);
            }
        }
        IpAddr::V6(ip) => {
            let mut mask = [0; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(transaction);
            for (octet, mask) in ip.octets().into_iter().zip(mask) {
                value.push(octet ^ mask);
            }
        }
    }
    value
}

fn decode_xor_address(value: &[u8], transaction: &[u8; 12]) -> LanResult<SocketAddr> {
    if value.len() < 4 || value[0] != 0 {
        return Err(LanError::InvalidInput);
    }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
    match (value[1], value.len()) {
        (1, 8) => Ok(SocketAddr::new(
            Ipv4Addr::new(
                value[4] ^ 0x21,
                value[5] ^ 0x12,
                value[6] ^ 0xA4,
                value[7] ^ 0x42,
            )
            .into(),
            port,
        )),
        (2, 20) => {
            let mut mask = [0; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(transaction);
            let mut ip = [0; 16];
            for i in 0..16 {
                ip[i] = value[4 + i] ^ mask[i];
            }
            Ok(SocketAddr::new(Ipv6Addr::from(ip).into(), port))
        }
        _ => Err(LanError::InvalidInput),
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
#[path = "ice_wire_tests.rs"]
mod tests;
