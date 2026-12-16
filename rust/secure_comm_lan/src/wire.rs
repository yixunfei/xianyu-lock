use quinn::{RecvStream, SendStream};
use sha2::{Digest, Sha256};
use std::time::Duration;
use subtle::ConstantTimeEq;

use crate::{LanError, LanResult, MAX_BYTES};

const MAGIC: &[u8; 8] = b"CVTLAN01";
const HEADER: usize = 44;

pub(crate) async fn send(
    stream: &mut SendStream,
    capability: Option<&[u8; 32]>,
    bytes: &[u8],
    idle_timeout: Duration,
    progress: impl Fn(usize),
) -> LanResult<[u8; 32]> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err(LanError::InvalidInput);
    }
    if let Some(capability) = capability {
        tokio::time::timeout(idle_timeout, stream.write_all(capability))
            .await
            .map_err(|_| LanError::IdleTimeout)?
            .map_err(|_| LanError::Connection)?;
    }
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut header = [0_u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    header[12..].copy_from_slice(&digest);
    tokio::time::timeout(idle_timeout, stream.write_all(&header))
        .await
        .map_err(|_| LanError::IdleTimeout)?
        .map_err(|_| LanError::Connection)?;
    let mut offset = 0;
    while offset < bytes.len() {
        let end = (offset + 16 * 1024).min(bytes.len());
        let written = tokio::time::timeout(idle_timeout, stream.write(&bytes[offset..end]))
            .await
            .map_err(|_| LanError::IdleTimeout)?
            .map_err(|_| LanError::Connection)?;
        if written == 0 {
            return Err(LanError::Connection);
        }
        offset += written;
        progress(offset);
    }
    stream.finish().map_err(|_| LanError::Connection)?;
    Ok(digest)
}

#[cfg(test)]
pub(crate) async fn receive_admitted(
    stream: &mut RecvStream,
    capability: Option<&[u8; 32]>,
) -> LanResult<Vec<u8>> {
    admit(stream, capability).await?;
    receive(stream).await
}

pub(crate) async fn admit(stream: &mut RecvStream, capability: Option<&[u8; 32]>) -> LanResult<()> {
    if let Some(expected) = capability {
        let mut provided = zeroize::Zeroizing::new([0; 32]);
        tokio::time::timeout(
            Duration::from_millis(500),
            stream.read_exact(provided.as_mut()),
        )
        .await
        .map_err(|_| LanError::Timeout)?
        .map_err(|_| LanError::Connection)?;
        if !bool::from(provided.as_ref().ct_eq(expected)) {
            return Err(LanError::Rejected);
        }
    }
    Ok(())
}

pub(crate) async fn receive(stream: &mut RecvStream) -> LanResult<Vec<u8>> {
    let mut header = [0_u8; HEADER];
    tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut header))
        .await
        .map_err(|_| LanError::Timeout)?
        .map_err(|_| LanError::Connection)?;
    let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
    if &header[..8] != MAGIC || length == 0 || length > MAX_BYTES {
        return Err(LanError::InvalidInput);
    }
    let mut bytes = vec![0_u8; length];
    // Size-scaled total progress budget; drip feeding cannot restart it.
    let budget =
        Duration::from_secs(1) + Duration::from_millis((length as u64 * 1000) / (192 * 1024));
    tokio::time::timeout(budget, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| LanError::Timeout)?
        .map_err(|_| LanError::Connection)?;
    // Exact FIN is mandatory; a valid prefix followed by hidden data is invalid.
    if tokio::time::timeout(Duration::from_millis(250), stream.read(&mut [0_u8; 1]))
        .await
        .map_err(|_| LanError::Timeout)?
        .map_err(|_| LanError::Connection)?
        .is_some()
        || Sha256::digest(&bytes).as_slice() != &header[12..]
    {
        return Err(LanError::InvalidInput);
    }
    Ok(bytes)
}

pub(crate) async fn receipt(stream: &mut RecvStream, digest: [u8; 32]) -> LanResult<()> {
    let mut value = [0_u8; 33];
    stream
        .read_exact(&mut value)
        .await
        .map_err(|_| LanError::Connection)?;
    if value[0] != 1
        || value[1..] != digest
        || stream
            .read(&mut [0_u8; 1])
            .await
            .map_err(|_| LanError::Connection)?
            .is_some()
    {
        return Err(LanError::Rejected);
    }
    Ok(())
}

pub(crate) async fn acknowledge(stream: &mut SendStream, bytes: &[u8], accepted: bool) {
    let mut value = [0_u8; 33];
    value[0] = u8::from(accepted);
    value[1..].copy_from_slice(&Sha256::digest(bytes));
    if stream.write_all(&value).await.is_ok() {
        let _ = stream.finish();
        // Retain connection until the peer acknowledges the response bytes.
        let _ = stream.stopped().await;
    }
}
