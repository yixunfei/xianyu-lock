use std::future::Future;
use std::sync::atomic::AtomicU64;

use super::*;
use crate::send_operation::{LanSendOperation, LanSendPhase, LanSendSnapshot};

static NEXT_SEND_ID: AtomicU64 = AtomicU64::new(1);

impl LanEndpoint {
    /// Completion only confirms admission to the peer's bounded transport queue.
    pub fn send_exact(&self, peer: &LanOffer, bytes: &[u8]) -> LanResult<()> {
        let id = self.start_send(
            peer,
            bytes,
            Duration::from_secs(15),
            Duration::from_secs(30),
        )?;
        let operation = self.send_operation(id)?;
        let result = operation.wait(Duration::from_secs(31));
        if operation.snapshot()?.result.is_none() {
            operation.cancel()?;
            let _ = operation.wait(Duration::from_secs(1));
        }
        self.release_send(id)?;
        result
    }

    pub fn start_send(
        &self,
        peer: &LanOffer,
        bytes: &[u8],
        idle_timeout: Duration,
        total_timeout: Duration,
    ) -> LanResult<u64> {
        peer.validate()?;
        if bytes.is_empty() {
            return Err(LanError::InvalidInput);
        }
        self.inner.start_send(
            peer.address,
            peer.certificate_bytes()?,
            Some(peer.capability_bytes()?),
            bytes,
            idle_timeout,
            total_timeout,
        )
    }
    pub fn poll_send(&self, id: u64) -> LanResult<LanSendSnapshot> {
        self.inner.poll_send(id)
    }
    pub fn cancel_send(&self, id: u64) -> LanResult<()> {
        self.inner.cancel_send(id)
    }
    pub fn release_send(&self, id: u64) -> LanResult<()> {
        self.inner.release_send(id)
    }
    fn send_operation(&self, id: u64) -> LanResult<Arc<LanSendOperation>> {
        self.inner.send_operation(id)
    }
}

impl Inner {
    pub fn start_send(
        self: &Arc<Self>,
        address: SocketAddr,
        certificate: Vec<u8>,
        capability: Option<[u8; 32]>,
        bytes: &[u8],
        idle_timeout: Duration,
        total_timeout: Duration,
    ) -> LanResult<u64> {
        self.start_send_candidates(
            vec![address],
            certificate,
            capability,
            bytes,
            idle_timeout,
            total_timeout,
        )
    }

    pub(crate) fn start_send_candidates(
        self: &Arc<Self>,
        addresses: Vec<SocketAddr>,
        certificate: Vec<u8>,
        capability: Option<[u8; 32]>,
        bytes: &[u8],
        idle_timeout: Duration,
        total_timeout: Duration,
    ) -> LanResult<u64> {
        self.check()?;
        if bytes.len() > MAX_BYTES
            || certificate == self.certificate
            || addresses.is_empty()
            || addresses.len() > crate::direct::MAX_CANDIDATES
            || addresses
                .iter()
                .any(|a| !self.scope.accepts(*a) || a.port() == 0)
            || idle_timeout.is_zero()
            || idle_timeout > total_timeout
            || total_timeout > Duration::from_secs(30 * 60)
        {
            return Err(LanError::InvalidInput);
        }
        let runtime = runtime()?;
        let mut slot = self.sending.lock().map_err(|_| LanError::Unavailable)?;
        if slot.is_some() {
            return Err(LanError::Busy);
        }
        let id = next_send_id()?;
        let operation = Arc::new(LanSendOperation::new(id));
        *slot = Some(operation.clone());
        let inner = self.clone();
        let bytes = bytes.to_vec();
        runtime.spawn(async move {
            // Endpoint expiry is an independent admission lifetime.
            let budget = if inner.scope == tls::Scope::Direct { total_timeout } else {
                inner.deadline.saturating_duration_since(Instant::now()).min(total_timeout)
            };
            let result = tokio::select! {
                biased;
                _ = operation.cancelled() => Err(LanError::Cancelled),
                result = tokio::time::timeout(budget,
                    transfer(&inner, &addresses, &certificate, capability.as_ref(), &bytes, idle_timeout, &operation)) => {
                    result.unwrap_or(Err(LanError::Timeout))
                }
            };
            // The transfer future and its connection guard are gone before terminal publication.
            operation.finish(result);
        });
        Ok(id)
    }

    pub(crate) fn start_send_after_selection<F>(
        self: &Arc<Self>,
        selection: F,
        certificate: Vec<u8>,
        bytes: &[u8],
        idle_timeout: Duration,
        total_timeout: Duration,
    ) -> LanResult<u64>
    where
        F: Future<Output = LanResult<SocketAddr>> + Send + 'static,
    {
        self.check()?;
        if bytes.len() > MAX_BYTES
            || certificate == self.certificate
            || idle_timeout.is_zero()
            || idle_timeout > total_timeout
            || total_timeout > Duration::from_secs(30 * 60)
        {
            return Err(LanError::InvalidInput);
        }
        let runtime = runtime()?;
        let mut slot = self.sending.lock().map_err(|_| LanError::Unavailable)?;
        if slot.is_some() {
            return Err(LanError::Busy);
        }
        let id = next_send_id()?;
        let operation = Arc::new(LanSendOperation::new(id));
        *slot = Some(operation.clone());
        let inner = self.clone();
        let bytes = bytes.to_vec();
        runtime.spawn(async move {
            let budget = if inner.scope == tls::Scope::Direct { total_timeout } else {
                inner.deadline.saturating_duration_since(Instant::now()).min(total_timeout)
            };
            let result = tokio::select! {
                biased;
                _ = operation.cancelled() => Err(LanError::Cancelled),
                result = tokio::time::timeout(budget, async {
                    let address = selection.await?;
                    if !inner.scope.accepts(address) || address.port() == 0 {
                        return Err(LanError::InvalidInput);
                    }
                    transfer(&inner, &[address], &certificate, None, &bytes, idle_timeout, &operation).await
                }) => result.unwrap_or(Err(LanError::Timeout)),
            };
            operation.finish(result);
        });
        Ok(id)
    }

    pub fn poll_send(&self, id: u64) -> LanResult<LanSendSnapshot> {
        self.send_operation(id)?.snapshot()
    }

    pub fn cancel_send(&self, id: u64) -> LanResult<()> {
        self.send_operation(id)?.cancel()
    }

    pub fn release_send(&self, id: u64) -> LanResult<()> {
        let mut slot = self.sending.lock().map_err(|_| LanError::Unavailable)?;
        let snapshot = slot.as_ref().ok_or(LanError::InvalidInput)?.snapshot()?;
        if id == 0 || snapshot.id != id {
            return Err(LanError::InvalidInput);
        }
        if snapshot.result.is_none() {
            return Err(LanError::Busy);
        }
        slot.take();
        Ok(())
    }

    fn send_operation(&self, id: u64) -> LanResult<Arc<LanSendOperation>> {
        let slot = self.sending.lock().map_err(|_| LanError::Unavailable)?;
        let operation = slot.as_ref().ok_or(LanError::InvalidInput)?;
        if id == 0 || operation.snapshot()?.id != id {
            return Err(LanError::InvalidInput);
        }
        Ok(operation.clone())
    }
}

fn next_send_id() -> LanResult<u64> {
    NEXT_SEND_ID
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| {
            (id < i64::MAX as u64).then_some(id + 1)
        })
        .map_err(|_| LanError::Unavailable)
}

async fn transfer(
    inner: &Inner,
    addresses: &[SocketAddr],
    certificate: &[u8],
    capability: Option<&[u8; 32]>,
    bytes: &[u8],
    idle_timeout: Duration,
    operation: &LanSendOperation,
) -> LanResult<()> {
    inner.check()?;
    let connection = super::connect::connect_candidates(
        &inner.endpoint,
        addresses,
        certificate,
        inner.scope,
        idle_timeout,
    )
    .await?;
    inner.check()?;
    let (mut send, mut receive) = tokio::time::timeout(idle_timeout, connection.0.open_bi())
        .await
        .map_err(|_| LanError::IdleTimeout)?
        .map_err(|_| LanError::Connection)?;
    // Empty payload is a direct TLS reachability probe. The stream is opened
    // and then closed without writing an envelope or touching the peer queue.
    if bytes.is_empty() {
        return Ok(());
    }
    operation.progress(LanSendPhase::Transferring, 0);
    let digest = wire::send(&mut send, capability, bytes, idle_timeout, |transferred| {
        operation.progress(LanSendPhase::Transferring, transferred);
    })
    .await?;
    operation.progress(LanSendPhase::AwaitingReceipt, bytes.len());
    tokio::time::timeout(idle_timeout, wire::receipt(&mut receive, digest))
        .await
        .map_err(|_| LanError::IdleTimeout)??;
    inner.check_transport()
}
