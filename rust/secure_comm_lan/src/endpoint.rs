use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use crate::receive_admission::{Admission, QUEUED_PER_SOURCE};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use quinn::{Endpoint, VarInt};
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::discovery::Discovery;
use crate::send_operation::LanSendOperation;
use crate::{LanError, LanOffer, LanResult, MAX_BYTES, MAX_LIFETIME_SECONDS, MAX_QUEUE};
use crate::{is_lan_address, offer, tls, wire};

#[path = "endpoint_connect.rs"]
mod connect;
#[path = "endpoint_send.rs"]
mod send;

#[cfg(test)]
#[path = "endpoint_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "endpoint_send_tests.rs"]
mod send_tests;

#[cfg(test)]
#[path = "endpoint_candidate_tests.rs"]
mod candidate_tests;

#[cfg(test)]
#[path = "endpoint_admission_tests.rs"]
mod admission_tests;

#[cfg(test)]
#[path = "endpoint_direct_lifecycle_tests.rs"]
mod direct_lifecycle_tests;

#[derive(Clone, Copy)]
pub struct LanStatus {
    pub queued: usize,
    pub seconds_remaining: u64,
    pub discovering: bool,
    pub matching_peers: usize,
}

pub struct LanEndpoint {
    inner: Arc<Inner>,
    offer: LanOffer,
}

pub(crate) struct Inner {
    pub(crate) scope: tls::Scope,
    pub(crate) certificate: Vec<u8>,
    endpoint: Endpoint,
    queue: Mutex<VecDeque<(IpAddr, Vec<u8>)>>,
    capability: Option<Zeroizing<[u8; 32]>>,
    admission: Arc<Admission>,
    discovery: Mutex<Option<Discovery>>,
    deadline: Instant,
    closed: AtomicBool,
    sending: Mutex<Option<Arc<LanSendOperation>>>,
    connections: Arc<Semaphore>,
    payloads: Arc<Semaphore>,
    revoked: Arc<dyn Fn() -> bool + Send + Sync>,
}

pub(crate) fn runtime() -> LanResult<&'static Runtime> {
    static RUNTIME: OnceLock<Option<Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
        .ok_or(LanError::Unavailable)
}

impl LanEndpoint {
    pub fn start(
        address: SocketAddr,
        lifetime: Duration,
        revoked: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> LanResult<Self> {
        if !is_lan_address(address)
            || lifetime.is_zero()
            || lifetime > Duration::from_secs(MAX_LIFETIME_SECONDS)
            || revoked()
        {
            return Err(LanError::InvalidInput);
        }
        let runtime = runtime()?;
        let _entered = runtime.enter();
        let (config, certificate) = tls::server()?;
        let endpoint = Endpoint::server(config, address).map_err(|_| LanError::Unavailable)?;
        let address = endpoint.local_addr().map_err(|_| LanError::Unavailable)?;
        let inner = Inner::start(
            endpoint,
            certificate.clone(),
            tls::Scope::Lan,
            lifetime,
            revoked,
        )?;
        let offer = LanOffer {
            version: 1,
            address,
            certificate: URL_SAFE.encode(certificate),
            receive_capability: URL_SAFE.encode(
                inner
                    .capability
                    .as_ref()
                    .ok_or(LanError::Unavailable)?
                    .as_ref(),
            ),
            expires: offer::unix_seconds()? + lifetime.as_secs(),
        };
        Ok(Self { inner, offer })
    }

    pub fn offer(&self) -> LanResult<&LanOffer> {
        self.inner.check()?;
        Ok(&self.offer)
    }

    /// Discovery is explicitly enabled separately from opening the listener.
    pub fn discover(&self) -> LanResult<()> {
        self.inner.check()?;
        let mut current = self
            .inner
            .discovery
            .lock()
            .map_err(|_| LanError::Unavailable)?;
        if current.is_none() {
            *current = Some(Discovery::start(&self.offer)?);
        }
        Ok(())
    }

    pub fn status(&self, expected: Option<&LanOffer>) -> LanResult<LanStatus> {
        self.inner.check()?;
        let mut discovery = self
            .inner
            .discovery
            .lock()
            .map_err(|_| LanError::Unavailable)?;
        let matching_peers = match discovery.as_mut() {
            Some(discovery) => discovery.matching(expected)?,
            None => 0,
        };
        Ok(LanStatus {
            queued: self
                .inner
                .queue
                .lock()
                .map_err(|_| LanError::Unavailable)?
                .len(),
            seconds_remaining: self
                .inner
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
            discovering: discovery.is_some(),
            matching_peers,
        })
    }

    pub fn take(&self) -> LanResult<Option<Vec<u8>>> {
        self.inner.check()?;
        self.inner
            .queue
            .lock()
            .map(|mut queue| queue.pop_front().map(|(_, bytes)| bytes))
            .map_err(|_| LanError::Unavailable)
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

impl Drop for LanEndpoint {
    fn drop(&mut self) {
        self.close();
    }
}

impl Inner {
    pub(crate) fn start(
        endpoint: Endpoint,
        certificate: Vec<u8>,
        scope: tls::Scope,
        lifetime: Duration,
        revoked: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> LanResult<Arc<Self>> {
        let capability = if scope == tls::Scope::Lan {
            let mut bytes = Zeroizing::new([0; 32]);
            getrandom::getrandom(bytes.as_mut()).map_err(|_| LanError::Unavailable)?;
            Some(bytes)
        } else {
            None
        };
        let inner = Arc::new(Self {
            endpoint,
            certificate,
            scope,
            queue: Mutex::new(VecDeque::new()),
            capability,
            admission: Arc::new(Admission::default()),
            discovery: Mutex::new(None),
            deadline: Instant::now() + lifetime,
            closed: AtomicBool::new(false),
            sending: Mutex::new(None),
            // Short, small admission exchanges have separate slots from bodies.
            connections: Arc::new(Semaphore::new(8)),
            payloads: Arc::new(Semaphore::new(4)),
            revoked,
        });
        runtime()?.spawn(accept_loop(Arc::downgrade(&inner)));
        runtime()?.spawn(watch_expiry(Arc::downgrade(&inner)));
        Ok(inner)
    }
    pub(crate) fn queued(&self) -> LanResult<usize> {
        self.check_transport()?;
        self.queue
            .lock()
            .map(|v| v.len())
            .map_err(|_| LanError::Unavailable)
    }
    pub(crate) fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
    pub(crate) fn take(&self) -> LanResult<Option<Vec<u8>>> {
        self.check_transport()?;
        self.queue
            .lock()
            .map(|mut v| v.pop_front().map(|(_, bytes)| bytes))
            .map_err(|_| LanError::Unavailable)
    }
    pub(crate) fn check(&self) -> LanResult<()> {
        if self.closed.load(Ordering::Acquire) || (self.revoked)() {
            return Err(LanError::Closed);
        }
        if Instant::now() >= self.deadline {
            return Err(LanError::Expired);
        }
        Ok(())
    }

    /// Existing authenticated direct transfers retain their own bounded timeout.
    /// This check must never authorize a new connection or a new send.
    pub(crate) fn check_transport(&self) -> LanResult<()> {
        if self.scope != tls::Scope::Direct {
            return self.check();
        }
        if self.closed.load(Ordering::Acquire) || (self.revoked)() {
            return Err(LanError::Closed);
        }
        if Instant::now() >= self.deadline + Duration::from_secs(30 * 60) {
            return Err(LanError::Expired);
        }
        Ok(())
    }

    fn enqueue(&self, source: IpAddr, bytes: Vec<u8>) -> bool {
        let Ok(mut queue) = self.queue.lock() else {
            return false;
        };
        if self.check_transport().is_err() {
            return false;
        }
        if queue.iter().any(|(_, value)| value == &bytes) {
            return true;
        }
        if queue.len() >= MAX_QUEUE
            || queue.iter().filter(|(ip, _)| *ip == source).count() >= QUEUED_PER_SOURCE
        {
            return false;
        }
        queue.push_back((source, bytes));
        true
    }

    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.endpoint.close(VarInt::from_u32(0), b"closed");
        if let Ok(sending) = self.sending.lock()
            && let Some(operation) = sending.as_ref()
        {
            let _ = operation.cancel();
        }
        if let Ok(mut discovery) = self.discovery.lock() {
            discovery.take();
        }
        if let Ok(mut queue) = self.queue.lock() {
            queue.clear();
        }
    }
}

async fn watch_expiry(weak: Weak<Inner>) {
    let mut admission_closed = false;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if !admission_closed && Instant::now() >= inner.deadline {
            inner.endpoint.set_server_config(None);
            admission_closed = true;
        }
        if inner.check_transport().is_err() {
            inner.close();
            return;
        }
    }
}

async fn accept_loop(weak: Weak<Inner>) {
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.check_transport().is_err() {
            inner.close();
            return;
        }
        let endpoint = inner.endpoint.clone();
        drop(inner);
        let Some(incoming) = endpoint.accept().await else {
            return;
        };
        let Some(inner) = weak.upgrade() else {
            incoming.refuse();
            return;
        };
        if inner.check().is_err() {
            incoming.refuse();
            continue;
        }
        // Requiring address validation also bounds spoofed UDP amplification.
        if !incoming.remote_address_validated() && incoming.may_retry() {
            let _ = incoming.retry();
            continue;
        }
        if !inner.scope.accepts(incoming.remote_address()) {
            incoming.refuse();
            continue;
        }
        let Some(source_permit) = inner.admission.acquire(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        let Ok(permit) = inner.connections.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _source_permit = source_permit;
            let _ = tokio::time::timeout(
                if inner.scope == tls::Scope::Direct { Duration::from_secs(8) }
                else { inner.remaining().min(Duration::from_secs(8)) },
                receive_connection(&inner, incoming),
            )
            .await;
        });
    }
}

async fn receive_connection(inner: &Inner, incoming: quinn::Incoming) -> LanResult<()> {
    let connection = tokio::time::timeout(Duration::from_millis(750), incoming)
        .await
        .map_err(|_| LanError::Timeout)?
        .map_err(|_| LanError::Connection)?;
    let result = async {
        inner.check()?;
        let (mut send, mut receive) =
            tokio::time::timeout(Duration::from_millis(500), connection.accept_bi())
                .await
                .map_err(|_| LanError::Timeout)?
                .map_err(|_| LanError::Connection)?;
        wire::admit(&mut receive, inner.capability.as_deref()).await?;
        // Authentication and admission must finish before the offer expires.
        inner.check()?;
        let _payload = inner
            .payloads
            .clone()
            .try_acquire_owned()
            .map_err(|_| LanError::Busy)?;
        let bytes = wire::receive(&mut receive).await?;
        inner.check_transport()?;
        let accepted = inner.enqueue(connection.remote_address().ip(), bytes.clone());
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            wire::acknowledge(&mut send, &bytes, accepted),
        )
        .await;
        Ok(())
    }
    .await;
    connection.close(VarInt::from_u32(0), b"finished");
    result
}
