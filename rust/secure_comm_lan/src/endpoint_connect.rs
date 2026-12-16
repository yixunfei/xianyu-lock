//! Race only authenticated handshakes. No application bytes enter losing routes.
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use crate::{LanError, LanResult, tls};

pub(super) struct TransferConnection(pub(super) quinn::Connection);

impl Drop for TransferConnection {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"finished");
    }
}

type Attempt<'a> = Pin<Box<dyn Future<Output = LanResult<TransferConnection>> + Send + 'a>>;

pub(super) async fn connect_candidates(
    endpoint: &quinn::Endpoint,
    addresses: &[SocketAddr],
    certificate: &[u8],
    scope: tls::Scope,
    idle: Duration,
) -> LanResult<TransferConnection> {
    let config = tls::client_for(certificate, scope)?;
    let budget = match scope {
        tls::Scope::Lan => Duration::from_secs(10),
        tls::Scope::Direct => Duration::from_secs(5),
    }
    .min(idle);
    let mut attempts: Vec<Attempt<'_>> = addresses
        .iter()
        .enumerate()
        .map(|(index, &address)| {
            let config = config.clone();
            Box::pin(async move {
                // Prefer the explicit route, without letting a black hole block other candidates.
                tokio::time::sleep(Duration::from_millis(index as u64 * 200)).await;
                let connecting = endpoint
                    .connect_with(config, address, scope.server_name())
                    .map_err(|_| LanError::Connection)?;
                let connection = tokio::time::timeout(budget, connecting)
                    .await
                    .map_err(|_| LanError::ConnectTimeout)?
                    .map_err(|_| LanError::Connection)?;
                Ok(TransferConnection(connection))
            }) as Attempt<'_>
        })
        .collect();
    let mut failure = LanError::Connection;
    poll_fn(|cx| {
        let mut index = 0;
        while index < attempts.len() {
            match attempts[index].as_mut().poll(cx) {
                Poll::Ready(Ok(connection)) => return Poll::Ready(Ok(connection)),
                Poll::Ready(Err(error)) => {
                    failure = error;
                    drop(attempts.remove(index));
                }
                Poll::Pending => index += 1,
            }
        }
        if attempts.is_empty() {
            Poll::Ready(Err(failure))
        } else {
            Poll::Pending
        }
    })
    .await
    // All losing Connecting futures are dropped before returning. Cancellation
    // drops this entire tree; no detached task can later send or adopt a route.
}
