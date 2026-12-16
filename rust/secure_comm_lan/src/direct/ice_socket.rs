//! One UDP socket that demultiplexes authenticated ICE and selected QUIC traffic.
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use super::ice::{IceAgent, IceCredentials, IceRole};
use super::{DirectCandidate, DirectOffer, ice_wire};
use crate::{LanError, LanResult};

const CHECK_DELAYS: [Duration; 5] = [
    Duration::ZERO,
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(250);

struct IceSocketState {
    local_candidates: Vec<DirectCandidate>,
    local_credentials: IceCredentials,
    peer: Option<DirectOffer>,
    agent: Option<IceAgent>,
}

/// The only socket bound by a direct endpoint. STUN and QUIC share its NAT
/// mapping; traffic is admitted to Quinn only after an authenticated nomination.
pub(crate) struct IceSocket {
    io: UdpSocket,
    udp: UdpSocketState,
    state: Mutex<IceSocketState>,
    closed: AtomicBool,
    selection_changed: Notify,
}

impl fmt::Debug for IceSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IceSocket")
            .field("local_addr", &self.io.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl IceSocket {
    pub(crate) fn new(
        socket: std::net::UdpSocket,
        local_candidates: Vec<DirectCandidate>,
        local_credentials: IceCredentials,
    ) -> LanResult<Arc<Self>> {
        super::candidates::validate_candidates(&local_candidates)?;
        local_credentials.validate()?;
        socket
            .set_nonblocking(true)
            .map_err(|_| LanError::Unavailable)?;
        let udp = UdpSocketState::new((&socket).into()).map_err(|_| LanError::Unavailable)?;
        let io = UdpSocket::from_std(socket).map_err(|_| LanError::Unavailable)?;
        Ok(Arc::new(Self {
            io,
            udp,
            state: Mutex::new(IceSocketState {
                local_candidates,
                local_credentials,
                peer: None,
                agent: None,
            }),
            closed: AtomicBool::new(false),
            selection_changed: Notify::new(),
        }))
    }

    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.selection_changed.notify_waiters();
        }
    }

    pub(crate) fn configure_peer(&self, peer: &DirectOffer) -> LanResult<()> {
        peer.validate()?;
        let mut state = self.state.lock().map_err(|_| LanError::Unavailable)?;
        if let Some(configured) = &state.peer {
            return if configured == peer {
                Ok(())
            } else {
                Err(LanError::Busy)
            };
        }
        let tie_breaker = random_tie_breaker()?;
        let agent = IceAgent::new(
            IceRole::Controlling,
            tie_breaker,
            state.local_credentials.clone(),
            peer.ice.clone(),
            &state.local_candidates,
            &peer.candidates,
        )?;
        state.peer = Some(peer.clone());
        state.agent = Some(agent);
        Ok(())
    }

    pub(crate) async fn select_candidate(
        self: Arc<Self>,
        budget: Duration,
    ) -> LanResult<SocketAddr> {
        if budget.is_zero() {
            return Err(LanError::Timeout);
        }
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            self.check_open()?;
            if let Some(address) = self.selected_candidate()? {
                return Ok(address);
            }
            let (address, bytes) = self.next_check_packet()?;
            for delay in CHECK_DELAYS {
                if delay.is_zero() {
                    self.send_ice(&bytes, address).await?;
                } else {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(LanError::Timeout);
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(delay.min(remaining)) => {}
                        _ = self.selection_changed.notified() => {}
                    }
                    if let Some(selected) = self.selected_candidate()? {
                        return Ok(selected);
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return Err(LanError::Timeout);
                    }
                    self.send_ice(&bytes, address).await?;
                }
            }
            self.fail_in_flight_check()?;
            if tokio::time::Instant::now() >= deadline {
                return Err(LanError::Timeout);
            }
        }
    }

    pub(crate) async fn maintain(
        self: Arc<Self>,
        lifetime: Duration,
        revoked: Arc<dyn Fn() -> bool + Send + Sync>,
    ) {
        let deadline = tokio::time::Instant::now() + lifetime;
        loop {
            if self.is_closed() || revoked() || tokio::time::Instant::now() >= deadline {
                self.close();
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(MAINTENANCE_INTERVAL) => {}
                _ = self.selection_changed.notified() => continue,
            }
            let Some((address, bytes)) = self.maintenance_packet() else {
                continue;
            };
            let _ = self.send_ice(&bytes, address).await;
        }
    }

    fn next_check_packet(&self) -> LanResult<(SocketAddr, Vec<u8>)> {
        let mut state = self.state.lock().map_err(|_| LanError::Unavailable)?;
        let agent = state.agent.as_mut().ok_or(LanError::Rejected)?;
        let check = match agent.in_flight_check() {
            Some(check) => check,
            None => agent
                .start_check(Instant::now())?
                .ok_or(LanError::Unavailable)?,
        };
        let bytes = agent.encode_check(&check, 1, true)?;
        Ok((check.remote, bytes))
    }

    fn maintenance_packet(&self) -> Option<(SocketAddr, Vec<u8>)> {
        self.maintenance_packet_at(Instant::now())
    }

    fn maintenance_packet_at(&self, now: Instant) -> Option<(SocketAddr, Vec<u8>)> {
        let mut state = self.state.lock().ok()?;
        let agent = state.agent.as_mut()?;
        if agent.in_flight_check().is_some() {
            if agent.in_flight_timed_out(now) {
                agent.fail_in_flight_check().ok()?;
            } else {
                return None;
            }
        }
        if !agent.mapping_keepalive_due(now) {
            return None;
        }
        let check = agent.start_check(now).ok()??;
        let bytes = agent.encode_check(&check, 1, true).ok()?;
        Some((check.remote, bytes))
    }

    fn fail_in_flight_check(&self) -> LanResult<()> {
        let mut state = self.state.lock().map_err(|_| LanError::Unavailable)?;
        let agent = state.agent.as_mut().ok_or(LanError::Rejected)?;
        if agent.in_flight_check().is_some() {
            agent.fail_in_flight_check()?;
        }
        Ok(())
    }

    fn selected_candidate(&self) -> LanResult<Option<SocketAddr>> {
        self.check_open()?;
        let state = self.state.lock().map_err(|_| LanError::Unavailable)?;
        let Some(agent) = &state.agent else {
            return Ok(None);
        };
        if agent.consent_expired(Instant::now()) {
            return Ok(None);
        }
        Ok(agent.selected_pair().map(|pair| pair.remote))
    }

    fn selected_peer(&self, address: SocketAddr) -> bool {
        self.selected_candidate()
            .ok()
            .flatten()
            .is_some_and(|selected| selected == address)
    }

    async fn send_ice(&self, bytes: &[u8], address: SocketAddr) -> LanResult<()> {
        self.check_open()?;
        self.io
            .send_to(bytes, address)
            .await
            .map(|_| ())
            .map_err(|_| LanError::Connection)
    }

    fn handle_ice_datagram(&self, bytes: &[u8], remote: SocketAddr) {
        if self.is_closed() {
            return;
        }
        let (response, changed) = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            let Some(agent) = state.agent.as_mut() else {
                return;
            };
            let selected_before = agent.selected_pair();
            let response = match bytes.get(..2) {
                Some([0, 1]) => agent
                    .receive_binding_request(bytes, remote, Instant::now())
                    .ok(),
                Some([1, 1] | [1, 17]) => {
                    let _ = agent.receive_binding_response(bytes, remote, Instant::now());
                    None
                }
                _ => None,
            };
            (response, selected_before != agent.selected_pair())
        };
        if changed {
            self.selection_changed.notify_waiters();
        }
        if let Some(response) = response {
            let _ = self.io.try_send_to(&response, remote);
        }
    }

    fn check_open(&self) -> LanResult<()> {
        if self.is_closed() {
            return Err(LanError::Closed);
        }
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl AsyncUdpSocket for IceSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(IcePoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if !self.selected_peer(transmit.destination) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "direct QUIC peer has not completed ICE",
            ));
        }
        self.io.try_io(Interest::WRITABLE, || {
            self.udp.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Quinn provided no receive buffer",
            )));
        }
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let received = self.io.try_io(Interest::READABLE, || {
                self.udp
                    .recv((&self.io).into(), &mut bufs[..1], &mut meta[..1])
            });
            let Ok(received) = received else {
                continue;
            };
            if received == 0 || meta[0].len > bufs[0].len() {
                continue;
            }
            let packet = &bufs[0][..meta[0].len];
            if ice_wire::is_stun_datagram(packet) {
                self.handle_ice_datagram(packet, meta[0].addr);
                continue;
            }
            if self.selected_peer(meta[0].addr) {
                return Poll::Ready(Ok(received));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.udp.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.udp.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.udp.may_fragment()
    }
}

#[derive(Debug)]
struct IcePoller {
    socket: Arc<IceSocket>,
}

impl UdpPoller for IcePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.io.poll_send_ready(cx)
    }
}

fn random_tie_breaker() -> LanResult<u64> {
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes).map_err(|_| LanError::Unavailable)?;
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE};

    fn peer_offer() -> DirectOffer {
        DirectOffer {
            protocol: "cvt-direct-quic/1".into(),
            candidates: vec![DirectCandidate {
                kind: super::super::CandidateKind::Configured,
                address: "1.1.1.1:5000".parse().unwrap(),
            }],
            ice: IceCredentials::new("peer-b", "password-for-peer-b").unwrap(),
            certificate: URL_SAFE.encode([7; 64]),
            expires: crate::offer::unix_seconds().unwrap() + 60,
        }
    }

    fn socket() -> Arc<IceSocket> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        IceSocket::new(
            socket,
            vec![DirectCandidate {
                kind: super::super::CandidateKind::Configured,
                address: "8.8.8.8:4000".parse().unwrap(),
            }],
            IceCredentials::new("peer-a", "password-for-peer-a").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn unselected_quic_target_is_rejected_before_a_datagram_is_sent() {
        crate::endpoint::runtime().unwrap().block_on(async {
            let socket = socket();
            let error = socket
                .try_send(&Transmit {
                    destination: "1.1.1.1:5000".parse().unwrap(),
                    ecn: None,
                    contents: b"quic",
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        });
    }

    #[test]
    fn authenticated_binding_response_selects_the_only_quic_peer() {
        crate::endpoint::runtime().unwrap().block_on(async {
            let socket = socket();
            let peer = peer_offer();
            socket.configure_peer(&peer).unwrap();
            let (_, request) = socket.next_check_packet().unwrap();
            let mut transaction = [0; 12];
            transaction.copy_from_slice(&request[8..20]);
            let response = ice_wire::encode(
                &ice_wire::IceWireMessage::binding_success(
                    transaction,
                    "8.8.8.8:4000".parse().unwrap(),
                ),
                "peer-b",
                b"password-for-peer-b",
                true,
            )
            .unwrap();
            socket.handle_ice_datagram(&response, "1.1.1.1:5000".parse().unwrap());
            assert!(socket.selected_peer("1.1.1.1:5000".parse().unwrap()));
            assert!(!socket.selected_peer("9.9.9.9:5000".parse().unwrap()));
        });
    }

    #[test]
    fn maintenance_clears_lost_binding_and_reopens_quic_gate() {
        crate::endpoint::runtime().unwrap().block_on(async {
            let socket = socket();
            let peer = peer_offer();
            socket.configure_peer(&peer).unwrap();
            let (_, request) = socket.next_check_packet().unwrap();
            let mut transaction = [0; 12];
            transaction.copy_from_slice(&request[8..20]);
            let response = ice_wire::encode(
                &ice_wire::IceWireMessage::binding_success(
                    transaction,
                    "8.8.8.8:4000".parse().unwrap(),
                ),
                "peer-b",
                b"password-for-peer-b",
                true,
            )
            .unwrap();
            socket.handle_ice_datagram(&response, "1.1.1.1:5000".parse().unwrap());

            let due = Instant::now() + super::super::ice::MAPPING_KEEPALIVE_INTERVAL;
            assert!(socket.maintenance_packet_at(due).is_some());
            assert!(
                socket
                    .maintenance_packet_at(due + super::super::ice::CHECK_TIMEOUT)
                    .is_none()
            );
            assert!(!socket.selected_peer("1.1.1.1:5000".parse().unwrap()));
            let error = socket
                .try_send(&Transmit {
                    destination: "1.1.1.1:5000".parse().unwrap(),
                    ecn: None,
                    contents: b"quic",
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        });
    }

    #[test]
    fn closing_the_socket_revokes_an_already_nominated_quic_peer() {
        crate::endpoint::runtime().unwrap().block_on(async {
            let socket = socket();
            let peer = peer_offer();
            socket.configure_peer(&peer).unwrap();
            let (_, request) = socket.next_check_packet().unwrap();
            let mut transaction = [0; 12];
            transaction.copy_from_slice(&request[8..20]);
            let response = ice_wire::encode(
                &ice_wire::IceWireMessage::binding_success(
                    transaction,
                    "8.8.8.8:4000".parse().unwrap(),
                ),
                "peer-b",
                b"password-for-peer-b",
                true,
            )
            .unwrap();
            socket.handle_ice_datagram(&response, "1.1.1.1:5000".parse().unwrap());
            socket.close();
            assert!(!socket.selected_peer("1.1.1.1:5000".parse().unwrap()));
        });
    }
}
