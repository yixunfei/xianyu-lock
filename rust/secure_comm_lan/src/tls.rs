use std::sync::Arc;
use std::time::Duration;

use quinn::{ClientConfig, ServerConfig, TransportConfig, VarInt};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

#[cfg(test)]
use crate::LanOffer;
use crate::{LanError, LanResult};

pub(crate) const SERVER_NAME: &str = "cvt-lan.local";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    Lan,
    Direct,
}
impl Scope {
    pub(crate) fn server_name(self) -> &'static str {
        match self {
            Self::Lan => SERVER_NAME,
            Self::Direct => "cvt-direct.invalid",
        }
    }
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Lan => b"cvt-lan-envelope/1",
            Self::Direct => b"cvt-direct-envelope/1",
        }
    }
    pub(crate) fn accepts(self, address: std::net::SocketAddr) -> bool {
        match self {
            Self::Lan => crate::is_lan_address(address),
            Self::Direct => crate::direct::is_public_address(address),
        }
    }
}

pub(crate) fn server() -> LanResult<(ServerConfig, Vec<u8>)> {
    server_for(Scope::Lan)
}

pub(crate) fn server_for(scope: Scope) -> LanResult<(ServerConfig, Vec<u8>)> {
    let generated = rcgen::generate_simple_self_signed(vec![scope.server_name().into()])
        .map_err(|_| LanError::Unavailable)?;
    let certificate = generated.cert.der().to_vec();
    let private = Zeroizing::new(generated.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| LanError::Unavailable)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.clone())],
            PrivatePkcs8KeyDer::from(private.to_vec()).into(),
        )
        .map_err(|_| LanError::Unavailable)?;
    config.alpn_protocols = vec![scope.alpn().to_vec()];
    config.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config)
        .map_err(|_| LanError::Unavailable)?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport());
    config.max_incoming(8);
    Ok((config, certificate))
}

#[cfg(test)]
pub(crate) fn client(offer: &LanOffer) -> LanResult<ClientConfig> {
    client_for(&offer.certificate_bytes()?, Scope::Lan)
}

pub(crate) fn client_for(certificate: &[u8], scope: Scope) -> LanResult<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(certificate.to_vec()))
        .map_err(|_| LanError::InvalidInput)?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| LanError::Unavailable)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![scope.alpn().to_vec()];
    config.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config)
        .map_err(|_| LanError::Unavailable)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport());
    Ok(config)
}

fn transport() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.max_concurrent_bidi_streams(VarInt::from_u32(1));
    config.max_concurrent_uni_streams(VarInt::from_u32(0));
    config.stream_receive_window(VarInt::from_u32(64 * 1024));
    config.receive_window(VarInt::from_u32(128 * 1024));
    config.send_window(128 * 1024);
    config.datagram_receive_buffer_size(None);
    config.max_idle_timeout(Some(Duration::from_secs(15).try_into().unwrap()));
    config.keep_alive_interval(None);
    Arc::new(config)
}
