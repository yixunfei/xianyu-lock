//! Isolated dependency/API probe for the secure communication design.
//!
//! The product crate deliberately does not depend on these candidates until
//! the toolchain, native dependencies, and target matrix are approved.

#![forbid(unsafe_code)]

#[cfg(feature = "openmls-api")]
pub mod openmls_probe;
#[cfg(feature = "product-credential-api")]
pub mod product_credential;
#[cfg(feature = "state-machine-api")]
pub mod state_machine;
#[cfg(feature = "storage-api")]
pub mod storage_probe;
#[cfg(feature = "openmls-api")]
pub mod strict_provider;

/// A stable, non-secret report used by CI and evidence scripts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeReport {
    pub candidate_feature_enabled: bool,
    pub openmls_api_enabled: bool,
    pub storage_api_enabled: bool,
    pub transport_api_enabled: bool,
    pub required_rust_major: u32,
    pub required_rust_minor: u32,
}

pub const fn report() -> ProbeReport {
    ProbeReport {
        candidate_feature_enabled: cfg!(feature = "candidate-api"),
        openmls_api_enabled: cfg!(feature = "openmls-api"),
        storage_api_enabled: cfg!(feature = "storage-api"),
        transport_api_enabled: cfg!(feature = "transport-api"),
        required_rust_major: 1,
        required_rust_minor: 91,
    }
}

#[cfg(feature = "transport-api")]
pub fn transport_api_reachability() -> &'static str {
    let _ = core::any::TypeId::of::<libp2p::PeerId>();
    let _ = core::any::TypeId::of::<libp2p::Multiaddr>();
    "libp2p-api-reachable"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_is_explicit_about_the_toolchain_gate() {
        let value = report();
        assert_eq!(value.required_rust_major, 1);
        assert_eq!(value.required_rust_minor, 91);
        assert_eq!(value.openmls_api_enabled, cfg!(feature = "openmls-api"));
        assert_eq!(value.storage_api_enabled, cfg!(feature = "storage-api"));
    }
}
