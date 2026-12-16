use super::*;
use crate::secure_communication::{
    PublicKeyPackageEntryV1, compute_key_package_ref, provision_first_device,
};

fn service() -> OnlineCardService {
    OnlineCardService {
        endpoint: "https://example.test/public-card/v1".into(),
        certificate_pem: b"-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
            .to_vec(),
    }
}

#[test]
fn anonymous_return_is_bound_to_card_entry_key_and_expiry() {
    let identity = provision_first_device(1, 100).unwrap().2;
    let entry = PublicKeyPackageEntryV1::for_local_card(
        &identity,
        [1; 16],
        compute_key_package_ref(b"fixture").unwrap(),
        b"fixture",
    )
    .unwrap();
    let entry_id = entry.entry_id([1; 16]).unwrap();
    let inner = PublicContactCardV1::create_for_id(&identity, [1; 16], 2, 50, vec![entry]).unwrap();
    let (private, public) = generate_return_key().unwrap();
    let card = OnlineContactCard::create(&identity, inner.clone(), service(), public).unwrap();
    let decoded = OnlineContactCard::decode(&card.encode().unwrap()).unwrap();
    let sealed = decoded
        .seal_return(entry_id, 3, b"native invitation")
        .unwrap();
    assert_eq!(
        card.open_return(entry_id, 3, &private, &sealed)
            .unwrap()
            .as_slice(),
        b"native invitation"
    );
    assert!(card.open_return([2; 16], 3, &private, &sealed).is_err());
    assert!(card.open_return(entry_id, 50, &private, &sealed).is_err());
    assert!(
        card.open_return(entry_id, 3, &generate_return_key().unwrap().0, &sealed)
            .is_err()
    );
    assert!(OnlineContactCard::decode(&inner.encode().unwrap()).is_err());
    let mut changed = card.clone();
    changed.service.endpoint = "https://other.test/public-card/v1".into();
    assert!(changed.verify().is_err());
    let mut altered = sealed.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(card.open_return(entry_id, 3, &private, &altered).is_err());
    let mut trailing = sealed;
    trailing.push(0);
    assert!(card.open_return(entry_id, 3, &private, &trailing).is_err());
}

#[test]
fn service_rejects_routing_ambiguity() {
    for endpoint in [
        "http://example.test/public-card/v1",
        "https://u@example.test/public-card/v1",
        "https://example.test:443/public-card/v1",
        "https://example.test/public-card/v1?x",
        "https://example.test//public-card/v1",
        "https://example..test/public-card/v1",
    ] {
        let mut value = service();
        value.endpoint = endpoint.into();
        assert!(value.validate().is_err());
    }
}

#[test]
fn service_supports_local_tls_port_and_rejects_ambiguous_credentials() {
    let mut value = service();
    value.endpoint = "https://localhost:10443/public-card/v1".into();
    assert!(value.validate().is_ok());
    for port in ["0", "65536", "010443", "-1", "10443:5"] {
        value.endpoint = format!("https://localhost:{port}/public-card/v1");
        assert!(value.validate().is_err());
    }
    value = service();
    value
        .certificate_pem
        .extend_from_slice(&service().certificate_pem);
    assert!(value.validate().is_err());
}
