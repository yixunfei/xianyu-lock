//! Native-only confirmation authority. Dart may destroy or consume a receipt,
//! but only a platform ceremony can create and confirm it. No expected peer
//! code is exported: the user must enter it from an independent peer display.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "android", target_os = "windows", test))]
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "android", target_os = "windows", test))]
use subtle::ConstantTimeEq;

#[cfg(any(target_os = "android", target_os = "windows", test))]
use super::DurableInvitationFacts;
use super::PairingConfirmation;
use crate::error::{NativeError, NativeResult};

const TTL: Duration = Duration::from_secs(120);
#[cfg(any(target_os = "android", target_os = "windows", test))]
const MAX_CEREMONIES: usize = 8;

struct Ceremony {
    security_revision: u64,
    identity: u64,
    invitation: [u8; 16],
    confirmation: PairingConfirmation,
    #[cfg(any(target_os = "android", target_os = "windows", test))]
    expected_code: [u8; 16],
    created: Instant,
    confirmed: bool,
}

static CEREMONIES: OnceLock<Mutex<BTreeMap<u64, Ceremony>>> = OnceLock::new();

fn registry() -> &'static Mutex<BTreeMap<u64, Ceremony>> {
    CEREMONIES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(any(target_os = "android", target_os = "windows", test))]
fn code(root: &[u8; 32], digest: &[u8; 32]) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(b"cvt.secure-comm/native-pairing-code/v1");
    hash.update(root);
    hash.update(digest);
    let digest = hash.finalize();
    digest[..16].try_into().expect("fixed SHA-256 prefix")
}

// Only native UI hosts and unit tests call these functions, never the Dart job ABI.
#[cfg(any(target_os = "android", target_os = "windows", test))]
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn begin(local: u64, peer: u64, slot: u64) -> NativeResult<(u64, [u8; 16])> {
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    let (identity, local_id) = super::durable_pairing_ffi::invitation_key(local)?;
    let (peer_identity, peer_id) = super::durable_pairing_ffi::invitation_key(peer)?;
    if identity != peer_identity || local_id == peer_id {
        return Err(NativeError::AuthenticationFailed);
    }
    let (local_facts, generation) =
        super::durable_identity_ffi::recover_durable_invitation(identity, &local_id, slot)?;
    let (peer_facts, peer_generation) =
        super::durable_identity_ffi::recover_durable_invitation(identity, &peer_id, slot)?;
    let device = super::ffi::get_identity_for_session(identity)?;
    if generation != peer_generation
        || local_facts.root_public_key() != device.root_public_key()
        || local_facts.leaf_signature_public_key() != device.mls_leaf_public_key()
        || peer_facts.root_public_key() == device.root_public_key()
    {
        return Err(NativeError::AuthenticationFailed);
    }
    lease.revalidate()?;
    let handle = insert(identity, generation, &peer_facts)?;
    if lease.is_revoked() {
        destroy(handle)?;
        return Err(NativeError::Unavailable);
    }
    Ok((
        handle,
        code(
            &local_facts.root_public_key(),
            &local_facts.invitation_digest(),
        ),
    ))
}

#[cfg(any(target_os = "android", target_os = "windows", test))]
#[cfg_attr(test, allow(dead_code))]
fn insert(identity: u64, generation: u64, peer: &DurableInvitationFacts) -> NativeResult<u64> {
    insert_confirmation(
        identity,
        peer.invitation_id(),
        PairingConfirmation {
            identity_generation: generation,
            peer_root_public_key: peer.root_public_key(),
            invitation_digest: peer.invitation_digest(),
        },
    )
}

#[cfg(any(target_os = "android", target_os = "windows", test))]
fn insert_confirmation(
    identity: u64,
    invitation: [u8; 16],
    confirmation: PairingConfirmation,
) -> NativeResult<u64> {
    let mut entries = registry()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    entries.retain(|_, value| value.created.elapsed() < TTL);
    if entries.len() >= MAX_CEREMONIES {
        return Err(NativeError::InvalidLength);
    }
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes).map_err(|_| NativeError::CryptoFailure)?;
    let handle = u64::from_le_bytes(bytes) & i64::MAX as u64;
    if handle == 0 || entries.contains_key(&handle) {
        return Err(NativeError::Conflict);
    }
    entries.insert(
        handle,
        Ceremony {
            security_revision: super::runtime_capabilities::security_revision(),
            identity,
            invitation,
            expected_code: code(
                &confirmation.peer_root_public_key,
                &confirmation.invitation_digest,
            ),
            confirmation,
            created: Instant::now(),
            confirmed: false,
        },
    );
    Ok(handle)
}

#[cfg(any(target_os = "android", target_os = "windows", test))]
pub(crate) fn confirm(handle: u64, entered: &[u8; 16]) -> NativeResult {
    let mut entries = registry()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let entry = entries.get_mut(&handle).ok_or(NativeError::InvalidHandle)?;
    if entry.created.elapsed() >= TTL
        || entry.security_revision == u64::MAX
        || entry.security_revision != super::runtime_capabilities::security_revision()
        || entry.confirmed
        || !bool::from(entry.expected_code.ct_eq(entered))
    {
        entries.remove(&handle);
        return Err(NativeError::AuthenticationFailed);
    }
    entry.confirmed = true;
    Ok(())
}

pub(crate) fn consume(
    handle: u64,
    identity: u64,
    invitation: [u8; 16],
    confirmation: &PairingConfirmation,
) -> NativeResult {
    let entry = registry()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .remove(&handle)
        .ok_or(NativeError::InvalidHandle)?;
    if !entry.confirmed
        || entry.security_revision == u64::MAX
        || entry.security_revision != super::runtime_capabilities::security_revision()
        || entry.created.elapsed() >= TTL
        || entry.identity != identity
        || entry.invitation != invitation
        || entry.confirmation.peer_root_public_key != confirmation.peer_root_public_key
        || entry.confirmation.invitation_digest != confirmation.invitation_digest
    {
        return Err(NativeError::AuthenticationFailed);
    }
    if entry.confirmation.identity_generation != confirmation.identity_generation {
        return Err(NativeError::Conflict);
    }
    Ok(())
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    registry()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .remove(&handle);
    Ok(())
}

#[cfg(test)]
pub(crate) fn confirmed_fixture(
    identity: u64,
    invitation: [u8; 16],
    confirmation: PairingConfirmation,
) -> u64 {
    let expected = code(
        &confirmation.peer_root_public_key,
        &confirmation.invitation_digest,
    );
    let handle = insert_confirmation(identity, invitation, confirmation).unwrap();
    confirm(handle, &expected).unwrap();
    handle
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> PairingConfirmation {
        PairingConfirmation {
            identity_generation: 4,
            peer_root_public_key: [2; 32],
            invitation_digest: [3; 32],
        }
    }

    #[test]
    fn runtime_revocation_invalidates_unconsumed_confirmation() {
        let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
        let handle = confirmed_fixture(7, [1; 16], facts());
        super::super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
        assert_eq!(
            consume(handle, 7, [1; 16], &facts()),
            Err(NativeError::AuthenticationFailed)
        );
        assert_eq!(
            consume(handle, 7, [1; 16], &facts()),
            Err(NativeError::InvalidHandle)
        );
    }

    #[test]
    fn confirmation_is_independent_single_use_and_bound() {
        let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
        let handle = insert_confirmation(7, [1; 16], facts()).unwrap();
        assert_eq!(
            confirm(handle, &[0; 16]),
            Err(NativeError::AuthenticationFailed)
        );
        assert_eq!(
            consume(handle, 7, [1; 16], &facts()),
            Err(NativeError::InvalidHandle)
        );
        let unconfirmed = insert_confirmation(7, [1; 16], facts()).unwrap();
        assert_eq!(
            consume(unconfirmed, 7, [1; 16], &facts()),
            Err(NativeError::AuthenticationFailed)
        );
        let receipt = confirmed_fixture(7, [1; 16], facts());
        assert_eq!(consume(receipt, 7, [1; 16], &facts()), Ok(()));
        assert_eq!(
            consume(receipt, 7, [1; 16], &facts()),
            Err(NativeError::InvalidHandle)
        );
        let receipt = confirmed_fixture(7, [1; 16], facts());
        assert_eq!(
            consume(receipt, 8, [1; 16], &facts()),
            Err(NativeError::AuthenticationFailed)
        );
    }

    #[test]
    fn expired_or_stale_confirmation_cannot_authorize_admission() {
        let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
        let receipt = confirmed_fixture(7, [1; 16], facts());
        registry()
            .lock()
            .unwrap()
            .get_mut(&receipt)
            .unwrap()
            .created = Instant::now() - TTL;
        assert_eq!(
            consume(receipt, 7, [1; 16], &facts()),
            Err(NativeError::AuthenticationFailed)
        );
        let receipt = confirmed_fixture(7, [1; 16], facts());
        let mut stale = facts();
        stale.identity_generation += 1;
        assert_eq!(
            consume(receipt, 7, [1; 16], &stale),
            Err(NativeError::Conflict)
        );
    }
}
