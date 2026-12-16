//! Public room correlation metadata, never a replacement for offer verification.
use sha2::{Digest, Sha256};

use crate::error::{NativeError, NativeResult};

pub(super) fn derive(
    generation: &[u8; 16],
    local: &[u8; 32],
    peer: &[u8; 32],
) -> NativeResult<[u8; 32]> {
    if generation == &[0; 16] || local == &[0; 32] || peer == &[0; 32] || local == peer {
        return Err(NativeError::AuthenticationFailed);
    }
    let (first, second) = if local < peer {
        (local, peer)
    } else {
        (peer, local)
    };
    let mut hash = Sha256::new();
    hash.update(b"cvt/communication/rendezvous-session/v1\0");
    hash.update(generation);
    hash.update(first);
    hash.update(second);
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_directions_share_only_the_same_identity_pair_and_session() {
        let digest = derive(&[1; 16], &[2; 32], &[3; 32]).unwrap();
        assert_eq!(digest, derive(&[1; 16], &[3; 32], &[2; 32]).unwrap());
        assert_ne!(digest, derive(&[4; 16], &[2; 32], &[3; 32]).unwrap());
        assert_ne!(digest, derive(&[1; 16], &[4; 32], &[3; 32]).unwrap());
        assert_ne!(digest, derive(&[1; 16], &[2; 32], &[4; 32]).unwrap());
    }

    #[test]
    fn invalid_or_self_bindings_fail_closed() {
        assert!(derive(&[0; 16], &[2; 32], &[3; 32]).is_err());
        assert!(derive(&[1; 16], &[0; 32], &[3; 32]).is_err());
        assert!(derive(&[1; 16], &[2; 32], &[0; 32]).is_err());
        assert!(derive(&[1; 16], &[2; 32], &[2; 32]).is_err());
    }
}
