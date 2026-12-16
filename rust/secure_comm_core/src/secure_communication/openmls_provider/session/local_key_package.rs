//! Local KeyPackage provisioning precedes any peer admission or MLS session.

use super::persistence::key_package_ref_from_bytes;
use super::*;

/// Removes one-time private material inside the caller's aggregate transaction.
/// Recipient join may already have removed the bundle through OpenMLS.
pub fn discard_local_key_package<P: OpenMlsProviderTrait>(
    provider: &P,
    reference: &[u8; KEY_PACKAGE_REF_BYTES],
) -> SecureResult {
    if *reference == [0; KEY_PACKAGE_REF_BYTES] {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    provider
        .storage()
        .delete_key_package(&key_package_ref_from_bytes(reference)?)
        .map_err(|_| SecureCommunicationError::CryptoFailure)
}

pub fn publish_local_key_package<P: OpenMlsProviderTrait>(
    provider: &P,
    identity: Arc<DeviceIdentity>,
    current_slot: u64,
) -> SecureResult<(Vec<u8>, [u8; KEY_PACKAGE_REF_BYTES])> {
    let local = local_binding_for_identity(&identity, current_slot)?;
    let credential = CredentialWithKey {
        credential: BasicCredential::new(local.canonical_identity().to_vec()).into(),
        signature_key: local.leaf_signature_public_key().to_vec().into(),
    };
    let bundle = KeyPackage::builder()
        .build(
            REQUIRED_CIPHERSUITE,
            provider,
            &MlsDeviceSigner::new(identity),
            credential,
        )
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
    let reference = bundle
        .key_package()
        .hash_ref(provider.crypto())
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
    let bytes = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|_| SecureCommunicationError::NonCanonical)?;
    if bytes.is_empty() || bytes.len() > crate::secure_communication::limits::MAX_KEY_PACKAGE_BYTES
    {
        return Err(SecureCommunicationError::InvalidLength);
    }
    Ok((
        bytes,
        SessionProvider::<P>::key_package_ref_bytes(&reference)?,
    ))
}

/// Checks a persisted local publication and its private OpenMLS bundle. This
/// proves local provider readiness only and never admits a peer or a session.
pub fn verify_local_key_package<P: OpenMlsProviderTrait>(
    provider: &P,
    identity: &DeviceIdentity,
    current_slot: u64,
    bytes: &[u8],
    expected: &[u8; 32],
) -> SecureResult {
    let local = local_binding_for_identity(identity, current_slot)?;
    if bytes.is_empty() || bytes.len() > crate::secure_communication::limits::MAX_KEY_PACKAGE_BYTES
    {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let package = KeyPackageIn::tls_deserialize_exact(bytes)
        .map_err(|_| SecureCommunicationError::NonCanonical)?
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
    let reference = package
        .hash_ref(provider.crypto())
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
    let credential = BasicCredential::try_from(package.leaf_node().credential().clone())
        .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
    if package.ciphersuite() != REQUIRED_CIPHERSUITE
        || reference.as_slice() != expected
        || credential.identity() != local.canonical_identity()
        || package.leaf_node().signature_key().as_slice() != local.leaf_signature_public_key()
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    let private = provider
        .storage()
        .key_package::<_, KeyPackageBundle>(&reference)
        .map_err(|_| SecureCommunicationError::CryptoFailure)?
        .ok_or(SecureCommunicationError::AlreadyConsumed)?;
    if private
        .key_package()
        .tls_serialize_detached()
        .map_err(|_| SecureCommunicationError::NonCanonical)?
        != bytes
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    Ok(())
}

impl<P: OpenMlsProviderTrait> OpenMlsSession<P> {
    /// Attaches previously persisted local material only after peer admission.
    /// The caller must consume its publication record in the join transaction.
    pub fn adopt_local_key_package(&mut self, bytes: &[u8], expected: &[u8; 32]) -> SecureResult {
        if !self.role.is_recipient() || self.phase() != MlsSessionPhase::PendingBootstrap {
            return Err(SecureCommunicationError::Conflict);
        }
        let provider = self.orchestrator.provider_mut();
        if provider.key_package_ref.is_some() {
            return Err(SecureCommunicationError::AlreadyConsumed);
        }
        if bytes.is_empty()
            || bytes.len() > crate::secure_communication::limits::MAX_KEY_PACKAGE_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let package = KeyPackageIn::tls_deserialize_exact(bytes)
            .map_err(|_| SecureCommunicationError::NonCanonical)?
            .validate(provider.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
        let reference = package
            .hash_ref(provider.provider.crypto())
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let credential = BasicCredential::try_from(package.leaf_node().credential().clone())
            .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
        if package.ciphersuite() != REQUIRED_CIPHERSUITE
            || reference.as_slice() != expected
            || credential.identity() != provider.local.canonical_identity()
            || package.leaf_node().signature_key().as_slice()
                != provider.local.leaf_signature_public_key()
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let private = provider
            .provider
            .storage()
            .key_package::<_, KeyPackageBundle>(&reference)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?
            .ok_or(SecureCommunicationError::AlreadyConsumed)?;
        if private
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| SecureCommunicationError::NonCanonical)?
            != bytes
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        provider.key_package_ref = Some(reference);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumed_publication_drops_only_its_private_bundle() {
        let (_, _, identity) = crate::secure_communication::provision_first_device(1, 100).unwrap();
        let provider = StrictOpenMlsProvider::new();
        let identity = Arc::new(identity);
        let (_, consumed) =
            publish_local_key_package(&provider, Arc::clone(&identity), 10).unwrap();
        let (_, retained) = publish_local_key_package(&provider, identity, 10).unwrap();
        assert!(
            provider
                .storage()
                .key_package::<_, KeyPackageBundle>(&key_package_ref_from_bytes(&consumed).unwrap())
                .unwrap()
                .is_some()
        );
        discard_local_key_package(&provider, &consumed).unwrap();
        discard_local_key_package(&provider, &consumed).unwrap();
        assert!(
            provider
                .storage()
                .key_package::<_, KeyPackageBundle>(&key_package_ref_from_bytes(&consumed).unwrap())
                .unwrap()
                .is_none()
        );
        assert!(
            provider
                .storage()
                .key_package::<_, KeyPackageBundle>(&key_package_ref_from_bytes(&retained).unwrap())
                .unwrap()
                .is_some()
        );
    }
}
