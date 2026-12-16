use zeroize::{Zeroize, Zeroizing};

use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{
    DOMAIN_BOOTSTRAP, DOMAIN_BOOTSTRAP_ROUTE, DOMAIN_CAPSULE_AAD, DOMAIN_CAPSULE_KEY,
    DOMAIN_DELIVERY_CHAIN, constant_time_equal, hkdf_expand, hmac_sha256, random_array,
    random_bytes, sha256, xchacha_decrypt, xchacha_encrypt,
};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{
    AEAD_TAG_BYTES, CAPSULE_INNER_HEADER_BYTES, CAPSULE_MAGIC, CAPSULE_VERSION,
    CONVERSATION_GENERATION_BYTES, KEY_PACKAGE_REF_BYTES, LATE_WINDOW, MAX_CAPSULE_BYTES,
    NONCE_BYTES, OBJECT_ID_BYTES, ROUTE_TAG_BYTES, SECRET_BYTES, bucket_for_payload, bucket_size,
};

#[cfg(test)]
use super::limits::FORWARD_WINDOW;

mod delivery_snapshot;
mod receive_window;
pub use delivery_snapshot::{
    DeliveryChainMode, DeliveryChainSnapshot, MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES, StagedDeliverySeal,
};
use receive_window::{IndexedStep, ReceiveWindow};

const INNER_HEADER_BYTES: usize = CAPSULE_INNER_HEADER_BYTES;
const INNER_FLAGS_MASK: u8 = 0;
const CHAIN_BINDING_BYTES: usize = 16;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    MlsMessage = 1,
    AttachmentChunk = 2,
    Invitation = 3,
    TransportControl = 4,
    Ack = 5,
}

impl TryFrom<u8> for ObjectKind {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::MlsMessage),
            2 => Ok(Self::AttachmentChunk),
            3 => Ok(Self::Invitation),
            4 => Ok(Self::TransportControl),
            5 => Ok(Self::Ack),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryDirection {
    LowerCertificateToHigher = 0,
    HigherCertificateToLower = 1,
}

impl DeliveryDirection {
    fn for_sender(
        sender_certificate_hash: &[u8; 32],
        recipient_certificate_hash: &[u8; 32],
    ) -> SecureResult<Self> {
        if sender_certificate_hash == &[0_u8; 32]
            || recipient_certificate_hash == &[0_u8; 32]
            || sender_certificate_hash == recipient_certificate_hash
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(if sender_certificate_hash < recipient_certificate_hash {
            Self::LowerCertificateToHigher
        } else {
            Self::HigherCertificateToLower
        })
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct DeliveryCapsule {
    route_tag: [u8; ROUTE_TAG_BYTES],
    nonce: [u8; NONCE_BYTES],
    bucket_id: u8,
    bytes: Vec<u8>,
    counter: u64,
    // Parsed capsules deliberately do not carry an object-id hint. Only a
    // capsule freshly sealed by this crate may enter an outbox transaction.
    object_id: Option<[u8; OBJECT_ID_BYTES]>,
}

impl core::fmt::Debug for DeliveryCapsule {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DeliveryCapsule")
            .field("bucket_id", &self.bucket_id)
            .field("length", &self.bytes.len())
            .field("counter", &self.counter)
            .finish()
    }
}

impl DeliveryCapsule {
    pub fn parse(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.len() > MAX_CAPSULE_BYTES || bytes.len() < ROUTE_TAG_BYTES + NONCE_BYTES + 1 {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut route_tag = [0_u8; ROUTE_TAG_BYTES];
        route_tag.copy_from_slice(&bytes[..ROUTE_TAG_BYTES]);
        if route_tag.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let nonce_start = ROUTE_TAG_BYTES;
        let mut nonce = [0_u8; NONCE_BYTES];
        nonce.copy_from_slice(&bytes[nonce_start..nonce_start + NONCE_BYTES]);
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let bucket_offset = nonce_start + NONCE_BYTES;
        let bucket_id = bytes[bucket_offset];
        let bucket = bucket_size(bucket_id).ok_or(SecureCommunicationError::UnsupportedValue)?;
        let expected = ROUTE_TAG_BYTES + NONCE_BYTES + 1 + bucket + AEAD_TAG_BYTES;
        if bytes.len() != expected {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self {
            route_tag,
            nonce,
            bucket_id,
            bytes: bytes.to_vec(),
            counter: 0,
            object_id: None,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn route_tag(&self) -> &[u8; ROUTE_TAG_BYTES] {
        &self.route_tag
    }

    pub fn nonce(&self) -> &[u8; NONCE_BYTES] {
        &self.nonce
    }

    pub fn bucket_id(&self) -> u8 {
        self.bucket_id
    }

    pub(crate) fn object_id_hint(&self) -> Option<[u8; OBJECT_ID_BYTES]> {
        self.object_id
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        sha256(&self.bytes)
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct OpenedCapsule {
    pub counter: u64,
    pub object_kind: ObjectKind,
    pub object_id: [u8; OBJECT_ID_BYTES],
    pub created_slot: u32,
    pub expires_slot: u32,
    /// Authenticated application bytes. The allocation is wiped when this
    /// value leaves scope; callers should keep the handle short-lived.
    pub payload: Zeroizing<Vec<u8>>,
}

/// Evidence produced only after a `DeliveryCapsule` has passed route lookup,
/// AEAD authentication, inner parsing and expiry checks.  Store admission
/// consumes this type instead of trusting a caller-provided payload/hash pair.
pub struct AuthenticatedCapsuleReceipt {
    opened: OpenedCapsule,
    ciphertext_hash: [u8; 32],
    binding: Option<DeliveryBinding>,
}

/// Non-secret identity of one live delivery chain. It is carried by staged
/// capabilities and authenticated receipts so values cannot be committed to
/// another chain that happens to have the same revision and generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeliveryBinding {
    chain_instance_id: [u8; CHAIN_BINDING_BYTES],
    conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
    direction: DeliveryDirection,
    mode: DeliveryChainMode,
}

impl AuthenticatedCapsuleReceipt {
    pub fn opened(&self) -> &OpenedCapsule {
        &self.opened
    }

    pub fn ciphertext_hash(&self) -> [u8; 32] {
        self.ciphertext_hash
    }

    pub(crate) fn from_verified_parts(
        opened: OpenedCapsule,
        ciphertext_hash: [u8; 32],
        binding: DeliveryBinding,
    ) -> SecureResult<Self> {
        nonzero_id(&opened.object_id)?;
        if ciphertext_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        binding.validate()?;
        Ok(Self {
            opened,
            ciphertext_hash,
            binding: Some(binding),
        })
    }

    #[allow(dead_code)]
    fn from_bootstrap_parts(
        opened: OpenedCapsule,
        ciphertext_hash: [u8; 32],
    ) -> SecureResult<Self> {
        nonzero_id(&opened.object_id)?;
        if ciphertext_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            opened,
            ciphertext_hash,
            binding: None,
        })
    }

    pub(crate) fn delivery_binding(&self) -> Option<DeliveryBinding> {
        self.binding
    }
}

impl core::fmt::Debug for AuthenticatedCapsuleReceipt {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("AuthenticatedCapsuleReceipt")
            .field("counter", &self.opened.counter)
            .field("object_kind", &self.opened.object_kind)
            .field("payload_length", &self.opened.payload.len())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for OpenedCapsule {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OpenedCapsule")
            .field("counter", &self.counter)
            .field("object_kind", &self.object_kind)
            .field("payload_length", &self.payload.len())
            .finish()
    }
}

pub struct DeliveryChain {
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
    direction: DeliveryDirection,
    mode: DeliveryChainMode,
    chain_instance_id: [u8; CHAIN_BINDING_BYTES],
    counter: u64,
    receive_window: Option<ReceiveWindow>,
    revision: u64,
}

/// A verified receive whose ratchet mutation is staged until the caller has
/// successfully committed the corresponding MLS/store transaction.
pub struct StagedDeliveryOpen {
    binding: DeliveryBinding,
    base_revision: u64,
    next_chain: DeliveryChain,
    receipt: AuthenticatedCapsuleReceipt,
}

impl StagedDeliveryOpen {
    /// Borrows the authenticated evidence without publishing the staged
    /// ratchet transition. Callers may use this for a second transactional
    /// admission (for example replay-store deduplication) before committing
    /// the chain.
    pub fn receipt(&self) -> &AuthenticatedCapsuleReceipt {
        &self.receipt
    }

    pub(crate) fn binding(&self) -> DeliveryBinding {
        self.binding
    }
}

impl core::fmt::Debug for StagedDeliveryOpen {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StagedDeliveryOpen")
            .field("base_revision", &self.base_revision)
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

impl DeliveryChain {
    /// Creates a short-lived transaction snapshot for the parent session.
    /// This is crate-visible on purpose; callers must not be able to clone a
    /// live ratchet capability and accidentally fork delivery state.
    pub(crate) fn transaction_copy(&self) -> Self {
        Self {
            secret: Zeroizing::new(*self.secret),
            conversation_generation: self.conversation_generation,
            direction: self.direction,
            mode: self.mode,
            chain_instance_id: self.chain_instance_id,
            counter: self.counter,
            receive_window: self.receive_window.clone(),
            revision: self.revision,
        }
    }

    pub fn for_sending(
        secret: [u8; SECRET_BYTES],
        conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
    ) -> SecureResult<Self> {
        let direction =
            DeliveryDirection::for_sender(&local_certificate_hash, &peer_certificate_hash)?;
        Self::new(
            secret,
            conversation_generation,
            direction,
            DeliveryChainMode::Sending,
        )
    }

    pub fn for_receiving(
        secret: [u8; SECRET_BYTES],
        conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
    ) -> SecureResult<Self> {
        let direction =
            DeliveryDirection::for_sender(&peer_certificate_hash, &local_certificate_hash)?;
        Self::new(
            secret,
            conversation_generation,
            direction,
            DeliveryChainMode::Receiving,
        )
    }

    fn new(
        secret: [u8; SECRET_BYTES],
        conversation_generation: [u8; CONVERSATION_GENERATION_BYTES],
        direction: DeliveryDirection,
        mode: DeliveryChainMode,
    ) -> SecureResult<Self> {
        if secret.iter().all(|byte| *byte == 0)
            || conversation_generation.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
            conversation_generation,
            direction,
            mode,
            chain_instance_id: random_array()?,
            counter: 0,
            receive_window: None,
            revision: 0,
        })
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub(crate) fn binding(&self) -> DeliveryBinding {
        DeliveryBinding {
            chain_instance_id: self.chain_instance_id,
            conversation_generation: self.conversation_generation,
            direction: self.direction,
            mode: self.mode,
        }
    }

    /// Authenticates and parses a capsule on a private snapshot. No live
    /// ratchet state changes until [Self::commit_open] succeeds.
    pub fn stage_open(&self, capsule: &DeliveryCapsule) -> SecureResult<StagedDeliveryOpen> {
        let mut next_chain = self.transaction_copy();
        let receipt = next_chain.open_authenticated(capsule)?;
        Ok(StagedDeliveryOpen {
            binding: next_chain.binding(),
            base_revision: self.revision,
            next_chain,
            receipt,
        })
    }

    pub fn stage_open_at(
        &self,
        capsule: &DeliveryCapsule,
        current_slot: u32,
    ) -> SecureResult<StagedDeliveryOpen> {
        let mut next_chain = self.transaction_copy();
        let receipt = next_chain.open_authenticated_at(capsule, current_slot)?;
        Ok(StagedDeliveryOpen {
            binding: next_chain.binding(),
            base_revision: self.revision,
            next_chain,
            receipt,
        })
    }

    /// Publishes a staged receive only if the live chain has not changed since
    /// staging. Consuming the staged value prevents a second commit of the
    /// same ratchet transition.
    pub fn commit_open(
        &mut self,
        staged: StagedDeliveryOpen,
    ) -> SecureResult<AuthenticatedCapsuleReceipt> {
        if staged.base_revision != self.revision
            || staged.binding() != self.binding()
            || staged.next_chain.binding() != self.binding()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let StagedDeliveryOpen {
            next_chain,
            receipt,
            ..
        } = staged;
        self.secret = next_chain.secret;
        self.conversation_generation = next_chain.conversation_generation;
        self.direction = next_chain.direction;
        self.mode = next_chain.mode;
        self.counter = next_chain.counter;
        self.receive_window = next_chain.receive_window;
        self.revision = next_chain.revision;
        Ok(receipt)
    }

    pub fn route_tag_for_counter(&mut self, counter: u64) -> SecureResult<[u8; ROUTE_TAG_BYTES]> {
        if self.mode != DeliveryChainMode::Receiving {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.ensure_receive_window()?;
        self.receive_window
            .as_ref()
            .and_then(|window| window.by_counter.get(&counter))
            .map(|step| step.route_tag)
            .ok_or(SecureCommunicationError::OutOfWindow)
    }

    pub fn seal(
        &mut self,
        object_kind: ObjectKind,
        object_id: [u8; OBJECT_ID_BYTES],
        created_slot: u64,
        expires_slot: u64,
        payload: &[u8],
    ) -> SecureResult<DeliveryCapsule> {
        if self.mode != DeliveryChainMode::Sending {
            return Err(SecureCommunicationError::InvalidState);
        }
        validate_seal_parameters(&object_id, created_slot, expires_slot)?;
        if self.counter == u64::MAX {
            return Err(SecureCommunicationError::InvalidState);
        }
        // A successful seal is a visible ratchet mutation. Reserve the
        // revision before doing any work so an overflow cannot leave a
        // partially advanced sender state.
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        let bucket_id =
            bucket_for_payload(payload.len()).ok_or(SecureCommunicationError::CapacityExceeded)?;
        let keys = derive_step(
            &self.secret,
            &self.conversation_generation,
            self.direction,
            self.counter,
        )?;
        let route = route_tag(&keys.tag_key);
        let capsule = seal_with_route(
            &route,
            &keys.capsule_material,
            bucket_id,
            object_kind,
            object_id,
            created_slot,
            expires_slot,
            payload,
            self.counter,
        )?;
        self.secret = keys.next_secret;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        self.receive_window = None;
        self.revision = next_revision;
        Ok(capsule)
    }

    pub(crate) fn open(&mut self, capsule: &DeliveryCapsule) -> SecureResult<OpenedCapsule> {
        self.open_with_expiry(capsule, None)
    }

    /// Opens a capsule and returns authenticated evidence suitable for store
    /// admission. The digest covers the exact wire bytes, including route,
    /// nonce, bucket and AEAD ciphertext.
    pub(crate) fn open_authenticated(
        &mut self,
        capsule: &DeliveryCapsule,
    ) -> SecureResult<AuthenticatedCapsuleReceipt> {
        let opened = self.open(capsule)?;
        AuthenticatedCapsuleReceipt::from_verified_parts(
            opened,
            sha256(capsule.bytes()),
            self.binding(),
        )
    }

    pub(crate) fn open_at(
        &mut self,
        capsule: &DeliveryCapsule,
        current_slot: u32,
    ) -> SecureResult<OpenedCapsule> {
        self.open_with_expiry(capsule, Some(current_slot))
    }

    pub(crate) fn open_authenticated_at(
        &mut self,
        capsule: &DeliveryCapsule,
        current_slot: u32,
    ) -> SecureResult<AuthenticatedCapsuleReceipt> {
        let opened = self.open_at(capsule, current_slot)?;
        AuthenticatedCapsuleReceipt::from_verified_parts(
            opened,
            sha256(capsule.bytes()),
            self.binding(),
        )
    }

    fn open_with_expiry(
        &mut self,
        capsule: &DeliveryCapsule,
        current_slot: Option<u32>,
    ) -> SecureResult<OpenedCapsule> {
        if self.mode != DeliveryChainMode::Receiving {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.ensure_receive_window()?;
        let (candidate_counter, candidate_step) = self
            .receive_window
            .as_ref()
            .and_then(|window| window.step_for_route(&capsule.route_tag))
            .map(|(counter, step)| (counter, step.clone()))
            .ok_or(SecureCommunicationError::OutOfWindow)?;
        let plaintext = decrypt_capsule(capsule, &candidate_step.capsule_material)?;
        let opened = parse_inner(&plaintext, candidate_counter)?;
        validate_expiry(&opened, current_slot)?;
        if candidate_counter < self.counter {
            let next_revision = self
                .revision
                .checked_add(1)
                .ok_or(SecureCommunicationError::InvalidState)?;
            self.receive_window
                .as_mut()
                .ok_or(SecureCommunicationError::InvalidState)?
                .remove(candidate_counter)?;
            self.revision = next_revision;
        } else {
            self.advance_receive_window(candidate_counter, &candidate_step)?;
        }
        Ok(opened)
    }

    fn ensure_receive_window(&mut self) -> SecureResult {
        if self.receive_window.is_none() {
            // The precomputed index is a deterministic cache, not a ratchet
            // transition.  Do not advance the CAS revision here: an unknown,
            // unauthenticated or expired capsule may populate this cache, but
            // it must not invalidate a staged authenticated receive.
            self.receive_window = Some(ReceiveWindow::build_forward(
                &self.secret,
                &self.conversation_generation,
                self.direction,
                self.counter,
            )?);
        }
        Ok(())
    }

    fn advance_receive_window(
        &mut self,
        candidate_counter: u64,
        candidate_step: &IndexedStep,
    ) -> SecureResult {
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        let next_counter = candidate_counter
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        let late_floor = next_counter.saturating_sub(LATE_WINDOW);
        let late_steps: Vec<(u64, IndexedStep)> = self
            .receive_window
            .as_ref()
            .ok_or(SecureCommunicationError::InvalidState)?
            .by_counter
            .range(late_floor..candidate_counter)
            .map(|(counter, step)| {
                (
                    *counter,
                    IndexedStep {
                        route_tag: step.route_tag,
                        capsule_material: step.capsule_material.clone(),
                        next_secret: None,
                    },
                )
            })
            .collect();
        let next_secret = candidate_step
            .next_secret
            .as_ref()
            .ok_or(SecureCommunicationError::InvalidState)?;
        let mut next_window = ReceiveWindow::build_forward(
            next_secret,
            &self.conversation_generation,
            self.direction,
            next_counter,
        )?;
        for (counter, step) in late_steps {
            next_window.insert(counter, step)?;
        }
        self.secret = next_secret.clone();
        self.counter = next_counter;
        self.receive_window = Some(next_window);
        self.revision = next_revision;
        Ok(())
    }

    #[cfg(test)]
    fn indexed_route_count(&self) -> usize {
        self.receive_window
            .as_ref()
            .map_or(0, |window| window.route_to_counter.len())
    }
}

fn validate_expiry(opened: &OpenedCapsule, current_slot: Option<u32>) -> SecureResult {
    if let Some(current_slot) = current_slot
        && (current_slot < opened.created_slot
            || (opened.expires_slot != 0 && current_slot >= opened.expires_slot))
    {
        return Err(SecureCommunicationError::Expired);
    }
    Ok(())
}

pub struct BootstrapMaterial {
    pub route_tag: [u8; ROUTE_TAG_BYTES],
    capsule_material: Zeroizing<[u8; SECRET_BYTES]>,
    // Keep the derivation context with the capability. The store receives
    // identifiers separately for its one-time indexes, so it must reject
    // material mixed with another invitation's state transition.
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
}

// Bootstrap open/receipt methods are retained for the post-pairing adapter;
// the current FFI exposes only structural inspection, so these remain unused
// until the native receive transaction is wired.
#[allow(dead_code)]
impl BootstrapMaterial {
    pub fn derive(
        bootstrap_secret: &[u8; SECRET_BYTES],
        invitation_id: &[u8; 16],
        key_package_ref: &[u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<Self> {
        if bootstrap_secret.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        nonzero_id(invitation_id)?;
        nonzero_id(key_package_ref)?;
        let mut salt = Vec::with_capacity(16 + KEY_PACKAGE_REF_BYTES);
        salt.extend_from_slice(invitation_id);
        salt.extend_from_slice(key_package_ref);
        let expanded = hkdf_expand(&salt, bootstrap_secret, DOMAIN_BOOTSTRAP, 64)?;
        let mut tag_key = Zeroizing::new([0_u8; SECRET_BYTES]);
        let mut capsule_material = Zeroizing::new([0_u8; SECRET_BYTES]);
        tag_key.copy_from_slice(&expanded[..SECRET_BYTES]);
        capsule_material.copy_from_slice(&expanded[SECRET_BYTES..]);
        let mut route_input =
            Vec::with_capacity(DOMAIN_BOOTSTRAP_ROUTE.len() + 16 + KEY_PACKAGE_REF_BYTES);
        route_input.extend_from_slice(DOMAIN_BOOTSTRAP_ROUTE);
        route_input.extend_from_slice(invitation_id);
        route_input.extend_from_slice(key_package_ref);
        let digest = hmac_sha256(&tag_key[..], &route_input)?;
        let mut route = [0_u8; ROUTE_TAG_BYTES];
        route.copy_from_slice(&digest[..ROUTE_TAG_BYTES]);
        Ok(Self {
            route_tag: route,
            capsule_material,
            invitation_id: *invitation_id,
            key_package_ref: *key_package_ref,
        })
    }

    /// Verifies that this capability was derived for the exact identifiers
    /// whose one-time consumption the store is about to commit.
    pub(crate) fn ensure_binding(
        &self,
        invitation_id: &[u8; 16],
        key_package_ref: &[u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult {
        if !constant_time_equal(&self.invitation_id, invitation_id)
            || !constant_time_equal(&self.key_package_ref, key_package_ref)
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }

    pub(crate) fn seal(
        self,
        object_kind: ObjectKind,
        object_id: [u8; OBJECT_ID_BYTES],
        created_slot: u64,
        expires_slot: u64,
        payload: &[u8],
    ) -> SecureResult<DeliveryCapsule> {
        validate_seal_parameters(&object_id, created_slot, expires_slot)?;
        let bucket_id =
            bucket_for_payload(payload.len()).ok_or(SecureCommunicationError::CapacityExceeded)?;
        seal_with_route(
            &self.route_tag,
            &self.capsule_material,
            bucket_id,
            object_kind,
            object_id,
            created_slot,
            expires_slot,
            payload,
            0,
        )
    }

    pub(crate) fn open(&self, capsule: &DeliveryCapsule) -> SecureResult<OpenedCapsule> {
        if !constant_time_equal(&self.route_tag, &capsule.route_tag) {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let plaintext = decrypt_capsule(capsule, &self.capsule_material)?;
        parse_inner(&plaintext, 0)
    }

    pub(crate) fn open_authenticated(
        &self,
        capsule: &DeliveryCapsule,
    ) -> SecureResult<AuthenticatedCapsuleReceipt> {
        let opened = self.open(capsule)?;
        AuthenticatedCapsuleReceipt::from_bootstrap_parts(opened, sha256(capsule.bytes()))
    }

    pub(crate) fn open_at(
        &self,
        capsule: &DeliveryCapsule,
        current_slot: u32,
    ) -> SecureResult<OpenedCapsule> {
        let opened = self.open(capsule)?;
        if current_slot < opened.created_slot
            || (opened.expires_slot != 0 && current_slot >= opened.expires_slot)
        {
            return Err(SecureCommunicationError::Expired);
        }
        Ok(opened)
    }

    pub(crate) fn open_authenticated_at(
        &self,
        capsule: &DeliveryCapsule,
        current_slot: u32,
    ) -> SecureResult<AuthenticatedCapsuleReceipt> {
        let opened = self.open_at(capsule, current_slot)?;
        AuthenticatedCapsuleReceipt::from_bootstrap_parts(opened, sha256(capsule.bytes()))
    }
}

struct StepKeys {
    tag_key: Zeroizing<[u8; SECRET_BYTES]>,
    capsule_material: Zeroizing<[u8; SECRET_BYTES]>,
    next_secret: Zeroizing<[u8; SECRET_BYTES]>,
}

fn derive_step(
    secret: &[u8; SECRET_BYTES],
    conversation_generation: &[u8; CONVERSATION_GENERATION_BYTES],
    direction: DeliveryDirection,
    counter: u64,
) -> SecureResult<StepKeys> {
    let mut info = Vec::with_capacity(DOMAIN_DELIVERY_CHAIN.len() + 9);
    info.extend_from_slice(DOMAIN_DELIVERY_CHAIN);
    info.push(direction as u8);
    info.extend_from_slice(&counter.to_be_bytes());
    let expanded = hkdf_expand(conversation_generation, secret, &info, 96)?;
    let mut tag_key = Zeroizing::new([0_u8; SECRET_BYTES]);
    let mut capsule_material = Zeroizing::new([0_u8; SECRET_BYTES]);
    let mut next_secret = Zeroizing::new([0_u8; SECRET_BYTES]);
    tag_key.copy_from_slice(&expanded[..SECRET_BYTES]);
    capsule_material.copy_from_slice(&expanded[SECRET_BYTES..2 * SECRET_BYTES]);
    next_secret.copy_from_slice(&expanded[2 * SECRET_BYTES..]);
    Ok(StepKeys {
        tag_key,
        capsule_material,
        next_secret,
    })
}

fn route_tag(tag_key: &[u8; SECRET_BYTES]) -> [u8; ROUTE_TAG_BYTES] {
    let digest = hmac_sha256(tag_key, b"route").expect("fixed-size HMAC key is valid");
    let mut route = [0_u8; ROUTE_TAG_BYTES];
    route.copy_from_slice(&digest[..ROUTE_TAG_BYTES]);
    route
}

#[allow(clippy::too_many_arguments)]
fn seal_with_route(
    route: &[u8; ROUTE_TAG_BYTES],
    capsule_material: &[u8; SECRET_BYTES],
    bucket_id: u8,
    object_kind: ObjectKind,
    object_id: [u8; OBJECT_ID_BYTES],
    created_slot: u64,
    expires_slot: u64,
    payload: &[u8],
    counter: u64,
) -> SecureResult<DeliveryCapsule> {
    nonzero_id(&object_id)?;
    if created_slot > u32::MAX as u64
        || expires_slot > u32::MAX as u64
        || (expires_slot != 0 && expires_slot <= created_slot)
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    let bucket = bucket_size(bucket_id).ok_or(SecureCommunicationError::UnsupportedValue)?;
    if payload.len() > bucket.saturating_sub(INNER_HEADER_BYTES) {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let nonce = random_array::<NONCE_BYTES>()?;
    seal_with_nonce(
        route,
        &nonce,
        capsule_material,
        bucket_id,
        object_kind,
        object_id,
        created_slot,
        expires_slot,
        payload,
        counter,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_with_nonce(
    route: &[u8; ROUTE_TAG_BYTES],
    nonce: &[u8; NONCE_BYTES],
    capsule_material: &[u8; SECRET_BYTES],
    bucket_id: u8,
    object_kind: ObjectKind,
    object_id: [u8; OBJECT_ID_BYTES],
    created_slot: u64,
    expires_slot: u64,
    payload: &[u8],
    counter: u64,
) -> SecureResult<DeliveryCapsule> {
    let (created_slot, expires_slot) =
        validate_seal_parameters(&object_id, created_slot, expires_slot)?;
    let mut key_info = Vec::with_capacity(DOMAIN_CAPSULE_KEY.len() + NONCE_BYTES);
    key_info.extend_from_slice(DOMAIN_CAPSULE_KEY);
    key_info.extend_from_slice(nonce);
    let expanded = hkdf_expand(route, capsule_material, &key_info, SECRET_BYTES)?;
    let mut capsule_key = [0_u8; SECRET_BYTES];
    capsule_key.copy_from_slice(&expanded);
    let bucket = bucket_size(bucket_id).ok_or(SecureCommunicationError::UnsupportedValue)?;
    let mut inner = Zeroizing::new(vec![0_u8; bucket]);
    let mut header = Writer::new(INNER_HEADER_BYTES);
    header.put_fixed(&CAPSULE_MAGIC)?;
    header.put_u16(CAPSULE_VERSION)?;
    header.put_u8(object_kind as u8)?;
    header.put_u8(INNER_FLAGS_MASK)?;
    header.put_fixed(&object_id)?;
    header.put_u32(created_slot)?;
    header.put_u32(expires_slot)?;
    header.put_u32(payload.len() as u32)?;
    let header = header.finish();
    inner[..INNER_HEADER_BYTES].copy_from_slice(&header);
    inner[INNER_HEADER_BYTES..INNER_HEADER_BYTES + payload.len()].copy_from_slice(payload);
    if inner.len() > INNER_HEADER_BYTES + payload.len() {
        let padding = random_bytes(inner.len() - INNER_HEADER_BYTES - payload.len())?;
        inner[INNER_HEADER_BYTES + payload.len()..].copy_from_slice(&padding);
    }
    let total_len = ROUTE_TAG_BYTES + NONCE_BYTES + 1 + bucket + AEAD_TAG_BYTES;
    let aad = capsule_aad(route, nonce, bucket_id, total_len)?;
    let sealed = xchacha_encrypt(&capsule_key, nonce, &aad, &inner)?;
    inner.zeroize();
    capsule_key.zeroize();
    let mut bytes = Vec::with_capacity(total_len);
    bytes.extend_from_slice(route);
    bytes.extend_from_slice(nonce);
    bytes.push(bucket_id);
    bytes.extend_from_slice(&sealed);
    Ok(DeliveryCapsule {
        route_tag: *route,
        nonce: *nonce,
        bucket_id,
        bytes,
        counter,
        object_id: Some(object_id),
    })
}

fn validate_seal_parameters(
    object_id: &[u8; OBJECT_ID_BYTES],
    created_slot: u64,
    expires_slot: u64,
) -> SecureResult<(u32, u32)> {
    nonzero_id(object_id)?;
    let created_slot =
        u32::try_from(created_slot).map_err(|_| SecureCommunicationError::InvalidLength)?;
    let expires_slot =
        u32::try_from(expires_slot).map_err(|_| SecureCommunicationError::InvalidLength)?;
    if expires_slot != 0 && expires_slot <= created_slot {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok((created_slot, expires_slot))
}

fn decrypt_capsule(
    capsule: &DeliveryCapsule,
    capsule_material: &[u8; SECRET_BYTES],
) -> SecureResult<Zeroizing<Vec<u8>>> {
    let mut key_info = Vec::with_capacity(DOMAIN_CAPSULE_KEY.len() + NONCE_BYTES);
    key_info.extend_from_slice(DOMAIN_CAPSULE_KEY);
    key_info.extend_from_slice(&capsule.nonce);
    let expanded = hkdf_expand(
        &capsule.route_tag,
        capsule_material,
        &key_info,
        SECRET_BYTES,
    )?;
    let mut key = [0_u8; SECRET_BYTES];
    key.copy_from_slice(&expanded);
    let total_len = capsule.bytes.len();
    let aad = capsule_aad(
        &capsule.route_tag,
        &capsule.nonce,
        capsule.bucket_id,
        total_len,
    )?;
    let ciphertext_start = ROUTE_TAG_BYTES + NONCE_BYTES + 1;
    let plaintext = xchacha_decrypt(
        &key,
        &capsule.nonce,
        &aad,
        &capsule.bytes[ciphertext_start..],
    );
    key.zeroize();
    plaintext
}

fn capsule_aad(
    route: &[u8; ROUTE_TAG_BYTES],
    nonce: &[u8; NONCE_BYTES],
    bucket_id: u8,
    total_len: usize,
) -> SecureResult<Vec<u8>> {
    let total_len =
        u32::try_from(total_len).map_err(|_| SecureCommunicationError::InvalidLength)?;
    let mut aad = Vec::with_capacity(DOMAIN_CAPSULE_AAD.len() + ROUTE_TAG_BYTES + NONCE_BYTES + 5);
    aad.extend_from_slice(DOMAIN_CAPSULE_AAD);
    aad.extend_from_slice(route);
    aad.extend_from_slice(nonce);
    aad.push(bucket_id);
    aad.extend_from_slice(&total_len.to_be_bytes());
    Ok(aad)
}

fn parse_inner(plaintext: &[u8], counter: u64) -> SecureResult<OpenedCapsule> {
    if plaintext.len() < INNER_HEADER_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut reader = Reader::new(plaintext);
    let magic = reader.fixed::<8>()?;
    if magic != CAPSULE_MAGIC {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    if reader.u16()? != CAPSULE_VERSION {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    let object_kind = ObjectKind::try_from(reader.u8()?)?;
    if reader.u8()? != INNER_FLAGS_MASK {
        return Err(SecureCommunicationError::NonCanonical);
    }
    let object_id = reader.fixed::<OBJECT_ID_BYTES>()?;
    nonzero_id(&object_id)?;
    let created_slot = reader.u32()?;
    let expires_slot = reader.u32()?;
    let inner_length = reader.u32()? as usize;
    if expires_slot != 0 && expires_slot <= created_slot {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    if inner_length > reader.remaining() {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let start = INNER_HEADER_BYTES;
    let end = start
        .checked_add(inner_length)
        .ok_or(SecureCommunicationError::InvalidLength)?;
    if end > plaintext.len() {
        return Err(SecureCommunicationError::InvalidLength);
    }
    // Copy only the authenticated payload; random padding remains opaque.
    let payload = Zeroizing::new(plaintext[start..end].to_vec());
    Ok(OpenedCapsule {
        counter,
        object_kind,
        object_id,
        created_slot,
        expires_slot,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn delivery_step_v1_matches_the_frozen_known_answer() {
        let keys = derive_step(
            &[0x11; SECRET_BYTES],
            &[0x22; CONVERSATION_GENERATION_BYTES],
            DeliveryDirection::HigherCertificateToLower,
            7,
        )
        .unwrap();
        assert_eq!(
            route_tag(&keys.tag_key),
            hex!("c05bfccd3a0d823b9b7b003d5ebf1bff")
        );
        assert_eq!(
            &keys.capsule_material[..],
            &hex!("cd08f1ea0b3abb6887939183b10ecb77bb47901ebb3722127d253af1a774f6ee")
        );
        assert_eq!(
            &keys.next_secret[..],
            &hex!("5a8ece07ec1538c82b205db3322cd84f2ecb07750d98fcfee5f10ad126ac8068")
        );
    }

    #[test]
    fn delivery_chain_round_trip_preserves_exact_retry_bytes() {
        let secret = [0x11; 32];
        let mut sender =
            DeliveryChain::for_sending(secret, [0x22; 16], [0x10; 32], [0x20; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving(secret, [0x22; 16], [0x20; 32], [0x10; 32]).unwrap();
        let capsule = sender
            .seal(
                ObjectKind::MlsMessage,
                [0x33; 16],
                4,
                5,
                b"opaque mls bytes",
            )
            .unwrap();
        let retry = DeliveryCapsule::parse(capsule.bytes()).unwrap();
        assert_eq!(retry.bytes(), capsule.bytes());
        let opened = receiver.open(&retry).unwrap();
        assert_eq!(opened.payload.as_slice(), b"opaque mls bytes");
        assert_eq!(opened.counter, 0);
        assert_eq!(receiver.counter(), 1);
    }

    #[test]
    fn staged_open_does_not_mutate_live_chain_until_commit() {
        let secret = [0x15; 32];
        let mut sender =
            DeliveryChain::for_sending(secret, [0x25; 16], [0x10; 32], [0x20; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving(secret, [0x25; 16], [0x20; 32], [0x10; 32]).unwrap();
        let capsule = sender
            .seal(ObjectKind::MlsMessage, [0x35; 16], 1, 2, b"staged")
            .unwrap();
        let parsed = DeliveryCapsule::parse(capsule.bytes()).unwrap();

        assert_eq!(receiver.counter(), 0);
        assert_eq!(receiver.indexed_route_count(), 0);
        let staged = receiver.stage_open(&parsed).unwrap();
        assert_eq!(staged.receipt.opened().counter, 0);
        assert_eq!(receiver.counter(), 0);
        assert_eq!(receiver.indexed_route_count(), 0);

        let receipt = receiver.commit_open(staged).unwrap();
        assert_eq!(receipt.opened().payload.as_slice(), b"staged");
        assert_eq!(receiver.counter(), 1);
        assert!(receiver.indexed_route_count() > 0);
    }

    #[test]
    fn stale_staged_open_is_rejected_after_live_ratchet_change() {
        let secret = [0x16; 32];
        let mut sender =
            DeliveryChain::for_sending(secret, [0x26; 16], [0x10; 32], [0x20; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving(secret, [0x26; 16], [0x20; 32], [0x10; 32]).unwrap();
        let first = sender
            .seal(ObjectKind::MlsMessage, [0x36; 16], 1, 2, b"first")
            .unwrap();
        let second = sender
            .seal(ObjectKind::MlsMessage, [0x37; 16], 1, 2, b"second")
            .unwrap();
        let first = DeliveryCapsule::parse(first.bytes()).unwrap();
        let second = DeliveryCapsule::parse(second.bytes()).unwrap();

        let staged = receiver.stage_open(&first).unwrap();
        receiver.open(&second).unwrap();
        assert!(matches!(
            receiver.commit_open(staged),
            Err(SecureCommunicationError::Conflict)
        ));
        assert_eq!(receiver.counter(), 2);
    }

    #[test]
    fn staged_open_cannot_cross_commit_between_same_revision_chains() {
        let secret = [0x19; 32];
        let generation = [0x29; 16];
        let mut sender =
            DeliveryChain::for_sending(secret, generation, [0x10; 32], [0x20; 32]).unwrap();
        let mut first_receiver =
            DeliveryChain::for_receiving(secret, generation, [0x20; 32], [0x10; 32]).unwrap();
        let mut second_receiver =
            DeliveryChain::for_receiving(secret, generation, [0x20; 32], [0x10; 32]).unwrap();
        let capsule = sender
            .seal(ObjectKind::MlsMessage, [0x39; 16], 1, 2, b"binding")
            .unwrap();
        let parsed = DeliveryCapsule::parse(capsule.bytes()).unwrap();
        let staged = first_receiver.stage_open(&parsed).unwrap();

        assert!(matches!(
            second_receiver.commit_open(staged),
            Err(SecureCommunicationError::Conflict)
        ));
        assert_eq!(first_receiver.counter(), 0);
        assert_eq!(second_receiver.counter(), 0);

        let staged_again = first_receiver.stage_open(&parsed).unwrap();
        let receipt = first_receiver.commit_open(staged_again).unwrap();
        assert_eq!(receipt.opened().payload.as_slice(), b"binding");
        assert_eq!(first_receiver.counter(), 1);
    }

    #[test]
    fn successful_seal_and_late_key_retirement_advance_revision() {
        let secret = [0x17; 32];
        let mut sender =
            DeliveryChain::for_sending(secret, [0x27; 16], [0x10; 32], [0x20; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving(secret, [0x27; 16], [0x20; 32], [0x10; 32]).unwrap();
        assert_eq!(sender.revision, 0);
        let first = sender
            .seal(ObjectKind::Ack, [0x47; 16], 1, 2, b"one")
            .unwrap();
        assert_eq!(sender.revision, 1);
        let second = sender
            .seal(ObjectKind::Ack, [0x48; 16], 1, 2, b"two")
            .unwrap();
        assert_eq!(sender.revision, 2);

        receiver
            .open(&DeliveryCapsule::parse(second.bytes()).unwrap())
            .unwrap();
        let before_late = receiver.revision;
        receiver
            .open(&DeliveryCapsule::parse(first.bytes()).unwrap())
            .unwrap();
        assert_eq!(receiver.revision, before_late + 1);
    }

    #[test]
    fn both_endpoints_derive_the_same_canonical_direction() {
        let sender = DeliveryChain::for_sending([1; 32], [2; 16], [3; 32], [4; 32]).unwrap();
        let receiver = DeliveryChain::for_receiving([1; 32], [2; 16], [4; 32], [3; 32]).unwrap();
        assert_eq!(
            sender.direction,
            DeliveryDirection::LowerCertificateToHigher
        );
        assert_eq!(sender.direction, receiver.direction);

        assert!(matches!(
            DeliveryChain::for_sending([1; 32], [2; 16], [3; 32], [3; 32]),
            Err(SecureCommunicationError::InvalidParameter)
        ));
        assert!(matches!(
            DeliveryChain::for_receiving([1; 32], [2; 16], [0; 32], [3; 32]),
            Err(SecureCommunicationError::InvalidParameter)
        ));
    }

    #[test]
    fn tampering_does_not_advance_receiver_state() {
        let mut sender = DeliveryChain::for_sending([1; 32], [2; 16], [3; 32], [4; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([1; 32], [2; 16], [4; 32], [3; 32]).unwrap();
        let capsule = sender.seal(ObjectKind::Ack, [3; 16], 1, 2, b"ack").unwrap();
        let mut bytes = capsule.bytes().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = DeliveryCapsule::parse(&bytes).unwrap();
        assert_eq!(
            receiver.open(&tampered),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
        assert_eq!(receiver.counter(), 0);
        assert_eq!(receiver.revision, 0);
    }

    #[test]
    fn expired_capsules_do_not_consume_chain_state() {
        let mut sender =
            DeliveryChain::for_sending([12; 32], [13; 16], [14; 32], [15; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([12; 32], [13; 16], [15; 32], [14; 32]).unwrap();
        let capsule = sender
            .seal(ObjectKind::Ack, [14; 16], 1, 5, b"ack")
            .unwrap();
        let parsed = DeliveryCapsule::parse(capsule.bytes()).unwrap();
        assert_eq!(
            receiver.open_at(&parsed, 5),
            Err(SecureCommunicationError::Expired)
        );
        assert_eq!(receiver.counter(), 0);
        assert_eq!(receiver.revision, 0);
        assert_eq!(
            receiver.open_at(&parsed, 0),
            Err(SecureCommunicationError::Expired)
        );
        assert_eq!(receiver.counter(), 0);
        assert_eq!(receiver.revision, 0);
        assert_eq!(
            receiver.open_at(&parsed, 4).unwrap().payload.as_slice(),
            b"ack"
        );
        assert_eq!(receiver.revision, 1);
    }

    #[test]
    fn forward_window_is_bounded_and_skips_only_authenticated_steps() {
        let mut sender = DeliveryChain::for_sending([4; 32], [5; 16], [6; 32], [7; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([4; 32], [5; 16], [7; 32], [6; 32]).unwrap();
        let first = sender.seal(ObjectKind::Ack, [6; 16], 1, 2, b"one").unwrap();
        let _ = receiver
            .open(&DeliveryCapsule::parse(first.bytes()).unwrap())
            .unwrap();
        for index in 0..3 {
            let _ = sender
                .seal(ObjectKind::Ack, [10 + index; 16], 1, 2, b"skip")
                .unwrap();
        }
        let target = sender
            .seal(ObjectKind::Ack, [20; 16], 1, 2, b"target")
            .unwrap();
        let opened = receiver
            .open(&DeliveryCapsule::parse(target.bytes()).unwrap())
            .unwrap();
        assert_eq!(opened.payload.as_slice(), b"target");
        assert_eq!(opened.counter, 4);
    }

    #[test]
    fn skipped_keys_accept_late_delivery_once() {
        let mut sender =
            DeliveryChain::for_sending([41; 32], [42; 16], [43; 32], [44; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([41; 32], [42; 16], [44; 32], [43; 32]).unwrap();
        let capsules: Vec<DeliveryCapsule> = (0_u8..6)
            .map(|index| {
                sender
                    .seal(ObjectKind::Ack, [index + 1; 16], 1, 0, &[index])
                    .unwrap()
            })
            .collect();
        assert_eq!(receiver.open(&capsules[5]).unwrap().counter, 5);
        assert_eq!(receiver.counter(), 6);
        assert_eq!(receiver.open(&capsules[2]).unwrap().payload.as_slice(), [2]);
        assert_eq!(receiver.open(&capsules[0]).unwrap().payload.as_slice(), [0]);
        assert_eq!(
            receiver.open(&capsules[2]),
            Err(SecureCommunicationError::OutOfWindow)
        );
    }

    #[test]
    fn late_window_prunes_old_skipped_keys() {
        let mut sender =
            DeliveryChain::for_sending([51; 32], [52; 16], [53; 32], [54; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([51; 32], [52; 16], [54; 32], [53; 32]).unwrap();
        let count = LATE_WINDOW as usize + 2;
        let capsules: Vec<DeliveryCapsule> = (0..count)
            .map(|index| {
                sender
                    .seal(
                        ObjectKind::Ack,
                        [(index + 1) as u8; 16],
                        1,
                        0,
                        &[index as u8],
                    )
                    .unwrap()
            })
            .collect();
        receiver.open(capsules.last().unwrap()).unwrap();
        assert_eq!(
            receiver.open(&capsules[0]),
            Err(SecureCommunicationError::OutOfWindow)
        );
        assert_eq!(receiver.open(&capsules[2]).unwrap().counter, 2);
    }

    #[test]
    fn unknown_route_tags_use_the_bounded_precomputed_index() {
        let mut receiver =
            DeliveryChain::for_receiving([61; 32], [62; 16], [64; 32], [63; 32]).unwrap();
        let mut unrelated =
            DeliveryChain::for_sending([63; 32], [62; 16], [63; 32], [64; 32]).unwrap();
        let capsule = unrelated
            .seal(ObjectKind::Ack, [64; 16], 1, 0, b"unknown")
            .unwrap();
        assert_eq!(receiver.indexed_route_count(), 0);
        assert_eq!(
            receiver.open(&capsule),
            Err(SecureCommunicationError::OutOfWindow)
        );
        assert_eq!(receiver.counter(), 0);
        assert_eq!(receiver.indexed_route_count(), FORWARD_WINDOW as usize + 1);
        assert_eq!(receiver.revision, 0);
    }

    #[test]
    fn rejected_capsule_does_not_invalidate_a_staged_receive() {
        let mut sender =
            DeliveryChain::for_sending([62; 32], [63; 16], [64; 32], [65; 32]).unwrap();
        let mut receiver =
            DeliveryChain::for_receiving([62; 32], [63; 16], [65; 32], [64; 32]).unwrap();
        let valid = sender
            .seal(ObjectKind::Ack, [66; 16], 1, 0, b"valid")
            .unwrap();
        let unknown = DeliveryChain::for_sending([67; 32], [63; 16], [64; 32], [65; 32])
            .unwrap()
            .seal(ObjectKind::Ack, [68; 16], 1, 0, b"unknown")
            .unwrap();
        let staged = receiver
            .stage_open(&DeliveryCapsule::parse(valid.bytes()).unwrap())
            .unwrap();
        assert_eq!(
            receiver.open(&unknown),
            Err(SecureCommunicationError::OutOfWindow)
        );
        let receipt = receiver.commit_open(staged).unwrap();
        assert_eq!(receipt.opened().payload.as_slice(), b"valid");
        assert_eq!(receiver.counter(), 1);
    }

    #[test]
    fn bootstrap_material_is_bound_to_both_identifiers() {
        let secret = [7; 32];
        let first = BootstrapMaterial::derive(&secret, &[8; 16], &[9; 32]).unwrap();
        let second = BootstrapMaterial::derive(&secret, &[8; 16], &[10; 32]).unwrap();
        assert_ne!(first.route_tag, second.route_tag);
    }

    #[test]
    fn bootstrap_capsule_round_trips_without_a_delivery_counter() {
        let sealer = BootstrapMaterial::derive(&[31; 32], &[32; 16], &[33; 32]).unwrap();
        let opener = BootstrapMaterial::derive(&[31; 32], &[32; 16], &[33; 32]).unwrap();
        let capsule = sealer
            .seal(ObjectKind::Invitation, [34; 16], 1, 20, b"welcome")
            .unwrap();
        let opened = opener
            .open(&DeliveryCapsule::parse(capsule.bytes()).unwrap())
            .unwrap();
        assert_eq!(opened.counter, 0);
        assert_eq!(opened.payload.as_slice(), b"welcome");
        assert_eq!(
            opener.open_at(&DeliveryCapsule::parse(capsule.bytes()).unwrap(), 20),
            Err(SecureCommunicationError::Expired)
        );
        assert_eq!(
            opener.open_at(&DeliveryCapsule::parse(capsule.bytes()).unwrap(), 0),
            Err(SecureCommunicationError::Expired)
        );
    }

    #[test]
    fn zero_generation_and_zero_outer_fields_are_rejected() {
        assert!(matches!(
            DeliveryChain::for_sending([1; 32], [0; 16], [2; 32], [3; 32]),
            Err(SecureCommunicationError::InvalidParameter)
        ));
        let mut bytes = vec![0_u8; ROUTE_TAG_BYTES + NONCE_BYTES + 1 + 1024 + AEAD_TAG_BYTES];
        bytes[ROUTE_TAG_BYTES + NONCE_BYTES] = 0;
        assert_eq!(
            DeliveryCapsule::parse(&bytes),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn capsule_with_zero_length_lifetime_is_rejected_before_encryption() {
        let mut sender =
            DeliveryChain::for_sending([71; 32], [72; 16], [73; 32], [74; 32]).unwrap();
        assert_eq!(
            sender.seal(ObjectKind::Ack, [75; 16], 9, 9, b"same-slot"),
            Err(SecureCommunicationError::InvalidParameter)
        );
        assert_eq!(sender.counter(), 0);
    }
}

#[cfg(test)]
mod late_security_tests;
