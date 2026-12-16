//! Indexed receive capabilities. Late slots retain only one capsule key.
use super::{DeliveryDirection, derive_step, route_tag};
use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::limits::{
    CONVERSATION_GENERATION_BYTES, FORWARD_WINDOW, MAX_ROUTE_INDEX_ENTRIES, ROUTE_TAG_BYTES,
    SECRET_BYTES,
};
use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct IndexedStep {
    pub(super) route_tag: [u8; ROUTE_TAG_BYTES],
    pub(super) capsule_material: Zeroizing<[u8; SECRET_BYTES]>,
    // Only forward entries may carry a successor. Late entries are independent
    // one-message capabilities; they must never reconstruct a consumed step.
    pub(super) next_secret: Option<Zeroizing<[u8; SECRET_BYTES]>>,
}

#[derive(Clone, Default)]
pub(super) struct ReceiveWindow {
    pub(super) by_counter: BTreeMap<u64, IndexedStep>,
    pub(super) route_to_counter: HashMap<[u8; ROUTE_TAG_BYTES], u64>,
}

impl ReceiveWindow {
    pub(super) fn build_forward(
        secret: &[u8; SECRET_BYTES],
        generation: &[u8; CONVERSATION_GENERATION_BYTES],
        direction: DeliveryDirection,
        counter: u64,
    ) -> SecureResult<Self> {
        let mut window = Self::default();
        let mut candidate_secret = Zeroizing::new(*secret);
        for offset in 0..=FORWARD_WINDOW {
            let Some(candidate_counter) = counter.checked_add(offset) else {
                break;
            };
            let keys = derive_step(&candidate_secret, generation, direction, candidate_counter)?;
            let step = IndexedStep {
                route_tag: route_tag(&keys.tag_key),
                capsule_material: keys.capsule_material,
                next_secret: Some(keys.next_secret),
            };
            candidate_secret = step
                .next_secret
                .as_ref()
                .ok_or(SecureCommunicationError::InvalidState)?
                .clone();
            window.insert(candidate_counter, step)?;
        }
        Ok(window)
    }

    pub(super) fn insert(&mut self, counter: u64, step: IndexedStep) -> SecureResult {
        if self.by_counter.len() >= MAX_ROUTE_INDEX_ENTRIES
            || self.by_counter.contains_key(&counter)
            || self.route_to_counter.contains_key(&step.route_tag)
        {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.route_to_counter.insert(step.route_tag, counter);
        self.by_counter.insert(counter, step);
        Ok(())
    }

    pub(super) fn step_for_route(
        &self,
        route_tag: &[u8; ROUTE_TAG_BYTES],
    ) -> Option<(u64, &IndexedStep)> {
        let counter = *self.route_to_counter.get(route_tag)?;
        self.by_counter.get(&counter).map(|step| (counter, step))
    }

    pub(super) fn remove(&mut self, counter: u64) -> SecureResult {
        let step = self
            .by_counter
            .remove(&counter)
            .ok_or(SecureCommunicationError::InvalidState)?;
        self.route_to_counter.remove(&step.route_tag);
        Ok(())
    }
}
