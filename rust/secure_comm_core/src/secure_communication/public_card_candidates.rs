//! Fallible immutable candidates used by durable provider transactions.

use super::*;

impl PublicCardSessionCardState {
    /// Checks retained public-only publication rows after their private
    /// KeyPackages have been erased by rejection or card rotation.
    pub fn permits_retired_publication(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> bool {
        if let Some(binding) = self.bindings.get(&entry_id) {
            return binding.key_package_ref == key_package_ref
                && binding.disposition == KeyPackageDisposition::Retired;
        }
        self.lifecycle
            .status(entry_id)
            .is_ok_and(|status| status.burned)
            && self.retired_key_packages.contains(&key_package_ref)
    }

    /// A candidate is not authority to perform network I/O. The caller must
    /// durably publish it before acting on a successful reservation.
    pub fn reserve_candidate(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        current_slot: u64,
    ) -> SecureResult<(Self, PublicCardReservation)> {
        let mut candidate = self.clone();
        let result = candidate.reserve_at(entry_id, current_slot)?;
        self.validate_successor(&candidate)?;
        Ok((candidate, result))
    }

    /// Builds a rejection candidate. Acceptance requires the separate exact
    /// KeyPackage consumption transition and must share the MLS transaction.
    pub fn reject_candidate(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        reason: PublicCardBurnReason,
    ) -> SecureResult<Self> {
        if matches!(
            reason,
            PublicCardBurnReason::Reserved | PublicCardBurnReason::Accepted
        ) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let mut candidate = self.clone();
        candidate.burn(entry_id, reason)?;
        self.validate_successor(&candidate)?;
        Ok(candidate)
    }

    /// Staging this candidate alone is insufficient: the provider must stage
    /// the authenticated MLS state, consumed private package and exact ACK.
    pub fn consume_candidate(
        &self,
        entry_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<Self> {
        let mut candidate = self.clone();
        candidate.consume_reserved(entry_id, key_package_ref)?;
        self.validate_successor(&candidate)?;
        Ok(candidate)
    }

    pub fn rotate_candidate(
        &self,
        card_id: [u8; PUBLIC_CARD_ENTRY_ID_BYTES],
        card_digest: [u8; 32],
        created_slot: u64,
        expires_slot: u64,
        entries: &[PublicCardEntryBinding],
    ) -> SecureResult<Self> {
        let mut candidate = self.clone();
        candidate.rotate(card_id, card_digest, created_slot, expires_slot, entries)?;
        self.validate_successor(&candidate)?;
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> PublicCardSessionCardState {
        PublicCardSessionCardState::new(
            [1; 16],
            [2; 32],
            1,
            10,
            &[PublicCardEntryBinding::new([3; 16], [4; 32]).unwrap()],
        )
        .unwrap()
    }

    #[test]
    fn candidates_require_reservation_and_cannot_mutate_the_original() {
        let original = state();
        assert!(original.consume_candidate([3; 16], [4; 32]).is_err());
        let (reserved, outcome) = original.reserve_candidate([3; 16], 2).unwrap();
        assert_eq!(outcome, PublicCardReservation::Reserved);
        assert!(!original.status([3; 16]).unwrap().burned);
        assert!(reserved.consume_candidate([3; 16], [5; 32]).is_err());
        assert_eq!(
            reserved.status([3; 16]).unwrap().reason,
            Some(PublicCardBurnReason::Reserved)
        );
        let accepted = reserved.consume_candidate([3; 16], [4; 32]).unwrap();
        assert!(accepted.consume_candidate([3; 16], [4; 32]).is_err());
        assert!(
            accepted
                .reject_candidate([3; 16], PublicCardBurnReason::ReadFailed)
                .is_err()
        );
    }

    #[test]
    fn expired_and_rotated_entries_cannot_be_revived() {
        let original = state();
        let (expired, outcome) = original.reserve_candidate([3; 16], 10).unwrap();
        assert_eq!(outcome, PublicCardReservation::AlreadyBurned);
        assert!(expired.consume_candidate([3; 16], [4; 32]).is_err());
        let rotated = expired
            .rotate_candidate(
                [5; 16],
                [6; 32],
                2,
                20,
                &[PublicCardEntryBinding::new([7; 16], [8; 32]).unwrap()],
            )
            .unwrap();
        assert!(rotated.reserve_candidate([3; 16], 3).is_err());
        assert!(
            rotated
                .rotate_candidate(
                    [9; 16],
                    [10; 32],
                    3,
                    30,
                    &[PublicCardEntryBinding::new([11; 16], [4; 32]).unwrap()],
                )
                .is_err()
        );
    }
}
