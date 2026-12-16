enum ContactTrustTransitionResult { allowed, blocked }

enum ContactTrustState {
  unknown,
  invitationSeen,
  unverified,
  verified,
  rejected,
  keyChanged,
  blocked,
  reverified;

  ContactTrustTransitionResult transitionTo(ContactTrustState next) {
    if (this == next) {
      return ContactTrustTransitionResult.allowed;
    }
    final allowed = switch (this) {
      ContactTrustState.unknown => next == ContactTrustState.invitationSeen,
      ContactTrustState.invitationSeen =>
        next == ContactTrustState.unverified ||
            next == ContactTrustState.rejected,
      ContactTrustState.unverified =>
        next == ContactTrustState.verified ||
            next == ContactTrustState.rejected,
      ContactTrustState.verified =>
        next == ContactTrustState.keyChanged ||
            next == ContactTrustState.blocked,
      ContactTrustState.rejected => next == ContactTrustState.unverified,
      ContactTrustState.keyChanged =>
        next == ContactTrustState.blocked ||
            next == ContactTrustState.reverified,
      ContactTrustState.blocked => next == ContactTrustState.reverified,
      ContactTrustState.reverified =>
        next == ContactTrustState.verified ||
            next == ContactTrustState.keyChanged,
    };
    return allowed
        ? ContactTrustTransitionResult.allowed
        : ContactTrustTransitionResult.blocked;
  }
}

final class ContactTrustRecord {
  const ContactTrustRecord({
    required this.localId,
    required this.state,
    required this.lastVerifiedAt,
    required this.keyChanged,
  });

  final String localId;
  final ContactTrustState state;
  final DateTime? lastVerifiedAt;
  final bool keyChanged;

  ContactTrustRecord transitionTo(
    ContactTrustState next, {
    DateTime? verifiedAt,
  }) {
    if (state.transitionTo(next) == ContactTrustTransitionResult.blocked) {
      throw StateError('Contact trust transition is blocked.');
    }
    return ContactTrustRecord(
      localId: localId,
      state: next,
      lastVerifiedAt:
          next == ContactTrustState.verified ||
              next == ContactTrustState.reverified
          ? verifiedAt ?? lastVerifiedAt
          : lastVerifiedAt,
      keyChanged: next == ContactTrustState.keyChanged || keyChanged,
    );
  }
}
