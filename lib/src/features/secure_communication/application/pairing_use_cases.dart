import 'dart:typed_data';

import '../domain/contact_trust_models.dart';
import '../domain/secure_communication_limits.dart';
import 'identity_use_cases.dart';

final class PairingCandidate {
  PairingCandidate._({
    required this.localId,
    required this.invitation,
    required this.authenticatedMetadata,
    required this.trust,
  });

  final String localId;
  final PrivateInvitationHandle invitation;
  final AuthenticatedInvitationMetadata authenticatedMetadata;
  final ContactTrustState trust;
  bool _disposed = false;

  bool get readyForActivation => authenticatedMetadata.readyForMlsAdmission;

  bool get isActive => !_disposed;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    invitation.dispose();
  }
}

abstract interface class PairingRepository {
  bool hasConsumedInvitation(Uint8List invitationId);

  void stage(PairingCandidate candidate);

  void consumeAndActivate({required PairingCandidate candidate});
}

/// The only application entry point that may hand an inspected invitation to
/// a repository for activation. Repositories receive the complete candidate,
/// rather than caller-supplied ids, so they can bind the one-time consume to
/// the exact native verification result.
final class ActivatePairingUseCase {
  const ActivatePairingUseCase(this.repository);

  final PairingRepository repository;

  void call(PairingCandidate candidate) {
    try {
      if (!candidate.isActive) {
        throw StateError('Pairing candidate is no longer active.');
      }
      if (!candidate.readyForActivation) {
        throw StateError('Pairing candidate is not ready for MLS admission.');
      }
      repository.consumeAndActivate(candidate: candidate);
    } finally {
      // The opaque invitation is single-use and must not outlive activation,
      // including rejected candidates and the repository failure path.
      candidate.dispose();
    }
  }
}

final class InspectPairingInvitationUseCase {
  const InspectPairingInvitationUseCase({
    required this.verifier,
    required this.repository,
  });

  final AuthenticateInvitationUseCase verifier;
  final PairingRepository repository;

  PairingCandidate call({
    required String localId,
    required PrivateInvitationHandle invitation,
    required int currentSlot,
  }) {
    var ownershipTransferred = false;
    try {
      if (!SecureCommunicationLimits.isSafeOperationId(localId)) {
        throw ArgumentError.value(localId, 'localId');
      }
      final authenticated = verifier(invitation, currentSlot: currentSlot);
      if (repository.hasConsumedInvitation(authenticated.invitationId)) {
        throw StateError('Pairing invitation was already consumed.');
      }
      final candidate = PairingCandidate._(
        localId: localId,
        invitation: invitation,
        authenticatedMetadata: authenticated,
        trust: ContactTrustState.unverified,
      );
      repository.stage(candidate);
      ownershipTransferred = true;
      return candidate;
    } finally {
      if (!ownershipTransferred) {
        invitation.dispose();
      }
    }
  }
}
