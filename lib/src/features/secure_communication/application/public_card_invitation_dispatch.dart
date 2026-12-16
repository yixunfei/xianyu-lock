import 'dart:typed_data';

import '../domain/communication_artifact.dart';
import 'public_contact_card_ingress.dart';

/// A return invitation can only target its signed entry. Configuration never
/// creates a new invitation or bypasses the recorded-send retry barrier.
final class PublicCardInvitationDispatch {
  const PublicCardInvitationDispatch();

  Future<void> send({
    required PublicContactCardIngressEntry entry,
    required SecureCommunicationArtifact artifact,
    required Uint8List configuredRoute,
    required int configuredBytes,
    required int Function() currentSlot,
    required Future<void> Function() revalidate,
    required Future<void> Function() configure,
    required Future<void> Function(SecureCommunicationArtifact) sendRecorded,
  }) async {
    void validate() {
      final now = currentSlot();
      if (artifact.kind != 'invitation' ||
          artifact.senderRole != 1 ||
          !_same(artifact.generation, entry.entryId) ||
          !_same(configuredRoute, entry.routeTag) ||
          now < entry.createdAtSlot ||
          now >= entry.expiresAtSlot ||
          artifact.slot < entry.createdAtSlot ||
          artifact.slot > now ||
          configuredBytes != artifact.encode().length ||
          configuredBytes > 256 * 1024) {
        throw const FormatException(
          'Return invitation does not match its entry.',
        );
      }
    }

    await revalidate();
    validate();
    await configure();
    await revalidate();
    validate();
    await sendRecorded(artifact);
    await revalidate();
  }

  static bool _same(Uint8List left, Uint8List right) {
    if (left.length != right.length) return false;
    for (var i = 0; i < left.length; i++) {
      if (left[i] != right[i]) return false;
    }
    return true;
  }
}
