import '../domain/conversation_models.dart';
import '../domain/persistence_capability_models.dart';
import '../domain/transport_capability_models.dart';

enum SecureQueueStatus {
  queued,
  transportAccepted,
  peerAuthenticated,
  failed,
  unavailable,
  cancelled,
}

final class SecureQueueEntry {
  const SecureQueueEntry({
    required this.localMessageId,
    required this.conversationId,
    required this.transport,
    required this.status,
    required this.createdAt,
    this.capsuleBytes = 0,
    this.detailCode,
  });

  final String localMessageId;
  final ConversationId conversationId;
  final SecureTransportKind transport;
  final SecureQueueStatus status;
  final DateTime createdAt;

  /// Exact capsule size when it is known.  A zero value is reserved for a
  /// presentation-only entry whose bytes have not yet been admitted.
  final int capsuleBytes;
  final String? detailCode;
}

final class SecureCommunicationWorkspaceSnapshot {
  const SecureCommunicationWorkspaceSnapshot({
    required this.conversations,
    required this.queue,
    required this.capabilities,
    required this.selectedTransport,
    required this.explicitTransportChoice,
    required this.profile,
    required this.mlsProviderAvailable,
    this.softwareEphemeralProviderAvailable = false,
    required this.persistenceCapabilities,
    required this.protectedSurfaceAvailable,
    required this.runtimeAdmissionAvailable,
  });

  final List<ConversationSummary> conversations;
  final List<SecureQueueEntry> queue;
  final List<SecureTransportCapability> capabilities;
  final SecureTransportKind selectedTransport;
  final bool explicitTransportChoice;
  final SecureCommunicationProfile profile;
  final bool mlsProviderAvailable;
  final bool softwareEphemeralProviderAvailable;
  final SecurePersistenceCapabilities persistenceCapabilities;
  final bool protectedSurfaceAvailable;
  final bool runtimeAdmissionAvailable;

  bool get canSend =>
      runtimeAdmissionAvailable &&
      (profile.isSoftwareEphemeral
          ? softwareEphemeralProviderAvailable
          : mlsProviderAvailable) &&
      isProfileAdmissible(
        profile: profile,
        protectedSurfaceAvailable: protectedSurfaceAvailable,
        persistence: persistenceCapabilities,
        softwareEphemeralProviderAvailable: softwareEphemeralProviderAvailable,
      ) &&
      _selectionConfirmed &&
      _selectedCapability?.usable == true &&
      (_selectedCapability?.maxBytes ?? 0) > 0;

  /// Public carriers and air-gap artifacts always require a fresh choice.
  /// Strict/ephemeral direct delivery has the same rule; balanced direct
  /// delivery may remain automatic only when the user has not selected it as a
  /// special route.
  bool get _selectionConfirmed {
    if (selectedTransport == SecureTransportKind.automatic) {
      return !explicitTransportChoice && !profile.requiresProtectedSurface;
    }
    if (selectedTransport == SecureTransportKind.publicCarrier ||
        selectedTransport == SecureTransportKind.airGap) {
      return explicitTransportChoice;
    }
    if (selectedTransport == SecureTransportKind.direct &&
        profile.requiresProtectedSurface) {
      return explicitTransportChoice;
    }
    return true;
  }

  SecureTransportCapability? get _selectedCapability {
    if (selectedTransport == SecureTransportKind.automatic) {
      for (final kind in secureAutomaticTransportPriority) {
        final matches = capabilities
            .where(
              (capability) =>
                  capability.kind == kind &&
                  capability.usable &&
                  capability.maxBytes > 0,
            )
            .toList(growable: false);
        if (matches.length == 1) {
          return matches.single;
        }
      }
      return null;
    }
    final matches = capabilities
        .where(
          (capability) =>
              capability.kind == selectedTransport &&
              capability.usable &&
              capability.maxBytes > 0,
        )
        .toList(growable: false);
    return matches.length == 1 ? matches.single : null;
  }
}
