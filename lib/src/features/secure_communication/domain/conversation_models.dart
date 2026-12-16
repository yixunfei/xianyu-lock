import 'dart:convert';

import 'contact_trust_models.dart';
import 'persistence_capability_models.dart';
import 'secure_communication_limits.dart';

enum SecureCommunicationProfile {
  strictV1,
  balancedV1,

  /// Legacy candidate profile retained for persisted UI state migrations.
  /// New callers must use [softwareEphemeralV1].
  @Deprecated('Use softwareEphemeralV1')
  ephemeralV1,
  softwareEphemeralV1;

  bool get requiresProtectedSurface =>
      this == SecureCommunicationProfile.strictV1;

  bool get requiresRecoverableSessionState =>
      this != SecureCommunicationProfile.softwareEphemeralV1;

  bool get isSoftwareEphemeral =>
      this == SecureCommunicationProfile.softwareEphemeralV1;

  bool get allowsDartProjection =>
      this == SecureCommunicationProfile.balancedV1;

  String get wireName => switch (this) {
    SecureCommunicationProfile.strictV1 => 'strict_v1',
    SecureCommunicationProfile.balancedV1 => 'balanced_v1',
    SecureCommunicationProfile.ephemeralV1 => 'ephemeral_v1',
    SecureCommunicationProfile.softwareEphemeralV1 => 'software_ephemeral_v1',
  };
}

enum ConversationHealth {
  healthy,
  pending,
  rollbackBlocked,
  keyChanged,
  storageUnavailable,
  providerUnavailable,
}

final class ConversationId {
  ConversationId(String value) : value = _validate(value);

  final String value;

  static String _validate(String value) {
    if (value.isEmpty || value.length > 128 || value.contains('\u0000')) {
      throw ArgumentError.value(value, 'value');
    }
    return value;
  }

  @override
  bool operator ==(Object other) =>
      other is ConversationId && other.value == value;

  @override
  int get hashCode => value.hashCode;

  @override
  String toString() => 'ConversationId(<opaque>)';
}

final class ConversationSummary {
  const ConversationSummary({
    required this.id,
    required this.trust,
    required this.profile,
    required this.health,
    required this.unreadCount,
    required this.localActivity,
  }) : assert(unreadCount >= 0);

  final ConversationId id;
  final ContactTrustState trust;
  final SecureCommunicationProfile profile;
  final ConversationHealth health;
  final int unreadCount;
  final DateTime? localActivity;
}

bool isProfileAdmissible({
  required SecureCommunicationProfile profile,
  required bool protectedSurfaceAvailable,
  required SecurePersistenceCapabilities persistence,
  bool softwareEphemeralProviderAvailable = false,
}) {
  if (profile.isSoftwareEphemeral) {
    return softwareEphemeralProviderAvailable;
  }
  if (profile.requiresProtectedSurface && !protectedSurfaceAvailable) {
    return false;
  }
  if (profile.requiresRecoverableSessionState &&
      !persistence.supportsRecoverableSessionState) {
    return false;
  }
  return true;
}

int boundedConversationTitleBytes(String value) {
  final bytes = utf8.encode(value).length;
  if (bytes > SecureCommunicationLimits.maxConversationTitleBytes) {
    throw ArgumentError.value(value, 'value');
  }
  return bytes;
}
