import 'persistence_capability_models.dart';

const int secureCommunicationPlatformSecurityProtocolVersion = 1;

enum SecureCommunicationPlatform {
  android('android'),
  ios('ios'),
  windows('windows'),
  macos('macos'),
  linux('linux'),
  unsupported('unsupported');

  const SecureCommunicationPlatform(this.wireName);

  final String wireName;

  static SecureCommunicationPlatform fromWireName(String value) {
    for (final platform in values) {
      if (platform.wireName == value) {
        return platform;
      }
    }
    throw FormatException('Unknown secure communication platform: $value');
  }
}

enum SecurePlatformCapabilityState {
  supported('supported'),
  degraded('degraded'),
  unavailable('unavailable'),
  unverified('unverified'),
  notObserved('not_observed');

  const SecurePlatformCapabilityState(this.wireName);

  final String wireName;

  static SecurePlatformCapabilityState fromWireName(String value) {
    for (final state in values) {
      if (state.wireName == value) {
        return state;
      }
    }
    throw FormatException('Unknown platform capability state: $value');
  }
}

/// Bounded diagnostics accepted from the platform capability protocol.
///
/// Native code cannot supply free-form text. This keeps diagnostics safe to
/// log and prevents a platform response from becoming an unbounded UI or
/// telemetry channel.
enum SecurePlatformCapabilityReason {
  verifiedRuntime('verified_runtime'),
  applicationInactive('application_inactive'),
  captureActive('capture_active'),
  displayProtectionUnavailable('display_protection_unavailable'),
  displayProtectionUnverified('display_protection_unverified'),
  nativeCoreUnavailable('native_core_unavailable'),
  platformUnsupported('platform_unsupported'),
  notIntegrated('not_integrated'),
  hostCapabilityUnavailable('host_capability_unavailable'),
  hardwareBackedRequired('hardware_backed_required'),
  hardwareSecurityLevelSoftware('hardware_security_level_software'),
  hardwareSecurityLevelUnknown('hardware_security_level_unknown'),
  strongboxUnavailable('strongbox_unavailable'),
  teeUnavailable('tee_unavailable'),
  deviceLocked('device_locked'),
  credentialStorageUnavailable('credential_storage_unavailable'),
  rollbackCheckpointUnavailable('rollback_checkpoint_unavailable'),
  rollbackCheckpointProbeFailed('rollback_checkpoint_probe_failed'),
  encryptedStoreNotAttempted('encrypted_store_not_attempted'),
  encryptedStoreProbeFailed('encrypted_store_probe_failed'),
  identityNotReopened('identity_not_reopened'),
  identityReopenFailed('identity_reopen_failed'),
  mlsProviderNotAdmitted('mls_provider_not_admitted'),
  mlsProviderProbeFailed('mls_provider_probe_failed'),
  protectedIoNotVerified('protected_io_not_verified'),
  nativePairingConfirmationUnavailable(
    'native_pairing_confirmation_unavailable',
  ),
  pluginUnavailable('plugin_unavailable'),
  protocolRejected('protocol_rejected'),
  probeFailed('probe_failed');

  const SecurePlatformCapabilityReason(this.wireName);

  final String wireName;

  static SecurePlatformCapabilityReason fromWireName(String value) {
    for (final reason in values) {
      if (reason.wireName == value) {
        return reason;
      }
    }
    throw FormatException('Unknown platform capability reason: $value');
  }
}

final class SecurePlatformPrimitiveCapability {
  const SecurePlatformPrimitiveCapability({
    required this.state,
    required this.reason,
  });

  const SecurePlatformPrimitiveCapability.supported()
    : state = SecurePlatformCapabilityState.supported,
      reason = SecurePlatformCapabilityReason.verifiedRuntime;

  final SecurePlatformCapabilityState state;
  final SecurePlatformCapabilityReason reason;

  bool get admitted =>
      state == SecurePlatformCapabilityState.supported &&
      reason == SecurePlatformCapabilityReason.verifiedRuntime;

  bool get structurallyValid => admitted
      ? true
      : state != SecurePlatformCapabilityState.supported &&
            reason != SecurePlatformCapabilityReason.verifiedRuntime;
}

enum SecurePlatformReadinessOverallState {
  ready('ready'),
  blocked('blocked');

  const SecurePlatformReadinessOverallState(this.wireName);

  final String wireName;

  static SecurePlatformReadinessOverallState fromWireName(String value) {
    for (final state in values) {
      if (state.wireName == value) return state;
    }
    throw FormatException('Unknown platform readiness state: $value');
  }
}

enum SecurePlatformRiskProfile {
  strictV1('strict_v1'),
  diagnosticOnly('diagnostic_only');

  const SecurePlatformRiskProfile(this.wireName);

  final String wireName;

  static SecurePlatformRiskProfile fromWireName(String value) {
    for (final profile in values) {
      if (profile.wireName == value) return profile;
    }
    throw FormatException('Unknown platform risk profile: $value');
  }
}

/// Runtime facts supplied independently by the platform runner.
///
/// This object never claims that a complete security profile is available.
/// Product admission must combine these facts with the Rust ABI/provider
/// capabilities so neither side can self-promote readiness.
final class SecurePlatformSecuritySnapshot {
  const SecurePlatformSecuritySnapshot({
    required this.platform,
    required this.protectedDisplay,
    required this.nativeSecretHandles,
    required this.deviceKeyWrapping,
    required this.encryptedRecordStore,
    required this.exactRollbackCheckpoint,
    required this.nativePairingConfirmation,
  });

  factory SecurePlatformSecuritySnapshot.unavailable({
    required SecureCommunicationPlatform platform,
    required SecurePlatformCapabilityReason reason,
    SecurePlatformCapabilityState state =
        SecurePlatformCapabilityState.unverified,
  }) {
    final primitive = SecurePlatformPrimitiveCapability(
      state: state,
      reason: reason,
    );
    return SecurePlatformSecuritySnapshot(
      platform: platform,
      protectedDisplay: primitive,
      nativeSecretHandles: primitive,
      deviceKeyWrapping: primitive,
      encryptedRecordStore: primitive,
      exactRollbackCheckpoint: primitive,
      nativePairingConfirmation: primitive,
    );
  }

  final SecureCommunicationPlatform platform;
  final SecurePlatformPrimitiveCapability protectedDisplay;
  final SecurePlatformPrimitiveCapability nativeSecretHandles;
  final SecurePlatformPrimitiveCapability deviceKeyWrapping;
  final SecurePlatformPrimitiveCapability encryptedRecordStore;
  final SecurePlatformPrimitiveCapability exactRollbackCheckpoint;
  final SecurePlatformPrimitiveCapability nativePairingConfirmation;

  bool get structurallyValid =>
      platform != SecureCommunicationPlatform.unsupported &&
      protectedDisplay.structurallyValid &&
      nativeSecretHandles.structurallyValid &&
      deviceKeyWrapping.structurallyValid &&
      encryptedRecordStore.structurallyValid &&
      exactRollbackCheckpoint.structurallyValid &&
      nativePairingConfirmation.structurallyValid;

  bool get protectedSurfacePrimitivesAvailable =>
      protectedDisplay.admitted && nativeSecretHandles.admitted;

  SecurePersistenceCapabilities composePersistence({
    required bool nativeEncryptedStore,
    required bool nativeDurableTransactions,
    required bool nativeRollbackProtocol,
  }) => SecurePersistenceCapabilities(
    encryptedStorageAvailable:
        nativeEncryptedStore &&
        deviceKeyWrapping.admitted &&
        encryptedRecordStore.admitted,
    durableTransactionsAvailable:
        nativeDurableTransactions && encryptedRecordStore.admitted,
    rollbackProtectionAvailable:
        nativeRollbackProtocol && exactRollbackCheckpoint.admitted,
  );
}

/// Redacted, read-only Android admission evidence. This object is advisory
/// and never changes the Rust capability snapshot or strict profile gates.
final class SecurePlatformReadinessSnapshot {
  const SecurePlatformReadinessSnapshot({
    required this.platform,
    required this.overallState,
    required this.riskProfile,
    required this.deviceKey,
    required this.rollbackCheckpoint,
    required this.encryptedStore,
    required this.identityReopen,
    required this.mlsProvider,
    required this.protectedIo,
    required this.protectedDisplay,
    required this.nativeSecretHandles,
    required this.nativePairingConfirmation,
    required this.nativeErrorCode,
  });

  factory SecurePlatformReadinessSnapshot.unavailable({
    required SecureCommunicationPlatform platform,
    required SecurePlatformCapabilityReason reason,
  }) {
    final primitive = SecurePlatformPrimitiveCapability(
      state: SecurePlatformCapabilityState.unavailable,
      reason: reason,
    );
    return SecurePlatformReadinessSnapshot(
      platform: platform,
      overallState: SecurePlatformReadinessOverallState.blocked,
      riskProfile: SecurePlatformRiskProfile.diagnosticOnly,
      deviceKey: primitive,
      rollbackCheckpoint: primitive,
      encryptedStore: primitive,
      identityReopen: primitive,
      mlsProvider: primitive,
      protectedIo: primitive,
      protectedDisplay: primitive,
      nativeSecretHandles: primitive,
      nativePairingConfirmation: primitive,
      nativeErrorCode: 0,
    );
  }

  final SecureCommunicationPlatform platform;
  final SecurePlatformReadinessOverallState overallState;
  final SecurePlatformRiskProfile riskProfile;
  final SecurePlatformPrimitiveCapability deviceKey;
  final SecurePlatformPrimitiveCapability rollbackCheckpoint;
  final SecurePlatformPrimitiveCapability encryptedStore;
  final SecurePlatformPrimitiveCapability identityReopen;
  final SecurePlatformPrimitiveCapability mlsProvider;
  final SecurePlatformPrimitiveCapability protectedIo;
  final SecurePlatformPrimitiveCapability protectedDisplay;
  final SecurePlatformPrimitiveCapability nativeSecretHandles;
  final SecurePlatformPrimitiveCapability nativePairingConfirmation;
  final int nativeErrorCode;

  bool get strictV1Ready =>
      overallState == SecurePlatformReadinessOverallState.ready &&
      riskProfile == SecurePlatformRiskProfile.strictV1 &&
      <SecurePlatformPrimitiveCapability>[
        deviceKey,
        rollbackCheckpoint,
        encryptedStore,
        identityReopen,
        mlsProvider,
        protectedIo,
        protectedDisplay,
        nativeSecretHandles,
        nativePairingConfirmation,
      ].every((capability) => capability.admitted);

  bool get diagnosticOnly =>
      riskProfile == SecurePlatformRiskProfile.diagnosticOnly;
}
