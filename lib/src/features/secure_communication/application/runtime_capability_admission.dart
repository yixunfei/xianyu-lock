import '../domain/conversation_models.dart';
import '../domain/persistence_capability_models.dart';
import '../domain/platform_security_capability_models.dart';

/// Independent gates required before the product may advertise a usable
/// secure-communication profile. These values are stable diagnostic IDs, not
/// free-form platform messages.
enum SecureCommunicationAdmissionGate {
  releasePlatform,
  nativeAbi,
  identity,
  durableIdentityRecovery,
  nativeDeviceKeyBinding,
  mlsProvider,
  protectedMessageIo,
  nativeEncryptedStorage,
  nativeDurableTransactions,
  nativeRollbackProtection,
  protectedDisplay,
  nativeSecretHandles,
  platformDeviceKeyWrapping,
  platformEncryptedRecordStore,
  platformExactRollbackCheckpoint,
  nativePairingConfirmation,
  softwareEphemeralProvider,
}

/// Product admission composed from Rust capabilities and an independently
/// verified platform snapshot. Neither side can make a profile available by
/// asserting the other side's facts.
final class SecureCommunicationRuntimeAdmission {
  const SecureCommunicationRuntimeAdmission({
    required this.nativeAbiCompatible,
    required this.identityAvailable,
    required this.identityRecoveryAvailable,
    required this.nativeDeviceKeyBindingAvailable,
    required this.mlsProviderAvailable,
    required this.protectedMessageIoAvailable,
    required this.nativeEncryptedStorageAvailable,
    required this.nativeDurableTransactionsAvailable,
    required this.nativeRollbackProtectionAvailable,
    this.softwareEphemeralProviderAvailable = false,
    required this.platform,
  });

  final bool nativeAbiCompatible;
  final bool identityAvailable;
  final bool identityRecoveryAvailable;
  final bool nativeDeviceKeyBindingAvailable;
  final bool mlsProviderAvailable;
  final bool protectedMessageIoAvailable;
  final bool nativeEncryptedStorageAvailable;
  final bool nativeDurableTransactionsAvailable;
  final bool nativeRollbackProtectionAvailable;
  final bool softwareEphemeralProviderAvailable;
  final SecurePlatformSecuritySnapshot platform;

  bool get releasePlatformAvailable =>
      platform.structurallyValid &&
      switch (platform.platform) {
        SecureCommunicationPlatform.android ||
        SecureCommunicationPlatform.ios ||
        SecureCommunicationPlatform.windows ||
        SecureCommunicationPlatform.macos => true,
        SecureCommunicationPlatform.linux ||
        SecureCommunicationPlatform.unsupported => false,
      };

  bool get protectedSurfaceAvailable =>
      protectedMessageIoAvailable &&
      platform.protectedSurfacePrimitivesAvailable;

  /// Local preparation proves storage/identity mechanics. It cannot authorize
  /// trust admission, a session, plaintext I/O, or an automatic profile change.
  bool get localIdentityPreparationAvailable =>
      releasePlatformAvailable &&
      nativeAbiCompatible &&
      nativeDeviceKeyBindingAvailable &&
      nativeEncryptedStorageAvailable &&
      nativeDurableTransactionsAvailable &&
      platform.deviceKeyWrapping.admitted &&
      platform.encryptedRecordStore.admitted &&
      platform.exactRollbackCheckpoint.admitted;

  SecurePersistenceCapabilities get persistenceCapabilities =>
      platform.composePersistence(
        nativeEncryptedStore: nativeEncryptedStorageAvailable,
        nativeDurableTransactions: nativeDurableTransactionsAvailable,
        nativeRollbackProtocol: nativeRollbackProtectionAvailable,
      );

  bool isProfileAvailable(SecureCommunicationProfile profile) =>
      missingGatesFor(profile).isEmpty;

  List<SecureCommunicationAdmissionGate> missingGatesFor(
    SecureCommunicationProfile profile,
  ) {
    final missing = <SecureCommunicationAdmissionGate>[];
    _addMissing(
      missing,
      releasePlatformAvailable,
      SecureCommunicationAdmissionGate.releasePlatform,
    );
    _addMissing(
      missing,
      nativeAbiCompatible,
      SecureCommunicationAdmissionGate.nativeAbi,
    );
    _addMissing(
      missing,
      identityAvailable,
      SecureCommunicationAdmissionGate.identity,
    );
    if (profile.isSoftwareEphemeral) {
      _addMissing(
        missing,
        softwareEphemeralProviderAvailable,
        SecureCommunicationAdmissionGate.softwareEphemeralProvider,
      );
      // The complete ephemeral provider ABI owns signed invitations, one-shot
      // safety-code confirmation and MLS admission. The strict protected
      // pairing window is not the software-mode input/display authority.
      return List<SecureCommunicationAdmissionGate>.unmodifiable(missing);
    }
    _addMissing(
      missing,
      identityRecoveryAvailable,
      SecureCommunicationAdmissionGate.durableIdentityRecovery,
    );
    _addMissing(
      missing,
      nativeDeviceKeyBindingAvailable,
      SecureCommunicationAdmissionGate.nativeDeviceKeyBinding,
    );
    _addMissing(
      missing,
      mlsProviderAvailable,
      SecureCommunicationAdmissionGate.mlsProvider,
    );
    _addMissing(
      missing,
      nativeEncryptedStorageAvailable,
      SecureCommunicationAdmissionGate.nativeEncryptedStorage,
    );
    _addMissing(
      missing,
      nativeDurableTransactionsAvailable,
      SecureCommunicationAdmissionGate.nativeDurableTransactions,
    );
    _addMissing(
      missing,
      nativeRollbackProtectionAvailable,
      SecureCommunicationAdmissionGate.nativeRollbackProtection,
    );
    _addMissing(
      missing,
      platform.deviceKeyWrapping.admitted,
      SecureCommunicationAdmissionGate.platformDeviceKeyWrapping,
    );
    _addMissing(
      missing,
      platform.encryptedRecordStore.admitted,
      SecureCommunicationAdmissionGate.platformEncryptedRecordStore,
    );
    _addMissing(
      missing,
      platform.exactRollbackCheckpoint.admitted,
      SecureCommunicationAdmissionGate.platformExactRollbackCheckpoint,
    );
    if (profile.requiresProtectedSurface) {
      _addMissing(
        missing,
        protectedMessageIoAvailable,
        SecureCommunicationAdmissionGate.protectedMessageIo,
      );
      _addMissing(
        missing,
        platform.protectedDisplay.admitted,
        SecureCommunicationAdmissionGate.protectedDisplay,
      );
      _addMissing(
        missing,
        platform.nativeSecretHandles.admitted,
        SecureCommunicationAdmissionGate.nativeSecretHandles,
      );
    }
    _addMissing(
      missing,
      platform.nativePairingConfirmation.admitted,
      SecureCommunicationAdmissionGate.nativePairingConfirmation,
    );
    return List<SecureCommunicationAdmissionGate>.unmodifiable(missing);
  }

  static void _addMissing(
    List<SecureCommunicationAdmissionGate> output,
    bool available,
    SecureCommunicationAdmissionGate gate,
  ) {
    if (!available) {
      output.add(gate);
    }
  }
}
