import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerTestsPart1();
  _registerTestsPart2();
}

void _registerTestsPart1() {
  test('native and platform success cannot substitute for each other', () {
    final nativeOnly = _admission(
      platform: SecurePlatformSecuritySnapshot.unavailable(
        platform: SecureCommunicationPlatform.android,
        reason: SecurePlatformCapabilityReason.notIntegrated,
      ),
    );
    final platformOnly = _admission(
      platform: _supportedPlatform(SecureCommunicationPlatform.android),
      nativeAvailable: false,
    );

    expect(
      nativeOnly.isProfileAvailable(SecureCommunicationProfile.balancedV1),
      isFalse,
    );
    expect(
      platformOnly.isProfileAvailable(SecureCommunicationProfile.balancedV1),
      isFalse,
    );
    expect(
      nativeOnly.missingGatesFor(SecureCommunicationProfile.balancedV1),
      containsAll(<SecureCommunicationAdmissionGate>[
        SecureCommunicationAdmissionGate.platformDeviceKeyWrapping,
        SecureCommunicationAdmissionGate.platformEncryptedRecordStore,
        SecureCommunicationAdmissionGate.platformExactRollbackCheckpoint,
      ]),
    );
    expect(
      platformOnly.missingGatesFor(SecureCommunicationProfile.balancedV1),
      contains(SecureCommunicationAdmissionGate.nativeAbi),
    );
  });

  test('balanced omits display gates but retains durable recovery gates', () {
    final platform = _supportedPlatform(
      SecureCommunicationPlatform.ios,
      protectedSurface: false,
    );
    final admission = _admission(
      platform: platform,
      protectedMessageIoAvailable: false,
    );

    expect(
      admission.isProfileAvailable(SecureCommunicationProfile.balancedV1),
      isTrue,
    );
    expect(
      admission.isProfileAvailable(SecureCommunicationProfile.strictV1),
      isFalse,
    );
    expect(
      admission.missingGatesFor(SecureCommunicationProfile.balancedV1),
      isNot(contains(SecureCommunicationAdmissionGate.protectedDisplay)),
    );

    final noRecovery = _admission(
      platform: platform,
      protectedMessageIoAvailable: false,
      identityRecoveryAvailable: false,
    );
    expect(
      noRecovery.isProfileAvailable(SecureCommunicationProfile.balancedV1),
      isFalse,
    );
    expect(
      noRecovery.missingGatesFor(SecureCommunicationProfile.balancedV1),
      contains(SecureCommunicationAdmissionGate.durableIdentityRecovery),
    );
  });
}

void _registerTestsPart2() {
  test('Linux remains closed even if a forged snapshot claims primitives', () {
    final admission = _admission(
      platform: _supportedPlatform(SecureCommunicationPlatform.linux),
    );

    for (final profile in SecureCommunicationProfile.values) {
      expect(admission.isProfileAvailable(profile), isFalse);
      expect(
        admission.missingGatesFor(profile),
        contains(SecureCommunicationAdmissionGate.releasePlatform),
      );
    }
  });

  test(
    'durable profiles require independently available native confirmation',
    () {
      final platform = _supportedPlatform(
        SecureCommunicationPlatform.windows,
        nativePairing: false,
      );
      for (final profile in SecureCommunicationProfile.values) {
        if (profile.isSoftwareEphemeral) continue;
        final admission = _admission(platform: platform);
        expect(admission.isProfileAvailable(profile), isFalse);
        expect(
          admission.missingGatesFor(profile),
          contains(SecureCommunicationAdmissionGate.nativePairingConfirmation),
        );
      }
    },
  );
  test('ephemeral requires its complete native ABI without strict surface admission', () {
    final platform = SecurePlatformSecuritySnapshot.unavailable(
      platform: SecureCommunicationPlatform.android,
      reason: SecurePlatformCapabilityReason.notIntegrated,
    );
    final available = _admission(platform: platform, ephemeralAvailable: true);
    expect(
      available.isProfileAvailable(
        SecureCommunicationProfile.softwareEphemeralV1,
      ),
      isTrue,
    );
    expect(
      available.isProfileAvailable(SecureCommunicationProfile.strictV1),
      isFalse,
    );
    final missing = _admission(platform: platform);
    expect(
      missing.missingGatesFor(SecureCommunicationProfile.softwareEphemeralV1),
      contains(SecureCommunicationAdmissionGate.softwareEphemeralProvider),
    );
    expect(
      _admission(
        platform: platform,
        nativeAvailable: false,
        ephemeralAvailable: true,
      ).isProfileAvailable(SecureCommunicationProfile.softwareEphemeralV1),
      isFalse,
    );
  });
}

SecureCommunicationRuntimeAdmission _admission({
  required SecurePlatformSecuritySnapshot platform,
  bool nativeAvailable = true,
  bool protectedMessageIoAvailable = true,
  bool identityRecoveryAvailable = true,
  bool ephemeralAvailable = false,
}) => SecureCommunicationRuntimeAdmission(
  nativeAbiCompatible: nativeAvailable,
  identityAvailable: nativeAvailable,
  identityRecoveryAvailable: nativeAvailable && identityRecoveryAvailable,
  nativeDeviceKeyBindingAvailable: nativeAvailable,
  mlsProviderAvailable: nativeAvailable,
  protectedMessageIoAvailable: nativeAvailable && protectedMessageIoAvailable,
  nativeEncryptedStorageAvailable: nativeAvailable,
  nativeDurableTransactionsAvailable: nativeAvailable,
  nativeRollbackProtectionAvailable: nativeAvailable,
  softwareEphemeralProviderAvailable: ephemeralAvailable,
  platform: platform,
);

SecurePlatformSecuritySnapshot _supportedPlatform(
  SecureCommunicationPlatform platform, {
  bool protectedSurface = true,
  bool nativePairing = true,
}) {
  const supported = SecurePlatformPrimitiveCapability.supported();
  const unavailable = SecurePlatformPrimitiveCapability(
    state: SecurePlatformCapabilityState.unavailable,
    reason: SecurePlatformCapabilityReason.displayProtectionUnavailable,
  );
  return SecurePlatformSecuritySnapshot(
    platform: platform,
    protectedDisplay: protectedSurface ? supported : unavailable,
    nativeSecretHandles: protectedSurface ? supported : unavailable,
    deviceKeyWrapping: supported,
    encryptedRecordStore: supported,
    exactRollbackCheckpoint: supported,
    nativePairingConfirmation: nativePairing ? supported : unavailable,
  );
}
