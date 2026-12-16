import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_diagnostics.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';

SecureCommunicationRuntimeAdmission _admission(
  SecurePlatformSecuritySnapshot platform,
) => SecureCommunicationRuntimeAdmission(
  nativeAbiCompatible: true,
  identityAvailable: true,
  identityRecoveryAvailable: true,
  nativeDeviceKeyBindingAvailable: true,
  mlsProviderAvailable: true,
  protectedMessageIoAvailable: true,
  nativeEncryptedStorageAvailable: true,
  nativeDurableTransactionsAvailable: true,
  nativeRollbackProtectionAvailable: true,
  platform: platform,
);

void main() {
  test(
    'hardware diagnostic never promotes an emulator or changes admission',
    () {
      final admission = _admission(
        SecurePlatformSecuritySnapshot.unavailable(
          platform: SecureCommunicationPlatform.android,
          reason: SecurePlatformCapabilityReason.hardwareSecurityLevelUnknown,
        ),
      );
      final before = admission.missingGatesFor(
        SecureCommunicationProfile.strictV1,
      );
      final entries = communicationGateDiagnostics(
        admission,
        SecureCommunicationProfile.strictV1,
      );
      expect(entries.map((e) => e.gate), before);
      expect(
        entries.every(
          (e) => e.action == CommunicationDiagnosticAction.hardwareDevice,
        ),
        isTrue,
      );
      expect(
        admission.isProfileAvailable(SecureCommunicationProfile.strictV1),
        isFalse,
      );
      expect(
        admission.missingGatesFor(SecureCommunicationProfile.strictV1),
        before,
      );
    },
  );
  test('invalid platform state is explained as protocol rejection', () {
    final admission = _admission(
      SecurePlatformSecuritySnapshot.unavailable(
        platform: SecureCommunicationPlatform.windows,
        reason: SecurePlatformCapabilityReason.verifiedRuntime,
      ),
    );
    final entries = communicationGateDiagnostics(
      admission,
      SecureCommunicationProfile.strictV1,
    );
    expect(entries.every((e) => e.reason == 'protocol_rejected'), isTrue);
    expect(
      entries.every(
        (e) => e.action == CommunicationDiagnosticAction.inspectDiagnostics,
      ),
      isTrue,
    );
  });
  test('foreground and capture failures produce concrete actions', () {
    for (final pair in [
      (
        SecurePlatformCapabilityReason.applicationInactive,
        CommunicationDiagnosticAction.reopenApplication,
      ),
      (
        SecurePlatformCapabilityReason.captureActive,
        CommunicationDiagnosticAction.stopCapture,
      ),
    ]) {
      final admission = _admission(
        SecurePlatformSecuritySnapshot.unavailable(
          platform: SecureCommunicationPlatform.windows,
          reason: pair.$1,
        ),
      );
      expect(
        communicationGateDiagnostics(
          admission,
          SecureCommunicationProfile.strictV1,
        ).every((e) => e.action == pair.$2),
        isTrue,
      );
    }
  });
}
