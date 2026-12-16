import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_operation_gate.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('each operation refreshes evidence and local preparation never grants strict', () async {
    var probes = 0;
    final gate = SecureCommunicationRuntimeOperationGate(
      probe: () async {
        probes++;
        return admission();
      },
      revokeNative: () {},
    );
    await gate.revalidate(localPreparation: true);
    expect(gate.localAvailable, isTrue);
    expect(gate.available, isFalse);
    await gate.revalidate();
    expect(probes, 2);
    expect(gate.available, isTrue);
    await gate.revalidate();
    expect(probes, 2);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('background revocation rejects late success and requires new foreground proof', () async {
    final pending = Completer<SecureCommunicationRuntimeAdmission>();
    var revoked = 0;
    final gate = SecureCommunicationRuntimeOperationGate(
      probe: () => pending.future,
      revokeNative: () {
        revoked++;
      },
    );
    final operation = gate.revalidate();
    gate.setActive(false);
    gate.setActive(true);
    final rejection = expectLater(operation, throwsStateError);
    pending.complete(admission());
    await rejection;
    expect(gate.available, isFalse);
    expect(revoked, greaterThanOrEqualTo(1));
    await gate.revalidate();
    expect(gate.available, isTrue);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test(
    'timeout revokes and a late native publisher is revoked again',
    () async {
      final pending = Completer<SecureCommunicationRuntimeAdmission>();
      var revoked = 0;
      final gate = SecureCommunicationRuntimeOperationGate(
        probe: () => pending.future,
        revokeNative: () {
          revoked++;
        },
        timeout: const Duration(milliseconds: 10),
      );
      await expectLater(gate.revalidate(), throwsA(isA<TimeoutException>()));
      final before = revoked;
      pending.complete(admission());
      await Future<void>.delayed(Duration.zero);
      expect(revoked, greaterThan(before));
      expect(gate.available, isFalse);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );

  test(
    'native database rollback proof is required alongside the platform anchor',
    () async {
      final gate = SecureCommunicationRuntimeOperationGate(
        probe: () async => admission(rollback: false),
        revokeNative: () {},
      );
      await gate.revalidate(localPreparation: true);
      expect(gate.localAvailable, isTrue);
      await expectLater(gate.revalidate(), throwsStateError);
      expect(gate.available, isFalse);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

SecureCommunicationRuntimeAdmission admission({bool rollback = true}) =>
    SecureCommunicationRuntimeAdmission(
      nativeAbiCompatible: true,
      identityAvailable: true,
      identityRecoveryAvailable: true,
      nativeDeviceKeyBindingAvailable: true,
      mlsProviderAvailable: true,
      protectedMessageIoAvailable: true,
      nativeEncryptedStorageAvailable: true,
      nativeDurableTransactionsAvailable: true,
      nativeRollbackProtectionAvailable: rollback,
      platform: const SecurePlatformSecuritySnapshot(
        platform: SecureCommunicationPlatform.android,
        protectedDisplay: SecurePlatformPrimitiveCapability.supported(),
        nativeSecretHandles: SecurePlatformPrimitiveCapability.supported(),
        deviceKeyWrapping: SecurePlatformPrimitiveCapability.supported(),
        encryptedRecordStore: SecurePlatformPrimitiveCapability.supported(),
        exactRollbackCheckpoint: SecurePlatformPrimitiveCapability.supported(),
        nativePairingConfirmation:
            SecurePlatformPrimitiveCapability.supported(),
      ),
    );
