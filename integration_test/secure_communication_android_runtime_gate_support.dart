import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_durable_job.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_platform_security.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/android_readiness_report.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

@Native<Int32 Function()>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_invitation_cipher_probe',
)
external int _invitationCipherProbe();

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_rollback_scope',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int _rollbackScope();

void registerSecureCommunicationAndroidRuntimeGateTests() {
  _registerNativeBudgetTest();
  _registerNativeAbiTest();
  _registerRuntimeChannelTest();
}

void _registerNativeBudgetTest() {
  testWidgets(
    'invitation cipher succeeds within ordinary Android locked-memory budget',
    (tester) async {
      final before =
          const SecureCommunicationNativeGateway().capabilitySnapshot.bits;
      expect(_invitationCipherProbe(), 0);
      expect(
        const SecureCommunicationNativeGateway().capabilitySnapshot.bits,
        before,
      );
      expect(_rollbackScope(), 0);
      final limits = await File('/proc/self/limits').readAsLines();
      final locked = limits.singleWhere(
        (line) => line.startsWith('Max locked memory'),
      );
      final columns = locked.trim().split(RegExp(r'\s+'));
      final hardLimit = int.tryParse(columns[4]);
      if (const bool.fromEnvironment('CVT_EXPECT_EMULATOR')) {
        expect(hardLimit, 65536);
      }
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

void _registerNativeAbiTest() {
  testWidgets('Android native job ABI loads without opening product gates', (
    tester,
  ) async {
    expect(Platform.isAndroid, isTrue);
    const gateway = SecureCommunicationNativeGateway();
    final native = gateway.capabilitySnapshot;
    expect(native.probeSucceeded, isTrue);
    expect(native.abiCompatible, isTrue);
    expect(native.bits, SecureCommunicationNativeCapability.all);
    expect(
      cvtSecureCommunicationDurableJobAbiVersion(),
      secureCommunicationDurableJobAbiVersion,
    );
    expect(gateway.durableJobsSupported, isFalse);
    expect(native.identityRecovery, isTrue);
    expect(gateway.protectedMessageIoSupported, isFalse);
  }, timeout: const Timeout(Duration(seconds: 30)));
}

void _registerRuntimeChannelTest() {
  testWidgets('Android runtime channel responds and strict remains closed', (
    tester,
  ) async {
    expect(Platform.isAndroid, isTrue);
    const channel = MethodChannel(
      MethodChannelSecureCommunicationPlatformSecurity.channelName,
    );
    await expectLater(
      channel
          .invokeMethod<Object?>('probe', const <String, Object>{
            'protocolVersion': 1,
          })
          .timeout(const Duration(seconds: 10)),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'protocol_rejected',
        ),
      ),
    );
    final response = await channel
        .invokeMethod<Object?>('probe', const <String, Object>{
          'protocolVersion': 1,
        })
        .timeout(const Duration(seconds: 20));
    final platform = decodeSecurePlatformSecuritySnapshot(
      response,
      expectedPlatform: SecureCommunicationPlatform.android,
    );
    expect(platform.structurallyValid, isTrue);
    expect(platform.nativeSecretHandles.admitted, isTrue);
    expect(platform.nativePairingConfirmation.structurallyValid, isTrue);
    if (const bool.fromEnvironment('CVT_EXPECT_EMULATOR')) {
      // API 36/37 emulators can satisfy the live API 35+ surface monitor;
      // they still remain blocked by their real Keystore/storage gates.
      expect(platform.protectedDisplay.admitted, isTrue);
    }
    if (const bool.fromEnvironment('CVT_EXPECT_EMULATOR')) {
      expect(platform.nativePairingConfirmation.admitted, isTrue);
      expect(platform.deviceKeyWrapping.admitted, isFalse);
      expect(platform.encryptedRecordStore.admitted, isFalse);
    }
    const gateway = SecureCommunicationNativeGateway();
    final native = gateway.capabilitySnapshot;
    if (const bool.fromEnvironment('CVT_EXPECT_EMULATOR')) {
      expect(native.bits, SecureCommunicationNativeCapability.all);
    }
    final admission = SecureCommunicationRuntimeAdmission(
      nativeAbiCompatible: native.abiCompatible,
      identityAvailable: native.identity,
      identityRecoveryAvailable: native.identityRecovery,
      nativeDeviceKeyBindingAvailable: native.deviceKeyBinding,
      mlsProviderAvailable: gateway.mlsSessionSupported,
      protectedMessageIoAvailable: gateway.protectedMessageIoSupported,
      nativeEncryptedStorageAvailable: native.encryptedStorage,
      nativeDurableTransactionsAvailable: native.durablePersistence,
      nativeRollbackProtectionAvailable: native.rollbackProtection,
      platform: platform,
    );
    expect(
      admission.isProfileAvailable(SecureCommunicationProfile.strictV1),
      isFalse,
    );
    final missingStrict = admission.missingGatesFor(
      SecureCommunicationProfile.strictV1,
    );
    expect(
      missingStrict,
      containsAll(<SecureCommunicationAdmissionGate>[
        SecureCommunicationAdmissionGate.mlsProvider,
        SecureCommunicationAdmissionGate.protectedMessageIo,
      ]),
    );
    if (const bool.fromEnvironment('CVT_EXPECT_EMULATOR')) {
      expect(
        missingStrict,
        isNot(contains(SecureCommunicationAdmissionGate.protectedDisplay)),
      );
    }

    await _verifyReadiness(channel);
  }, timeout: const Timeout(Duration(seconds: 45)));
}

Future<void> _verifyReadiness(MethodChannel channel) async {
  final readinessResponse = await channel
      .invokeMethod<Object?>('readiness', const <String, Object>{
        'protocolVersion': 1,
      })
      .timeout(const Duration(seconds: 20));
  final readiness = decodeSecurePlatformReadinessSnapshot(
    readinessResponse,
    expectedPlatform: SecureCommunicationPlatform.android,
  );
  // The native protocol is already allow-listed; emit only that bounded
  // map so device evidence can be retained without sensitive telemetry.
  debugPrint('CVT_ANDROID_READINESS ${jsonEncode(readinessResponse)}');
  final report = jsonDecode(await readAndroidCommunicationReport()) as Map;
  final again = jsonDecode(await readAndroidCommunicationReport()) as Map;
  expect(again['probeSequence'], report['probeSequence']);
  expect(again['generation'], report['generation']);
  _printDiagnosticChunks(jsonEncode(report));
  expect(readiness.overallState, SecurePlatformReadinessOverallState.blocked);
  expect(readiness.riskProfile, SecurePlatformRiskProfile.diagnosticOnly);
  expect(readiness.strictV1Ready, isFalse);
  expect(readiness.nativeErrorCode, inInclusiveRange(0, 255));
  if (const bool.fromEnvironment('CVT_EXPECT_EMULATOR')) {
    expect(readiness.deviceKey.admitted, isFalse);
    expect(
      readiness.deviceKey.reason,
      SecurePlatformCapabilityReason.hardwareSecurityLevelSoftware,
    );
    expect(readiness.rollbackCheckpoint.admitted, isTrue);
    expect(readiness.mlsProvider.admitted, isFalse);
    expect(
      readiness.mlsProvider.reason,
      SecurePlatformCapabilityReason.mlsProviderNotAdmitted,
    );
    expect(readiness.protectedDisplay.admitted, isTrue);
  }
}

void _printDiagnosticChunks(String text) {
  // Android logcat truncates long lines. Preserve the complete allow-listed
  // report with numbered, bounded chunks that can be reassembled off-device.
  const size = 700;
  final count = (text.length + size - 1) ~/ size;
  for (var index = 0; index < count; index++) {
    final end = ((index + 1) * size).clamp(0, text.length);
    debugPrint(
      'CVT_ANDROID_DIAGNOSTICS ${index + 1}/$count '
      '${text.substring(index * size, end)}',
    );
  }
}
