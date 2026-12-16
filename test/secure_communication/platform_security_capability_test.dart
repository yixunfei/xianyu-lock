import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_platform_security.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const channel = MethodChannel('test/secure-communication-platform-security');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  tearDown(() async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  _registerTestsPart1();
  _registerTestsPart2();
  _registerReadinessTests();
}

void _registerTestsPart1() {
  test('accepts an exact capability response for the expected platform', () {
    final snapshot = decodeSecurePlatformSecuritySnapshot(
      _snapshot(),
      expectedPlatform: SecureCommunicationPlatform.windows,
    );

    expect(snapshot.protectedSurfacePrimitivesAvailable, isTrue);
    expect(snapshot.deviceKeyWrapping.admitted, isFalse);
    expect(snapshot.encryptedRecordStore.admitted, isFalse);
    expect(snapshot.exactRollbackCheckpoint.admitted, isTrue);
  });

  test('rejects unknown fields and platform substitution', () {
    final withUnknown = _snapshot()..['unknown'] = true;
    expect(
      () => decodeSecurePlatformSecuritySnapshot(
        withUnknown,
        expectedPlatform: SecureCommunicationPlatform.windows,
      ),
      throwsA(isA<SecureCommunicationPlatformSecurityProtocolException>()),
    );
    expect(
      () => decodeSecurePlatformSecuritySnapshot(
        _snapshot(),
        expectedPlatform: SecureCommunicationPlatform.android,
      ),
      throwsA(isA<SecureCommunicationPlatformSecurityProtocolException>()),
    );
  });

  test('legacy or missing native confirmation evidence is rejected', () {
    for (final response in [
      _snapshot()..['protocolVersion'] = 2,
      _snapshot()..remove('nativePairingConfirmation'),
    ]) {
      expect(
        () => decodeSecurePlatformSecuritySnapshot(
          response,
          expectedPlatform: SecureCommunicationPlatform.windows,
        ),
        throwsA(isA<SecureCommunicationPlatformSecurityProtocolException>()),
      );
    }
  });

  test('rejects contradictory supported and reason states', () {
    final response = _snapshot();
    response['deviceKeyWrapping'] = <String, Object?>{
      'state': 'supported',
      'reasonCode': 'not_integrated',
    };

    expect(
      () => decodeSecurePlatformSecuritySnapshot(
        response,
        expectedPlatform: SecureCommunicationPlatform.windows,
      ),
      throwsA(isA<SecureCommunicationPlatformSecurityProtocolException>()),
    );
  });

  test('unknown native values fail closed instead of being projected', () {
    final response = _snapshot();
    response['protectedDisplay'] = <String, Object?>{
      'state': 'future_state',
      'reasonCode': 'verified_runtime',
    };

    expect(
      () => decodeSecurePlatformSecuritySnapshot(
        response,
        expectedPlatform: SecureCommunicationPlatform.windows,
      ),
      throwsFormatException,
    );
  });
}

void _registerTestsPart2() {
  test('unverified display evidence is valid but never admitted', () {
    final response = _snapshot();
    response['protectedDisplay'] = <String, Object?>{
      'state': 'unverified',
      'reasonCode': 'display_protection_unverified',
    };

    final snapshot = decodeSecurePlatformSecuritySnapshot(
      response,
      expectedPlatform: SecureCommunicationPlatform.windows,
    );

    expect(snapshot.protectedDisplay.structurallyValid, isTrue);
    expect(snapshot.protectedDisplay.admitted, isFalse);
    expect(
      snapshot.protectedDisplay.reason,
      SecurePlatformCapabilityReason.displayProtectionUnverified,
    );
  });

  test(
    'Linux returns explicit unsupported without invoking a plugin',
    () async {
      var calls = 0;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
            calls += 1;
            return _snapshot();
          });
      final service = MethodChannelSecureCommunicationPlatformSecurity(
        channel: channel,
        platformForTesting: TargetPlatform.linux,
      );

      final snapshot = await service.probe();

      expect(calls, 0);
      expect(snapshot.platform, SecureCommunicationPlatform.linux);
      expect(
        snapshot.protectedDisplay.reason,
        SecurePlatformCapabilityReason.platformUnsupported,
      );
      expect(
        snapshot.protectedDisplay.state,
        SecurePlatformCapabilityState.unavailable,
      );
    },
  );

  test('malformed plugin responses become a fail-closed snapshot', () async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async => <String, Object?>{});
    final service = MethodChannelSecureCommunicationPlatformSecurity(
      channel: channel,
      platformForTesting: TargetPlatform.windows,
    );

    final snapshot = await service.probe();

    expect(snapshot.protectedDisplay.admitted, isFalse);
    expect(
      snapshot.protectedDisplay.reason,
      SecurePlatformCapabilityReason.protocolRejected,
    );
  });
}

void _registerReadinessTests() {
  test('readiness accepts bounded blocked Android evidence', () {
    final snapshot = decodeSecurePlatformReadinessSnapshot(
      _readinessSnapshot(),
      expectedPlatform: SecureCommunicationPlatform.android,
    );

    expect(snapshot.overallState, SecurePlatformReadinessOverallState.blocked);
    expect(snapshot.riskProfile, SecurePlatformRiskProfile.diagnosticOnly);
    expect(snapshot.strictV1Ready, isFalse);
    expect(
      snapshot.deviceKey.reason,
      SecurePlatformCapabilityReason.hardwareSecurityLevelUnknown,
    );
    expect(
      snapshot.encryptedStore.state,
      SecurePlatformCapabilityState.notObserved,
    );
    expect(
      snapshot.mlsProvider.reason,
      SecurePlatformCapabilityReason.mlsProviderNotAdmitted,
    );
    expect(snapshot.nativeErrorCode, 12);
  });

  test(
    'readiness rejects unknown fields, reasons, and contradictory profile',
    () {
      final withUnknown = _readinessSnapshot()..['secret'] = true;
      expect(
        () => decodeSecurePlatformReadinessSnapshot(
          withUnknown,
          expectedPlatform: SecureCommunicationPlatform.android,
        ),
        throwsA(isA<SecureCommunicationPlatformSecurityProtocolException>()),
      );

      final withUnknownReason = _readinessSnapshot();
      withUnknownReason['deviceKey'] = _primitive(
        'unavailable',
        'future_reason',
      );
      expect(
        () => decodeSecurePlatformReadinessSnapshot(
          withUnknownReason,
          expectedPlatform: SecureCommunicationPlatform.android,
        ),
        throwsFormatException,
      );

      final contradictory = _readinessSnapshot();
      contradictory['overallState'] = 'ready';
      contradictory['riskProfile'] = 'strict_v1';
      expect(
        () => decodeSecurePlatformReadinessSnapshot(
          contradictory,
          expectedPlatform: SecureCommunicationPlatform.android,
        ),
        throwsA(isA<SecureCommunicationPlatformSecurityProtocolException>()),
      );
    },
  );

  test('diagnostic-only readiness cannot make strict admission available', () {
    final service = SecureCommunicationRuntimeAdmission(
      nativeAbiCompatible: true,
      identityAvailable: true,
      identityRecoveryAvailable: true,
      nativeDeviceKeyBindingAvailable: true,
      mlsProviderAvailable: true,
      protectedMessageIoAvailable: true,
      nativeEncryptedStorageAvailable: true,
      nativeDurableTransactionsAvailable: true,
      nativeRollbackProtectionAvailable: true,
      platform: SecurePlatformSecuritySnapshot(
        platform: SecureCommunicationPlatform.android,
        protectedDisplay: const SecurePlatformPrimitiveCapability(
          state: SecurePlatformCapabilityState.unverified,
          reason: SecurePlatformCapabilityReason.displayProtectionUnverified,
        ),
        nativeSecretHandles:
            const SecurePlatformPrimitiveCapability.supported(),
        deviceKeyWrapping: const SecurePlatformPrimitiveCapability.supported(),
        encryptedRecordStore:
            const SecurePlatformPrimitiveCapability.supported(),
        exactRollbackCheckpoint:
            const SecurePlatformPrimitiveCapability.supported(),
        nativePairingConfirmation:
            const SecurePlatformPrimitiveCapability.supported(),
      ),
    );
    expect(
      service.isProfileAvailable(SecureCommunicationProfile.strictV1),
      isFalse,
    );
  });
}

Map<String, Object?> _snapshot() => <String, Object?>{
  'protocolVersion': 1,
  'platform': 'windows',
  'protectedDisplay': _primitive('supported', 'verified_runtime'),
  'nativeSecretHandles': _primitive('supported', 'verified_runtime'),
  'deviceKeyWrapping': _primitive('unavailable', 'not_integrated'),
  'encryptedRecordStore': _primitive('unavailable', 'not_integrated'),
  'exactRollbackCheckpoint': _primitive('supported', 'verified_runtime'),
  'nativePairingConfirmation': _primitive('supported', 'verified_runtime'),
};

Map<String, Object?> _primitive(String state, String reasonCode) =>
    <String, Object?>{'state': state, 'reasonCode': reasonCode};

Map<String, Object?> _readinessSnapshot() => <String, Object?>{
  'protocolVersion': 1,
  'platform': 'android',
  'overallState': 'blocked',
  'riskProfile': 'diagnostic_only',
  'deviceKey': _primitive('unavailable', 'hardware_security_level_unknown'),
  'rollbackCheckpoint': _primitive('supported', 'verified_runtime'),
  'encryptedStore': _primitive('not_observed', 'encrypted_store_not_attempted'),
  'identityReopen': _primitive('not_observed', 'identity_not_reopened'),
  'mlsProvider': _primitive('unavailable', 'mls_provider_not_admitted'),
  'protectedIo': _primitive('not_observed', 'protected_io_not_verified'),
  'protectedDisplay': _primitive('unverified', 'display_protection_unverified'),
  'nativeSecretHandles': _primitive('supported', 'verified_runtime'),
  'nativePairingConfirmation': _primitive('supported', 'verified_runtime'),
  'nativeErrorCode': 12,
};
