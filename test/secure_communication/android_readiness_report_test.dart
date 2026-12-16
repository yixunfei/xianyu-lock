import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/android_readiness_report.dart';

void main() {
  test('diagnostics export admits only bounded schema and enum values', () {
    final fixture = _fixture();
    final encoded =
        jsonDecode(encodeAndroidCommunicationReport(fixture)) as Map;
    expect(
      encoded['lastReadiness']['deviceKey']['reasonCode'],
      'hardware_security_level_software',
    );
    expect(encoded['probeSequence'], 2);
    for (final hostile in [
      {...fixture, 'privatePath': '/sensitive'},
      {...fixture, 'checkpointStatus': 256},
      {
        ...fixture,
        'events': ['private payload'],
      },
      {...fixture, 'events': List.filled(33, 0)},
      {
        ...fixture,
        'lastReadiness': {'secret': 'not diagnostic data'},
      },
    ]) {
      expect(
        () => encodeAndroidCommunicationReport(hostile),
        throwsA(isA<Exception>()),
      );
    }
  });
}

Map<String, Object?> _fixture() {
  const unobserved = {
    'state': 'not_observed',
    'reasonCode': 'encrypted_store_not_attempted',
  };
  return {
    'schemaVersion': 1,
    'apiLevel': 36,
    'probeSequence': 2,
    'generation': 1,
    'hostActive': true,
    'probePending': false,
    'monitorRunning': true,
    'surfaceFailureCode': 0,
    'deviceKeyStatus': 12,
    'checkpointStatus': 12,
    'checkpointFailureCode': 33,
    'storeStatus': -1,
    'nativeCapabilities': 7,
    'lastProbeDurationMs': 50,
    'lastProbeAgeMs': 12,
    'events': [0, 1],
    'lastReadiness': {
      'protocolVersion': 1,
      'platform': 'android',
      'overallState': 'blocked',
      'riskProfile': 'diagnostic_only',
      'nativeErrorCode': 12,
      'deviceKey': {
        'state': 'unavailable',
        'reasonCode': 'hardware_security_level_software',
      },
      'rollbackCheckpoint': unobserved,
      'encryptedStore': unobserved,
      'identityReopen': unobserved,
      'mlsProvider': unobserved,
      'protectedIo': unobserved,
      'protectedDisplay': unobserved,
      'nativeSecretHandles': unobserved,
      'nativePairingConfirmation': unobserved,
    },
  };
}
