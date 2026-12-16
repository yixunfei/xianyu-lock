import 'dart:convert';

import 'package:flutter/services.dart';

import '../../domain/platform_security_capability_models.dart';
import 'secure_communication_platform_security.dart';

/// Reads cached facts only. This must not start another native probe or lease.
Future<String> readAndroidCommunicationReport() async {
  const channel = MethodChannel(
    MethodChannelSecureCommunicationPlatformSecurity.channelName,
  );
  final raw = await channel
      .invokeMethod<Object?>('diagnostics', {'protocolVersion': 1})
      .timeout(const Duration(seconds: 3));
  return encodeAndroidCommunicationReport(raw);
}

String encodeAndroidCommunicationReport(Object? raw) {
  const integerBounds = <String, (int, int)>{
    'schemaVersion': (1, 1),
    'apiLevel': (1, 100),
    'probeSequence': (0, 1000000),
    'generation': (0, 1000000),
    'surfaceFailureCode': (0, 16),
    'deviceKeyStatus': (0, 255),
    'checkpointStatus': (0, 255),
    'checkpointFailureCode': (0, 36),
    'storeStatus': (-1, 255),
    'nativeCapabilities': (0, 0x7fffffff),
    'lastProbeDurationMs': (0, 60000),
    'lastProbeAgeMs': (-1, 86400000),
  };
  const booleans = {'hostActive', 'probePending', 'monitorRunning'};
  final keys = {...integerBounds.keys, ...booleans, 'lastReadiness', 'events'};
  if (raw is! Map ||
      raw.length != keys.length ||
      !raw.keys.every(keys.contains)) {
    throw const FormatException('diagnostic_schema');
  }
  final safe = <String, Object?>{
    'buildLabel': 'plan031-display-lease-20260921',
  };
  for (final entry in integerBounds.entries) {
    final value = raw[entry.key];
    if (value is! int || value < entry.value.$1 || value > entry.value.$2) {
      throw const FormatException('diagnostic_integer');
    }
    safe[entry.key] = value;
  }
  for (final key in booleans) {
    if (raw[key] is! bool) throw const FormatException('diagnostic_boolean');
    safe[key] = raw[key];
  }
  final readiness = raw['lastReadiness'];
  if (readiness != null) {
    decodeSecurePlatformReadinessSnapshot(
      readiness,
      expectedPlatform: SecureCommunicationPlatform.android,
    );
  }
  safe['lastReadiness'] = readiness;
  final events = raw['events'];
  if (events is! List ||
      events.length > 32 ||
      events.any((e) => e is! int || e < 0 || e > 6)) {
    throw const FormatException('diagnostic_events');
  }
  safe['events'] = events;
  return const JsonEncoder.withIndent('  ').convert(safe);
}
