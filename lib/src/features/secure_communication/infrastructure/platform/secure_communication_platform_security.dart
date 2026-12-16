import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../domain/platform_security_capability_models.dart';

abstract interface class SecureCommunicationPlatformSecurityPort {
  Future<SecurePlatformSecuritySnapshot> probe();

  Future<SecurePlatformReadinessSnapshot> readiness();
}

final class SecureCommunicationPlatformSecurityProtocolException
    implements Exception {
  const SecureCommunicationPlatformSecurityProtocolException(this.operation);

  final String operation;

  @override
  String toString() =>
      'Secure communication platform security protocol rejected: $operation';
}

final class MethodChannelSecureCommunicationPlatformSecurity
    implements SecureCommunicationPlatformSecurityPort {
  MethodChannelSecureCommunicationPlatformSecurity({
    MethodChannel? channel,
    TargetPlatform? platformForTesting,
    this.probeTimeout = const Duration(seconds: 5),
  }) : _channel = channel ?? const MethodChannel(channelName),
       _platform = _currentPlatform(platformForTesting) {
    if (probeTimeout <= Duration.zero) {
      throw ArgumentError.value(probeTimeout, 'probeTimeout');
    }
  }

  static const String channelName =
      'app.vocabulary.cipher_vault_toolbox/secure_communication_platform_security';

  final MethodChannel _channel;
  final SecureCommunicationPlatform _platform;
  final Duration probeTimeout;

  @override
  Future<SecurePlatformSecuritySnapshot> probe() async {
    if (_platform == SecureCommunicationPlatform.linux ||
        _platform == SecureCommunicationPlatform.unsupported) {
      return SecurePlatformSecuritySnapshot.unavailable(
        platform: _platform,
        state: SecurePlatformCapabilityState.unavailable,
        reason: SecurePlatformCapabilityReason.platformUnsupported,
      );
    }
    try {
      final response = await _channel
          .invokeMethod<Object?>('probe', const <String, Object?>{
            'protocolVersion':
                secureCommunicationPlatformSecurityProtocolVersion,
          })
          .timeout(probeTimeout);
      return decodeSecurePlatformSecuritySnapshot(
        response,
        expectedPlatform: _platform,
      );
    } on MissingPluginException {
      return _unavailable(SecurePlatformCapabilityReason.pluginUnavailable);
    } on SecureCommunicationPlatformSecurityProtocolException {
      return _unavailable(SecurePlatformCapabilityReason.protocolRejected);
    } on FormatException {
      return _unavailable(SecurePlatformCapabilityReason.protocolRejected);
    } on PlatformException {
      return _unavailable(SecurePlatformCapabilityReason.probeFailed);
    } on Object {
      return _unavailable(SecurePlatformCapabilityReason.probeFailed);
    }
  }

  @override
  Future<SecurePlatformReadinessSnapshot> readiness() async {
    if (_platform != SecureCommunicationPlatform.android) {
      return SecurePlatformReadinessSnapshot.unavailable(
        platform: _platform,
        reason:
            _platform == SecureCommunicationPlatform.linux ||
                _platform == SecureCommunicationPlatform.unsupported
            ? SecurePlatformCapabilityReason.platformUnsupported
            : SecurePlatformCapabilityReason.notIntegrated,
      );
    }
    try {
      final response = await _channel
          .invokeMethod<Object?>('readiness', const <String, Object?>{
            'protocolVersion':
                secureCommunicationPlatformSecurityProtocolVersion,
          })
          .timeout(probeTimeout);
      return decodeSecurePlatformReadinessSnapshot(
        response,
        expectedPlatform: _platform,
      );
    } on MissingPluginException {
      return _unavailableReadiness(
        SecurePlatformCapabilityReason.pluginUnavailable,
      );
    } on SecureCommunicationPlatformSecurityProtocolException {
      return _unavailableReadiness(
        SecurePlatformCapabilityReason.protocolRejected,
      );
    } on FormatException {
      return _unavailableReadiness(
        SecurePlatformCapabilityReason.protocolRejected,
      );
    } on PlatformException {
      return _unavailableReadiness(SecurePlatformCapabilityReason.probeFailed);
    } on Object {
      return _unavailableReadiness(SecurePlatformCapabilityReason.probeFailed);
    }
  }

  SecurePlatformSecuritySnapshot _unavailable(
    SecurePlatformCapabilityReason reason,
  ) => SecurePlatformSecuritySnapshot.unavailable(
    platform: _platform,
    reason: reason,
  );

  SecurePlatformReadinessSnapshot _unavailableReadiness(
    SecurePlatformCapabilityReason reason,
  ) => SecurePlatformReadinessSnapshot.unavailable(
    platform: _platform,
    reason: reason,
  );
}

SecurePlatformSecuritySnapshot decodeSecurePlatformSecuritySnapshot(
  Object? value, {
  required SecureCommunicationPlatform expectedPlatform,
}) {
  final map = _exactMap(value, const <String>{
    'protocolVersion',
    'platform',
    'protectedDisplay',
    'nativeSecretHandles',
    'deviceKeyWrapping',
    'encryptedRecordStore',
    'exactRollbackCheckpoint',
    'nativePairingConfirmation',
  }, 'snapshot');
  final version = _exactInt(map['protocolVersion'], 'protocolVersion');
  if (version != secureCommunicationPlatformSecurityProtocolVersion) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'protocol_version',
    );
  }
  final platform = SecureCommunicationPlatform.fromWireName(
    _exactString(map['platform'], 'platform'),
  );
  if (platform != expectedPlatform) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'platform_mismatch',
    );
  }
  final snapshot = SecurePlatformSecuritySnapshot(
    platform: platform,
    protectedDisplay: _decodePrimitive(
      map['protectedDisplay'],
      'protectedDisplay',
    ),
    nativeSecretHandles: _decodePrimitive(
      map['nativeSecretHandles'],
      'nativeSecretHandles',
    ),
    deviceKeyWrapping: _decodePrimitive(
      map['deviceKeyWrapping'],
      'deviceKeyWrapping',
    ),
    encryptedRecordStore: _decodePrimitive(
      map['encryptedRecordStore'],
      'encryptedRecordStore',
    ),
    exactRollbackCheckpoint: _decodePrimitive(
      map['exactRollbackCheckpoint'],
      'exactRollbackCheckpoint',
    ),
    nativePairingConfirmation: _decodePrimitive(
      map['nativePairingConfirmation'],
      'nativePairingConfirmation',
    ),
  );
  if (!snapshot.structurallyValid) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'contradictory_snapshot',
    );
  }
  return snapshot;
}

SecurePlatformReadinessSnapshot decodeSecurePlatformReadinessSnapshot(
  Object? value, {
  required SecureCommunicationPlatform expectedPlatform,
}) {
  final map = _exactMap(value, const <String>{
    'protocolVersion',
    'platform',
    'overallState',
    'riskProfile',
    'deviceKey',
    'rollbackCheckpoint',
    'encryptedStore',
    'identityReopen',
    'mlsProvider',
    'protectedIo',
    'protectedDisplay',
    'nativeSecretHandles',
    'nativePairingConfirmation',
    'nativeErrorCode',
  }, 'readiness');
  final version = _exactInt(map['protocolVersion'], 'protocolVersion');
  if (version != secureCommunicationPlatformSecurityProtocolVersion) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'protocol_version',
    );
  }
  final platform = SecureCommunicationPlatform.fromWireName(
    _exactString(map['platform'], 'platform'),
  );
  if (platform != expectedPlatform) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'platform_mismatch',
    );
  }
  final nativeErrorCode = _exactInt(map['nativeErrorCode'], 'nativeErrorCode');
  if (nativeErrorCode < 0 || nativeErrorCode > 255) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'native_error_code',
    );
  }
  final snapshot = SecurePlatformReadinessSnapshot(
    platform: platform,
    overallState: SecurePlatformReadinessOverallState.fromWireName(
      _exactString(map['overallState'], 'overallState'),
    ),
    riskProfile: SecurePlatformRiskProfile.fromWireName(
      _exactString(map['riskProfile'], 'riskProfile'),
    ),
    deviceKey: _decodePrimitive(map['deviceKey'], 'deviceKey'),
    rollbackCheckpoint: _decodePrimitive(
      map['rollbackCheckpoint'],
      'rollbackCheckpoint',
    ),
    encryptedStore: _decodePrimitive(map['encryptedStore'], 'encryptedStore'),
    identityReopen: _decodePrimitive(map['identityReopen'], 'identityReopen'),
    mlsProvider: _decodePrimitive(map['mlsProvider'], 'mlsProvider'),
    protectedIo: _decodePrimitive(map['protectedIo'], 'protectedIo'),
    protectedDisplay: _decodePrimitive(
      map['protectedDisplay'],
      'protectedDisplay',
    ),
    nativeSecretHandles: _decodePrimitive(
      map['nativeSecretHandles'],
      'nativeSecretHandles',
    ),
    nativePairingConfirmation: _decodePrimitive(
      map['nativePairingConfirmation'],
      'nativePairingConfirmation',
    ),
    nativeErrorCode: nativeErrorCode,
  );
  final stateMatches =
      snapshot.strictV1Ready ==
      (snapshot.overallState == SecurePlatformReadinessOverallState.ready);
  final profileMatches =
      snapshot.overallState == SecurePlatformReadinessOverallState.ready
      ? snapshot.riskProfile == SecurePlatformRiskProfile.strictV1
      : snapshot.riskProfile == SecurePlatformRiskProfile.diagnosticOnly;
  if (!stateMatches || !profileMatches) {
    throw const SecureCommunicationPlatformSecurityProtocolException(
      'contradictory_readiness',
    );
  }
  return snapshot;
}

SecurePlatformPrimitiveCapability _decodePrimitive(
  Object? value,
  String operation,
) {
  final map = _exactMap(value, const <String>{
    'state',
    'reasonCode',
  }, operation);
  final capability = SecurePlatformPrimitiveCapability(
    state: SecurePlatformCapabilityState.fromWireName(
      _exactString(map['state'], '$operation.state'),
    ),
    reason: SecurePlatformCapabilityReason.fromWireName(
      _exactString(map['reasonCode'], '$operation.reasonCode'),
    ),
  );
  if (!capability.structurallyValid) {
    throw SecureCommunicationPlatformSecurityProtocolException(operation);
  }
  return capability;
}

Map<Object?, Object?> _exactMap(
  Object? value,
  Set<String> expectedKeys,
  String operation,
) {
  if (value is! Map<Object?, Object?> || value.length != expectedKeys.length) {
    throw SecureCommunicationPlatformSecurityProtocolException(operation);
  }
  final keys = <String>{};
  for (final key in value.keys) {
    if (key is! String || !keys.add(key)) {
      throw SecureCommunicationPlatformSecurityProtocolException(operation);
    }
  }
  if (!setEquals(keys, expectedKeys)) {
    throw SecureCommunicationPlatformSecurityProtocolException(operation);
  }
  return value;
}

int _exactInt(Object? value, String operation) {
  if (value is int) {
    return value;
  }
  throw SecureCommunicationPlatformSecurityProtocolException(operation);
}

String _exactString(Object? value, String operation) {
  if (value is String && value.isNotEmpty && value.length <= 64) {
    return value;
  }
  throw SecureCommunicationPlatformSecurityProtocolException(operation);
}

SecureCommunicationPlatform _currentPlatform(TargetPlatform? override) {
  if (kIsWeb) {
    return SecureCommunicationPlatform.unsupported;
  }
  return switch (override ?? defaultTargetPlatform) {
    TargetPlatform.android => SecureCommunicationPlatform.android,
    TargetPlatform.iOS => SecureCommunicationPlatform.ios,
    TargetPlatform.windows => SecureCommunicationPlatform.windows,
    TargetPlatform.macOS => SecureCommunicationPlatform.macos,
    TargetPlatform.linux => SecureCommunicationPlatform.linux,
    TargetPlatform.fuchsia => SecureCommunicationPlatform.unsupported,
  };
}
