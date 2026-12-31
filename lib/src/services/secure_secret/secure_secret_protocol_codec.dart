import '../crypto_native/crypto_native.dart';
import '../secure_input/secure_input_models.dart';
import 'secure_secret_models.dart';

final class SecureSecretProtocolException implements Exception {
  const SecureSecretProtocolException(this.message);

  final String message;

  @override
  String toString() => 'Secure secret protocol error: $message';
}

ToolboxSecureSecretCapabilities decodeSecureSecretCapabilities(Object? value) {
  final map = _exactMap(
    value,
    const <String>{'protocolVersion', 'available', 'maxUtf8Bytes'},
    optionalKeys: const <String>{'diagnostic'},
  );
  _requireVersion(map);
  final available = map['available'];
  final maximum = _exactInt(map['maxUtf8Bytes']);
  if (available is! bool || maximum == null || maximum <= 0) {
    throw const SecureSecretProtocolException('Invalid capabilities fields.');
  }
  return ToolboxSecureSecretCapabilities(
    available: available,
    maximumUtf8Bytes: maximum,
    diagnostic: _decodeDiagnostic(map['diagnostic']),
  );
}

ToolboxSecureSecretResult decodeSecureSecretResult(Object? value) {
  final responseHandle = value is Map ? value['handle'] : null;
  var responseOwnsHandle = _isPositiveExactInt(responseHandle);
  try {
    final map = _exactMap(
      value,
      const <String>{
        'protocolVersion',
        'status',
        'handle',
        'utf16Length',
        'protection',
        'nativeCode',
      },
      optionalKeys: const <String>{'diagnostic'},
    );
    _requireVersion(map);
    final status = map['status'];
    if (status is! String) {
      throw const SecureSecretProtocolException('Missing result status.');
    }
    if (status == 'accepted') {
      if (map['diagnostic'] != null) {
        throw const SecureSecretProtocolException(
          'Accepted responses cannot include diagnostics.',
        );
      }
      return _decodeAccepted(
        map,
        onHandleConsumed: () => responseOwnsHandle = false,
      );
    }
    _discardUnexpectedHandle(responseHandle);
    responseOwnsHandle = false;
    final nativeCode = _nullableExactInt(map['nativeCode']);
    return ToolboxSecureSecretResult.outcome(
      switch (status) {
        'cancelled' => ToolboxSecureSecretStatus.cancelled,
        'busy' => ToolboxSecureSecretStatus.busy,
        'unavailable' => ToolboxSecureSecretStatus.unavailable,
        'lockUnavailable' => ToolboxSecureSecretStatus.lockUnavailable,
        'invalid' => ToolboxSecureSecretStatus.invalid,
        _ => throw SecureSecretProtocolException('Unknown status: $status.'),
      },
      nativeCode: nativeCode,
      diagnostic: _decodeDiagnostic(
        map['diagnostic'],
        expectedNativeCode: nativeCode,
        validateNativeCode: true,
      ),
    );
  } catch (_) {
    if (responseOwnsHandle) {
      _discardUnexpectedHandle(responseHandle);
    }
    rethrow;
  }
}

ToolboxSecureSecretActionResult decodeSecureSecretActionResult(Object? value) {
  final map = _exactMap(value, const <String>{
    'protocolVersion',
    'status',
    'nativeCode',
  });
  _requireVersion(map);
  final status = map['status'];
  if (status is! String) {
    throw const SecureSecretProtocolException('Missing action status.');
  }
  return ToolboxSecureSecretActionResult(
    status: switch (status) {
      'completed' => ToolboxSecureSecretActionStatus.completed,
      'clipboardUnconfirmed' =>
        ToolboxSecureSecretActionStatus.clipboardUnconfirmed,
      'cancelled' => ToolboxSecureSecretActionStatus.cancelled,
      'busy' => ToolboxSecureSecretActionStatus.busy,
      'unavailable' => ToolboxSecureSecretActionStatus.unavailable,
      'invalid' => ToolboxSecureSecretActionStatus.invalid,
      _ => throw SecureSecretProtocolException(
        'Unknown action status: $status.',
      ),
    },
    nativeCode: _nullableExactInt(map['nativeCode']),
  );
}

ToolboxSecureSecretPasteResult decodeSecureSecretPasteResult(Object? value) {
  final map = _exactMap(value, const <String>{
    'protocolVersion',
    'status',
    'utf8Length',
    'utf16Length',
    'scalarLength',
    'cursorScalarOffset',
    'nativeCode',
  });
  _requireVersion(map);
  final status = map['status'];
  if (status is! String) {
    throw const SecureSecretProtocolException('Missing paste status.');
  }
  final pasteStatus = switch (status) {
    'completed' => ToolboxSecureSecretPasteStatus.completed,
    'empty' => ToolboxSecureSecretPasteStatus.empty,
    'nonText' => ToolboxSecureSecretPasteStatus.nonText,
    'tooLarge' => ToolboxSecureSecretPasteStatus.tooLarge,
    'malformed' => ToolboxSecureSecretPasteStatus.malformed,
    'busy' => ToolboxSecureSecretPasteStatus.busy,
    'unavailable' => ToolboxSecureSecretPasteStatus.unavailable,
    'invalid' => ToolboxSecureSecretPasteStatus.invalid,
    _ => throw SecureSecretProtocolException('Unknown paste status: $status.'),
  };
  if (pasteStatus != ToolboxSecureSecretPasteStatus.completed) {
    if (map['utf8Length'] != null ||
        map['utf16Length'] != null ||
        map['scalarLength'] != null ||
        map['cursorScalarOffset'] != null) {
      throw const SecureSecretProtocolException(
        'Non-completed paste returned edit metadata.',
      );
    }
    return ToolboxSecureSecretPasteResult(
      status: pasteStatus,
      nativeCode: _nullableExactInt(map['nativeCode']),
    );
  }
  final utf8Length = _exactInt(map['utf8Length']);
  final utf16Length = _exactInt(map['utf16Length']);
  final scalarLength = _exactInt(map['scalarLength']);
  final cursor = _exactInt(map['cursorScalarOffset']);
  if (utf8Length == null ||
      utf16Length == null ||
      scalarLength == null ||
      cursor == null ||
      utf8Length < 0 ||
      utf16Length < 0 ||
      scalarLength < 0 ||
      cursor < 0 ||
      cursor > scalarLength ||
      map['nativeCode'] != null) {
    throw const SecureSecretProtocolException('Invalid paste edit metadata.');
  }
  return ToolboxSecureSecretPasteResult(
    status: pasteStatus,
    edit: SecureInputExternalEdit(
      utf8Length: utf8Length,
      utf16Length: utf16Length,
      unicodeScalarLength: scalarLength,
      cursorScalarOffset: cursor,
    ),
  );
}

ToolboxSecureSecretResult _decodeAccepted(
  Map<String, Object?> map, {
  required void Function() onHandleConsumed,
}) {
  final handle = _exactInt(map['handle']);
  final utf16Length = _exactInt(map['utf16Length']);
  final protectionCode = _exactInt(map['protection']);
  if (handle == null ||
      handle <= 0 ||
      utf16Length == null ||
      protectionCode == null) {
    throw const SecureSecretProtocolException('Invalid accepted result.');
  }
  late CryptoNativeMemoryProtection expectedProtection;
  try {
    expectedProtection = CryptoNativeMemoryProtection.fromCode(protectionCode);
  } on ArgumentError {
    throw const SecureSecretProtocolException(
      'Accepted credential protection is invalid.',
    );
  }
  onHandleConsumed();
  late CryptoNativeCredentialHandle credential;
  try {
    credential = CryptoNative.adoptNativeCredentialHandle(handle);
  } catch (_) {
    // Native adoption destroys invalid or stale handles before throwing.
    throw const SecureSecretProtocolException(
      'Accepted native credential handle is invalid.',
    );
  }
  if (credential.utf16Length != utf16Length ||
      credential.protection != expectedProtection) {
    credential.dispose();
    throw const SecureSecretProtocolException('Native metadata mismatch.');
  }
  return ToolboxSecureSecretResult.accepted(credential);
}

Map<String, Object?> _exactMap(
  Object? value,
  Set<String> expectedKeys, {
  Set<String> optionalKeys = const <String>{},
}) {
  if (value is! Map) {
    throw const SecureSecretProtocolException('Expected a map response.');
  }
  final map = <String, Object?>{};
  for (final entry in value.entries) {
    if (entry.key is! String) {
      throw const SecureSecretProtocolException('Non-string response key.');
    }
    map[entry.key! as String] = entry.value;
  }
  final allowedKeys = expectedKeys.union(optionalKeys);
  if (map.keys.toSet().difference(allowedKeys).isNotEmpty ||
      expectedKeys.difference(map.keys.toSet()).isNotEmpty) {
    throw const SecureSecretProtocolException('Unexpected response shape.');
  }
  return map;
}

ToolboxSecureInputDiagnostic? _decodeDiagnostic(
  Object? value, {
  int? expectedNativeCode,
  bool validateNativeCode = false,
}) {
  if (value == null) {
    return null;
  }
  final map = _exactMap(value, const <String>{
    'reason',
    'operation',
    'recoveryAction',
    'nativeCode',
  });
  final reasonName = map['reason'];
  final operation = map['operation'];
  final recoveryName = map['recoveryAction'];
  final nativeCode = _nullableExactInt(map['nativeCode']);
  if (reasonName is! String ||
      operation is! String ||
      operation.isEmpty ||
      operation.length > 96 ||
      !RegExp(r'^[a-z0-9_]+$').hasMatch(operation) ||
      recoveryName is! String ||
      validateNativeCode && nativeCode != expectedNativeCode) {
    throw const SecureSecretProtocolException('Invalid diagnostic fields.');
  }
  final reason = _enumByName(
    ToolboxSecureInputFailureReason.values,
    reasonName,
    field: 'diagnostic reason',
  );
  final recovery = _enumByName(
    ToolboxSecureInputRecoveryAction.values,
    recoveryName,
    field: 'diagnostic recovery action',
  );
  return ToolboxSecureInputDiagnostic(
    reason: reason,
    operation: operation,
    recoveryAction: recovery,
    nativeCode: nativeCode,
  );
}

T _enumByName<T extends Enum>(
  List<T> values,
  String name, {
  required String field,
}) {
  for (final value in values) {
    if (value.name == name) {
      return value;
    }
  }
  throw SecureSecretProtocolException('Unknown $field: $name.');
}

void _requireVersion(Map<String, Object?> map) {
  if (_exactInt(map['protocolVersion']) != toolboxSecureSecretProtocolVersion) {
    throw const SecureSecretProtocolException('Protocol version mismatch.');
  }
}

void _discardUnexpectedHandle(Object? value) {
  final handle = _exactInt(value);
  if (handle == null || handle <= 0) {
    return;
  }
  try {
    CryptoNative.adoptNativeCredentialHandle(handle).dispose();
  } catch (_) {
    // Adoption destroys malformed or incorrectly typed handles.
  }
}

int? _nullableExactInt(Object? value) {
  if (value == null) {
    return null;
  }
  final result = _exactInt(value);
  if (result == null) {
    throw const SecureSecretProtocolException(
      'Expected an integer or null field.',
    );
  }
  return result;
}

int? _exactInt(Object? value) => switch (value) {
  int number => number,
  _ => null,
};

bool _isPositiveExactInt(Object? value) {
  final handle = _exactInt(value);
  return handle != null && handle > 0;
}
