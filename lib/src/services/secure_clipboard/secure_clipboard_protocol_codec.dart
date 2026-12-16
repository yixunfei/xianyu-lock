import 'secure_clipboard_models.dart';

final class SecureClipboardProtocolCodec {
  const SecureClipboardProtocolCodec();

  ToolboxSecureClipboardCapabilities parseCapabilities(Object? raw) {
    final map = _stringKeyedMap(raw);
    if (_requiredInt(map, 'protocolVersion') !=
        toolboxSecureClipboardProtocolVersion) {
      throw const FormatException('Clipboard protocol mismatch.');
    }
    final sensitiveWriteAvailable = _requiredBool(
      map,
      'sensitiveWriteAvailable',
    );
    final ordinaryOwnedWriteAvailable = _requiredBool(
      map,
      'ordinaryOwnedWriteAvailable',
    );
    final maximumTtlSeconds = _requiredInt(map, 'maximumTtlSeconds');
    final maximumUtf8Bytes = _requiredInt(map, 'maximumUtf8Bytes');
    if (maximumTtlSeconds <= 0 ||
        maximumTtlSeconds > toolboxSecureClipboardMaximumTtlSeconds ||
        maximumUtf8Bytes <= 0 ||
        maximumUtf8Bytes > toolboxSecureClipboardMaximumUtf8Bytes) {
      throw const FormatException('Clipboard capability bounds are invalid.');
    }
    return ToolboxSecureClipboardCapabilities(
      platformHintsAvailable: sensitiveWriteAvailable,
      nativeOrdinaryOwnedWriteAvailable: ordinaryOwnedWriteAvailable,
      maximumTtlSeconds: maximumTtlSeconds,
      maximumUtf8Bytes: maximumUtf8Bytes,
    );
  }

  ToolboxClipboardWriteResult parseWriteResult(
    Object? raw, {
    required ToolboxClipboardWriteStatus expectedStatus,
  }) {
    try {
      final map = _stringKeyedMap(raw);
      if (_requiredInt(map, 'protocolVersion') !=
          toolboxSecureClipboardProtocolVersion) {
        return const ToolboxClipboardWriteResult.indeterminate();
      }
      final rawStatus = map['status'];
      if (rawStatus == 'knownNotWritten') {
        if (map['ownershipId'] == null && map['cleanupScheduled'] == false) {
          return const ToolboxClipboardWriteResult.knownNotWritten();
        }
        return const ToolboxClipboardWriteResult.indeterminate();
      }
      if (rawStatus == 'indeterminate') {
        return _parseIndeterminate(map);
      }
      final parsedStatus = switch (rawStatus) {
        'writtenWithPlatformHints' =>
          ToolboxClipboardWriteStatus.writtenWithPlatformHints,
        'writtenOrdinary' => ToolboxClipboardWriteStatus.writtenOrdinary,
        _ => null,
      };
      if (parsedStatus == null || parsedStatus != expectedStatus) {
        return const ToolboxClipboardWriteResult.indeterminate();
      }
      final ownershipId = map['ownershipId'];
      final cleanupScheduled = map['cleanupScheduled'];
      if (ownershipId is! String ||
          !_isValidOwnershipId(ownershipId) ||
          cleanupScheduled is! bool) {
        return const ToolboxClipboardWriteResult.indeterminate();
      }
      return ToolboxClipboardWriteResult(
        status: parsedStatus,
        cleanupScheduled: cleanupScheduled,
        ownership: ToolboxClipboardOwnership.internal(
          id: ownershipId,
          native: true,
        ),
      );
    } on Object {
      return const ToolboxClipboardWriteResult.indeterminate();
    }
  }

  ToolboxClipboardWriteResult _parseIndeterminate(Map<String, Object?> map) {
    final ownershipId = map['ownershipId'];
    final cleanupScheduled = map['cleanupScheduled'];
    if (ownershipId == null && cleanupScheduled == false) {
      return const ToolboxClipboardWriteResult.indeterminate();
    }
    if (ownershipId is String &&
        _isValidOwnershipId(ownershipId) &&
        cleanupScheduled is bool) {
      return ToolboxClipboardWriteResult.indeterminate(
        ownership: ToolboxClipboardOwnership.internal(
          id: ownershipId,
          native: true,
        ),
        cleanupScheduled: cleanupScheduled,
      );
    }
    return const ToolboxClipboardWriteResult.indeterminate();
  }

  void parseClearResult(Object? raw, {required String expectedOwnershipId}) {
    final map = _stringKeyedMap(raw);
    if (_requiredInt(map, 'protocolVersion') !=
        toolboxSecureClipboardProtocolVersion) {
      throw const FormatException('Clipboard clear protocol mismatch.');
    }
    final status = map['status'];
    final ownershipId = map['ownershipId'];
    if ((status != 'cleared' &&
            status != 'ownershipMismatch' &&
            status != 'indeterminate') ||
        ownershipId != expectedOwnershipId) {
      throw const FormatException('Clipboard clear response is invalid.');
    }
  }

  bool isValidRequestId(String value) {
    if (value.length < toolboxSecureClipboardMinimumRequestIdLength ||
        value.length > toolboxSecureClipboardMaximumRequestIdLength) {
      return false;
    }
    return _isValidIdCharacters(value);
  }

  bool _isValidOwnershipId(String value) {
    return value.length >= 16 &&
        value.length <= 128 &&
        _isValidIdCharacters(value);
  }

  bool _isValidIdCharacters(String value) {
    for (final codeUnit in value.codeUnits) {
      final isAsciiAlphaNumeric =
          codeUnit >= 0x30 && codeUnit <= 0x39 ||
          codeUnit >= 0x41 && codeUnit <= 0x5a ||
          codeUnit >= 0x61 && codeUnit <= 0x7a;
      if (!isAsciiAlphaNumeric && codeUnit != 0x2d && codeUnit != 0x5f) {
        return false;
      }
    }
    return true;
  }

  Map<String, Object?> _stringKeyedMap(Object? raw) {
    if (raw is! Map) {
      throw const FormatException('Clipboard response is not a map.');
    }
    final result = <String, Object?>{};
    for (final entry in raw.entries) {
      if (entry.key is! String) {
        throw const FormatException('Clipboard response key is invalid.');
      }
      result[entry.key! as String] = entry.value;
    }
    return result;
  }

  int _requiredInt(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is int) {
      return value;
    }
    throw const FormatException('Clipboard integer field is invalid.');
  }

  bool _requiredBool(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is bool) {
      return value;
    }
    throw const FormatException('Clipboard boolean field is invalid.');
  }
}
