import 'dart:math' as math;

import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../domain/content_media_limits.dart';

const int _numericFieldMaxCharacters = 16;

int validateContentMediaTextResource(
  String value, {
  int maximumBytes = contentMediaMaxTextUtf8Bytes,
  void Function()? onExactScanForTesting,
}) {
  if (maximumBytes <= 0 || maximumBytes > contentMediaMaxTextUtf8Bytes) {
    throw ArgumentError.value(maximumBytes, 'maximumBytes');
  }
  if (value.length > maximumBytes) {
    throw const ToolboxContentMediaException(
      'Encrypted envelope is too large for media encoding.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  onExactScanForTesting?.call();
  var utf8Bytes = 0;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    var encodedBytes = 3;
    if (codeUnit <= 0x7f) {
      encodedBytes = 1;
    } else if (codeUnit <= 0x7ff) {
      encodedBytes = 2;
    } else if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw const ToolboxContentMediaException(
          'Content text contains invalid Unicode.',
        );
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const ToolboxContentMediaException(
          'Content text contains invalid Unicode.',
        );
      }
      encodedBytes = 4;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const ToolboxContentMediaException(
        'Content text contains invalid Unicode.',
      );
    }
    if (utf8Bytes > maximumBytes - encodedBytes) {
      throw const ToolboxContentMediaException(
        'Encrypted envelope is too large for media encoding.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    utf8Bytes += encodedBytes;
  }
  return utf8Bytes;
}

int contentMediaTextUtf8UpperBound(String value, {required int maximumBytes}) {
  if (maximumBytes <= 0 || maximumBytes > contentMediaMaxTextUtf8Bytes) {
    throw ArgumentError.value(maximumBytes, 'maximumBytes');
  }
  if (value.length > maximumBytes) {
    throw const ToolboxContentMediaException(
      'Encrypted envelope is too large for media encoding.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  return math.min(maximumBytes, value.length * 3);
}

int parseContentMediaAsciiDecimal(
  String raw, {
  required int minimum,
  required int maximum,
  required String errorMessage,
}) {
  if (raw.isEmpty || raw.length > _numericFieldMaxCharacters) {
    throw ToolboxContentMediaException(errorMessage);
  }
  final normalized = raw.trim();
  if (normalized.isEmpty || normalized.length > _numericFieldMaxCharacters) {
    throw ToolboxContentMediaException(errorMessage);
  }
  for (var index = 0; index < normalized.length; index += 1) {
    final codeUnit = normalized.codeUnitAt(index);
    if (codeUnit < 0x30 || codeUnit > 0x39) {
      throw ToolboxContentMediaException(errorMessage);
    }
  }
  final parsed = int.tryParse(normalized);
  if (parsed == null || parsed < minimum || parsed > maximum) {
    throw ToolboxContentMediaException(errorMessage);
  }
  return parsed;
}

String validateContentMediaNetworkUrlResource(
  String raw, {
  String invalidMessage = 'Network image URL is invalid.',
  String emptyMessage = 'Network image URL is empty.',
}) {
  if (raw.length > contentMediaMaxNetworkUrlCharacters) {
    throw ToolboxContentMediaException(invalidMessage);
  }
  final normalized = raw.trim();
  if (normalized.isEmpty) {
    throw ToolboxContentMediaException(emptyMessage);
  }
  for (var index = 0; index < normalized.length; index += 1) {
    final codeUnit = normalized.codeUnitAt(index);
    if (codeUnit < 0x21 || codeUnit > 0x7e) {
      throw ToolboxContentMediaException(invalidMessage);
    }
  }
  return normalized;
}

int validateContentMediaTextResourceForTesting(
  String value, {
  int maximumBytes = contentMediaMaxTextUtf8Bytes,
}) => validateContentMediaTextResource(value, maximumBytes: maximumBytes);

int validateContentMediaAttemptLimitForTesting(
  String raw, {
  required bool decryptLimit,
}) => parseContentMediaAsciiDecimal(
  raw,
  minimum: 0,
  maximum: decryptLimit ? 999 : 99,
  errorMessage: 'Content media session limit is invalid.',
);

int validateContentMediaKeyFileLengthForTesting(String raw) =>
    parseContentMediaAsciiDecimal(
      raw,
      minimum: 32,
      maximum: ToolboxCryptoService.maxKeyFileBytes,
      errorMessage: 'Content media key file length is invalid.',
    );

String validateContentMediaNetworkUrlResourceForTesting(String raw) =>
    validateContentMediaNetworkUrlResource(raw);

bool shouldCountContentMediaDecodeFailureForTesting(Object error) =>
    shouldCountContentMediaDecodeFailure(error);

bool shouldCountContentMediaDecodeFailure(Object error) {
  return error is ToolboxCryptoAuthenticationException;
}
