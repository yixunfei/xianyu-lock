enum CanonicalBase64Alphabet { standard, urlSafe }

enum CanonicalBase64Padding { required, forbidden }

enum CanonicalBase64Failure {
  empty,
  encodedLengthExceeded,
  invalidLength,
  invalidAlphabet,
  invalidPadding,
  decodedLengthExceeded,
  nonCanonicalTail,
}

final class CanonicalBase64Exception implements FormatException {
  const CanonicalBase64Exception(this.failure);

  final CanonicalBase64Failure failure;

  @override
  String get message => 'Canonical Base64 validation failed: ${failure.name}.';

  @override
  int? get offset => null;

  @override
  Object? get source => null;

  @override
  String toString() => message;
}

int canonicalBase64DecodedLength(
  String value, {
  required int maximumDecodedBytes,
  CanonicalBase64Alphabet alphabet = CanonicalBase64Alphabet.standard,
  CanonicalBase64Padding padding = CanonicalBase64Padding.required,
}) {
  if (maximumDecodedBytes <= 0) {
    throw ArgumentError.value(
      maximumDecodedBytes,
      'maximumDecodedBytes',
      'must be positive',
    );
  }
  if (value.isEmpty) {
    throw const CanonicalBase64Exception(CanonicalBase64Failure.empty);
  }
  final maximumCharacters = ((maximumDecodedBytes + 2) ~/ 3) * 4;
  if (value.length > maximumCharacters) {
    throw const CanonicalBase64Exception(
      CanonicalBase64Failure.encodedLengthExceeded,
    );
  }
  final remainder = value.length % 4;
  if ((padding == CanonicalBase64Padding.required && remainder != 0) ||
      (padding == CanonicalBase64Padding.forbidden && remainder == 1)) {
    throw const CanonicalBase64Exception(CanonicalBase64Failure.invalidLength);
  }

  var paddingCount = 0;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (_base64Sextet(codeUnit, alphabet) >= 0) {
      if (paddingCount != 0) {
        throw const CanonicalBase64Exception(
          CanonicalBase64Failure.invalidPadding,
        );
      }
      continue;
    }
    if (padding == CanonicalBase64Padding.forbidden) {
      throw const CanonicalBase64Exception(
        CanonicalBase64Failure.invalidAlphabet,
      );
    }
    if (codeUnit != 0x3d || index < value.length - 2) {
      throw const CanonicalBase64Exception(
        CanonicalBase64Failure.invalidPadding,
      );
    }
    paddingCount += 1;
    if (paddingCount > 2) {
      throw const CanonicalBase64Exception(
        CanonicalBase64Failure.invalidPadding,
      );
    }
  }

  final decodedBytes = padding == CanonicalBase64Padding.required
      ? (value.length ~/ 4) * 3 - paddingCount
      : (value.length * 6) ~/ 8;
  if (decodedBytes <= 0 || decodedBytes > maximumDecodedBytes) {
    throw const CanonicalBase64Exception(
      CanonicalBase64Failure.decodedLengthExceeded,
    );
  }

  final dataCharacters = value.length - paddingCount;
  final dataRemainder = dataCharacters % 4;
  final unusedBitMask = switch (dataRemainder) {
    2 => 0x0f,
    3 => 0x03,
    _ => 0,
  };
  if (unusedBitMask != 0) {
    final tailSextet = _base64Sextet(
      value.codeUnitAt(dataCharacters - 1),
      alphabet,
    );
    if (tailSextet < 0 || (tailSextet & unusedBitMask) != 0) {
      throw const CanonicalBase64Exception(
        CanonicalBase64Failure.nonCanonicalTail,
      );
    }
  }
  return decodedBytes;
}

int _base64Sextet(int codeUnit, CanonicalBase64Alphabet alphabet) {
  if (codeUnit >= 0x41 && codeUnit <= 0x5a) {
    return codeUnit - 0x41;
  }
  if (codeUnit >= 0x61 && codeUnit <= 0x7a) {
    return codeUnit - 0x61 + 26;
  }
  if (codeUnit >= 0x30 && codeUnit <= 0x39) {
    return codeUnit - 0x30 + 52;
  }
  return switch (alphabet) {
    CanonicalBase64Alphabet.standard => switch (codeUnit) {
      0x2b => 62,
      0x2f => 63,
      _ => -1,
    },
    CanonicalBase64Alphabet.urlSafe => switch (codeUnit) {
      0x2d => 62,
      0x5f => 63,
      _ => -1,
    },
  };
}
