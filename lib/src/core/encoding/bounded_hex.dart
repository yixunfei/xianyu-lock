import 'dart:typed_data';

enum BoundedHexCase { any, lowercase }

enum BoundedHexFailure {
  empty,
  encodedLengthExceeded,
  invalidLength,
  invalidCharacter,
  decodedLengthMismatch,
}

final class BoundedHexException implements FormatException {
  const BoundedHexException(this.failure);

  final BoundedHexFailure failure;

  @override
  String get message => 'Bounded hex validation failed: ${failure.name}.';

  @override
  int? get offset => null;

  @override
  Object? get source => null;

  @override
  String toString() => message;
}

int boundedHexDecodedLength(
  String value, {
  required int maximumDecodedBytes,
  int? exactDecodedBytes,
  BoundedHexCase letterCase = BoundedHexCase.any,
}) {
  if (maximumDecodedBytes <= 0) {
    throw ArgumentError.value(
      maximumDecodedBytes,
      'maximumDecodedBytes',
      'must be positive',
    );
  }
  if (exactDecodedBytes != null &&
      (exactDecodedBytes <= 0 || exactDecodedBytes > maximumDecodedBytes)) {
    throw ArgumentError.value(
      exactDecodedBytes,
      'exactDecodedBytes',
      'must be positive and no greater than maximumDecodedBytes',
    );
  }
  if (value.isEmpty) {
    throw const BoundedHexException(BoundedHexFailure.empty);
  }
  if (value.length > maximumDecodedBytes * 2) {
    throw const BoundedHexException(BoundedHexFailure.encodedLengthExceeded);
  }
  if (value.length.isOdd) {
    throw const BoundedHexException(BoundedHexFailure.invalidLength);
  }

  final decodedLength = value.length ~/ 2;
  if (exactDecodedBytes != null && decodedLength != exactDecodedBytes) {
    throw const BoundedHexException(BoundedHexFailure.decodedLengthMismatch);
  }
  for (var index = 0; index < value.length; index += 1) {
    if (_hexNibble(value.codeUnitAt(index), letterCase) < 0) {
      throw const BoundedHexException(BoundedHexFailure.invalidCharacter);
    }
  }
  return decodedLength;
}

Uint8List decodeBoundedHex(
  String value, {
  required int maximumDecodedBytes,
  int? exactDecodedBytes,
  BoundedHexCase letterCase = BoundedHexCase.any,
}) {
  final length = boundedHexDecodedLength(
    value,
    maximumDecodedBytes: maximumDecodedBytes,
    exactDecodedBytes: exactDecodedBytes,
    letterCase: letterCase,
  );
  final output = Uint8List(length);
  for (var index = 0; index < length; index += 1) {
    final inputOffset = index * 2;
    output[index] =
        (_hexNibble(value.codeUnitAt(inputOffset), letterCase) << 4) |
        _hexNibble(value.codeUnitAt(inputOffset + 1), letterCase);
  }
  return output;
}

Uint8List? tryDecodeBoundedHex(
  String value, {
  required int maximumDecodedBytes,
  int? exactDecodedBytes,
  BoundedHexCase letterCase = BoundedHexCase.any,
}) {
  try {
    return decodeBoundedHex(
      value,
      maximumDecodedBytes: maximumDecodedBytes,
      exactDecodedBytes: exactDecodedBytes,
      letterCase: letterCase,
    );
  } on BoundedHexException {
    return null;
  }
}

String encodeLowerHex(List<int> bytes) {
  final output = StringBuffer();
  for (final byte in bytes) {
    if (byte < 0 || byte > 0xff) {
      throw ArgumentError.value(byte, 'bytes', 'must contain byte values');
    }
    output.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return output.toString();
}

int _hexNibble(int codeUnit, BoundedHexCase letterCase) {
  if (codeUnit >= 0x30 && codeUnit <= 0x39) {
    return codeUnit - 0x30;
  }
  if (codeUnit >= 0x61 && codeUnit <= 0x66) {
    return codeUnit - 0x61 + 10;
  }
  if (letterCase == BoundedHexCase.any &&
      codeUnit >= 0x41 &&
      codeUnit <= 0x46) {
    return codeUnit - 0x41 + 10;
  }
  return -1;
}
