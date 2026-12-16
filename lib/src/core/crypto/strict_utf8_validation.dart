/// Allocation-free validation for strings that will cross a strict UTF-8
/// boundary.
///
/// Dart's default UTF-8 encoder replaces unpaired UTF-16 surrogates. Crypto
/// inputs must reject those values so two distinct malformed credentials can
/// never collapse to the same replacement-character byte sequence.
abstract final class StrictUtf8Validation {
  static int encodedLength(String value, {int? maximumBytes}) {
    if (maximumBytes != null && maximumBytes < 0) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    if (maximumBytes != null && value.length > maximumBytes) {
      throw const StrictUtf8ResourceLimitException();
    }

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
          throw const MalformedUtf16Exception();
        }
        final next = value.codeUnitAt(index + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          throw const MalformedUtf16Exception();
        }
        encodedBytes = 4;
        index += 1;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        throw const MalformedUtf16Exception();
      }
      if (maximumBytes != null && utf8Bytes > maximumBytes - encodedBytes) {
        throw const StrictUtf8ResourceLimitException();
      }
      utf8Bytes += encodedBytes;
    }
    return utf8Bytes;
  }
}

final class MalformedUtf16Exception implements Exception {
  const MalformedUtf16Exception();
}

final class StrictUtf8ResourceLimitException implements Exception {
  const StrictUtf8ResourceLimitException();
}
