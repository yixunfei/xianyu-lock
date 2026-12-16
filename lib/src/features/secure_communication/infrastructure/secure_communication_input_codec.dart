import 'dart:convert';
import 'dart:typed_data';

/// Decodes user-provided shareable protocol bytes without allowing an
/// unbounded text-to-binary allocation in the presentation layer.
final class SecureCommunicationEncodedInputCodec {
  const SecureCommunicationEncodedInputCodec._();

  static Uint8List decode(String value, {required int maximumBytes}) {
    if (maximumBytes <= 0) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    final trimmed = value.trim();
    if (trimmed.isEmpty || trimmed.length > maximumBytes * 2 + 8) {
      throw const FormatException(
        'input is empty or exceeds the admitted bound',
      );
    }
    if (trimmed.startsWith('cvt1.')) {
      return _decodeCanonicalBase64Url(trimmed.substring(5), maximumBytes);
    }
    final hex = trimmed.replaceAll(RegExp(r'\s+'), '');
    final hasOnlyHexCharacters = RegExp(r'^[0-9a-fA-F]+$').hasMatch(hex);
    if (hasOnlyHexCharacters && hex.length.isOdd) {
      throw const FormatException('hexadecimal input must contain full bytes');
    }
    if (hasOnlyHexCharacters) {
      return _bounded(<int>[
        for (var index = 0; index < hex.length; index += 2)
          int.parse(hex.substring(index, index + 2), radix: 16),
      ], maximumBytes);
    }
    if (trimmed != trimmed.replaceAll(RegExp(r'\s+'), '')) {
      throw const FormatException('base64url input cannot contain whitespace');
    }
    return _decodeCanonicalBase64Url(trimmed, maximumBytes);
  }

  static Uint8List _decodeCanonicalBase64Url(String encoded, int maximumBytes) {
    if (encoded.isEmpty ||
        !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(encoded) ||
        encoded.length % 4 == 1) {
      throw const FormatException('invalid canonical base64url input');
    }
    final bytes = base64Url.decode(base64Url.normalize(encoded));
    final canonical = base64Url.encode(bytes).replaceAll('=', '');
    if (canonical != encoded) {
      throw const FormatException('non-canonical base64url input');
    }
    return _bounded(bytes, maximumBytes);
  }

  static Uint8List _bounded(List<int> bytes, int maximumBytes) {
    if (bytes.isEmpty || bytes.length > maximumBytes) {
      throw const FormatException(
        'decoded input is outside the admitted bound',
      );
    }
    return Uint8List.fromList(bytes);
  }

  static String groupedHex(Uint8List bytes) {
    final encoded = bytes
        .map((value) => value.toRadixString(16).padLeft(2, '0'))
        .join();
    return <String>[
      for (var index = 0; index < encoded.length; index += 8)
        encoded.substring(index, (index + 8).clamp(0, encoded.length)),
    ].join(' ');
  }
}
