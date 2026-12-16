import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/encoding/bounded_hex.dart';
import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import 'crypto_extra_contracts.dart';
import 'crypto_extra_policy.dart';
import 'crypto_extra_primitives.dart';

@internal
mixin CryptoExtraHmac on CryptoExtraPrimitives {
  ToolboxCryptoHmacResult calculateHmac({
    required Uint8List inputBytes,
    required String secret,
    required ToolboxCryptoHmacAlgorithm algorithm,
  }) {
    if (inputBytes.isEmpty) {
      throw const ToolboxCryptoExtraException('Input bytes are empty.');
    }
    if (inputBytes.length > cryptoExtraMaxHmacInputBytes) {
      throw const ToolboxCryptoExtraException('Input is too large for HMAC.');
    }
    final expectedKeyBytes = validateHmacKeyTextResource(secret);
    Uint8List? keyBytes;
    try {
      // Encoding is deliberately after both the O(1) code-unit guard and the
      // bounded exact UTF-8 scan above. Recheck the produced byte count so a
      // future encoder behavior change cannot weaken the worker-side limit.
      keyBytes = cryptoExtraEncodeValidatedUtf8Owned(secret, expectedKeyBytes);
      if (keyBytes.length != expectedKeyBytes ||
          keyBytes.length > cryptoExtraMaxHmacKeyBytes) {
        throw const ToolboxCryptoExtraException('HMAC key is too large.');
      }
      final digest = cryptoExtraHmacBytes(
        algorithm: algorithm,
        key: keyBytes,
        bytes: inputBytes,
      );
      try {
        return ToolboxCryptoHmacResult(
          algorithm: algorithm,
          hex: cryptoExtraHexDigest(digest),
          base64: base64Encode(digest),
          inputBytes: inputBytes.length,
          keyBytes: keyBytes.length,
        );
      } finally {
        wipeSensitiveListBestEffort(digest);
      }
    } finally {
      final ownedKeyBytes = keyBytes;
      if (ownedKeyBytes != null) {
        wipeSensitiveListBestEffort(ownedKeyBytes);
      }
    }
  }

  bool isHmacDigestFormatValid({
    required String expected,
    required ToolboxCryptoHmacResult result,
  }) =>
      expected.length <= 4096 &&
      _decodeDigest(
            _compactDigest(expected),
            byteLength: _digestLength(result.algorithm),
          ) !=
          null;

  bool? hmacDigestMatches({
    required String expected,
    required ToolboxCryptoHmacResult result,
  }) {
    final normalizedExpected = _compactDigest(expected);
    if (normalizedExpected.isEmpty) {
      return null;
    }
    final expectedBytes = _decodeDigest(
      normalizedExpected,
      byteLength: _digestLength(result.algorithm),
    );
    if (expectedBytes == null) {
      return false;
    }
    final actual = tryDecodeBoundedHex(
      result.hex,
      maximumDecodedBytes: _digestLength(result.algorithm),
      exactDecodedBytes: _digestLength(result.algorithm),
    );
    return actual != null &&
        cryptoExtraConstantTimeBytesEquals(expectedBytes, actual);
  }

  int _digestLength(ToolboxCryptoHmacAlgorithm algorithm) {
    return switch (algorithm) {
      ToolboxCryptoHmacAlgorithm.sha1 => 20,
      ToolboxCryptoHmacAlgorithm.sha256 => 32,
      ToolboxCryptoHmacAlgorithm.sha512 => 64,
      ToolboxCryptoHmacAlgorithm.sm3 => 32,
    };
  }

  String _compactDigest(String value) {
    return value.replaceAll(RegExp(r'\s+'), '');
  }

  Uint8List? _decodeDigest(String value, {required int byteLength}) {
    if (value.length == byteLength * 2) {
      return tryDecodeBoundedHex(
        value,
        maximumDecodedBytes: byteLength,
        exactDecodedBytes: byteLength,
      );
    }
    final expectedBase64Length = ((byteLength + 2) ~/ 3) * 4;
    if (value.length != expectedBase64Length) {
      return null;
    }
    try {
      final decoded = Uint8List.fromList(base64Decode(value));
      return decoded.length == byteLength ? decoded : null;
    } on FormatException {
      return null;
    }
  }
}
