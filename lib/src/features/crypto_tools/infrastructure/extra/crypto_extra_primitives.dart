import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import 'crypto_extra_base.dart';
import 'crypto_extra_contracts.dart';
import 'crypto_extra_resource_validation.dart';

@internal
abstract class CryptoExtraPrimitives extends CryptoExtraBase
    with CryptoExtraResourceValidation {
  @override
  Uint8List cryptoExtraEncodeValidatedUtf8Owned(
    String value,
    int expectedBytes,
  ) {
    final output = Uint8List(expectedBytes);
    var offset = 0;
    for (var index = 0; index < value.length; index += 1) {
      var codePoint = value.codeUnitAt(index);
      if (codePoint >= 0xd800 && codePoint <= 0xdbff) {
        final low = value.codeUnitAt(index + 1);
        codePoint = 0x10000 + ((codePoint - 0xd800) << 10) + (low - 0xdc00);
        index += 1;
      }
      if (codePoint <= 0x7f) {
        output[offset++] = codePoint;
      } else if (codePoint <= 0x7ff) {
        output[offset++] = 0xc0 | (codePoint >> 6);
        output[offset++] = 0x80 | (codePoint & 0x3f);
      } else if (codePoint <= 0xffff) {
        output[offset++] = 0xe0 | (codePoint >> 12);
        output[offset++] = 0x80 | ((codePoint >> 6) & 0x3f);
        output[offset++] = 0x80 | (codePoint & 0x3f);
      } else {
        output[offset++] = 0xf0 | (codePoint >> 18);
        output[offset++] = 0x80 | ((codePoint >> 12) & 0x3f);
        output[offset++] = 0x80 | ((codePoint >> 6) & 0x3f);
        output[offset++] = 0x80 | (codePoint & 0x3f);
      }
    }
    if (offset != expectedBytes) {
      wipeSensitiveListBestEffort(output);
      throw StateError('Validated UTF-8 length changed during encoding.');
    }
    return output;
  }

  Uint8List cryptoExtraHmacBytes({
    required ToolboxCryptoHmacAlgorithm algorithm,
    required Uint8List key,
    required List<int> bytes,
  }) {
    final nativeAlgorithm = switch (algorithm) {
      ToolboxCryptoHmacAlgorithm.sha1 => CryptoNativeHmacAlgorithm.sha1,
      ToolboxCryptoHmacAlgorithm.sha256 => CryptoNativeHmacAlgorithm.sha256,
      ToolboxCryptoHmacAlgorithm.sha512 => CryptoNativeHmacAlgorithm.sha512,
      ToolboxCryptoHmacAlgorithm.sm3 => CryptoNativeHmacAlgorithm.sm3,
    };
    final input = bytes is Uint8List ? bytes : Uint8List.fromList(bytes);
    try {
      return CryptoNative.hmac(
        algorithm: nativeAlgorithm,
        key: key,
        input: input,
      );
    } on Object {
      throw const ToolboxCryptoExtraException('HMAC calculation failed.');
    } finally {
      if (!identical(input, bytes)) {
        wipeSensitiveListBestEffort(input);
      }
    }
  }

  Uint8List cryptoExtraRandomBytes(int length, math.Random random) {
    final bytes = Uint8List(length);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = random.nextInt(256);
    }
    return bytes;
  }

  Uint8List cryptoExtraUint32Bytes(int value) {
    return Uint8List.fromList(<int>[
      (value >> 24) & 0xff,
      (value >> 16) & 0xff,
      (value >> 8) & 0xff,
      value & 0xff,
    ]);
  }

  int cryptoExtraReadUint32(Uint8List bytes, int offset) {
    return (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
  }

  String cryptoExtraHexDigest(List<int> bytes) {
    final buffer = StringBuffer();
    for (final byte in bytes) {
      buffer.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return buffer.toString();
  }

  @pragma('vm:never-inline')
  bool cryptoExtraConstantTimeBytesEquals(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var diff = 0;
    for (var index = 0; index < left.length; index += 1) {
      diff |= left[index] ^ right[index];
    }
    return diff == 0;
  }

  bool cryptoExtraConstantTimeAsciiEquals(String left, String right) {
    return cryptoExtraConstantTimeBytesEquals(
      ascii.encode(left),
      ascii.encode(right),
    );
  }

  String cryptoExtraBase64UrlNoPadding(List<int> bytes) {
    return base64UrlEncode(bytes).replaceAll('=', '');
  }
}
