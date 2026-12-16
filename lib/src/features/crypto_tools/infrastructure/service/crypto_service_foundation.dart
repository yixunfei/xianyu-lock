import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/encoding/bounded_hex.dart';
import '../../../../core/security/sensitive_bytes.dart';

import '../../../../core/crypto/crypto_types.dart';
import '../../../../core/encoding/canonical_base64.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../symmetric_crypto_stage_engine.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceFoundation on CryptoServiceBase {
  Uint8List cryptoHashBytes(
    ToolboxCryptoHashAlgorithm algorithm,
    Uint8List bytes,
  ) {
    return CryptoNative.hash(algorithm: _nativeHash(algorithm), input: bytes);
  }

  String cryptoHmacHexSegments({
    required ToolboxCryptoMacAlgorithm algorithm,
    required CryptoNativeKeyHandle key,
    required List<Uint8List> segments,
    bool separators = false,
  }) {
    final digest = cryptoHmacBytesSegments(
      algorithm: algorithm,
      key: key,
      segments: segments,
      separators: separators,
    );
    try {
      return cryptoHexDigest(digest);
    } finally {
      cryptoWipeSensitive('hmac.result', digest);
    }
  }

  Uint8List cryptoHmacBytesSegments({
    required ToolboxCryptoMacAlgorithm algorithm,
    required CryptoNativeKeyHandle key,
    required List<Uint8List> segments,
    bool separators = false,
  }) {
    final framedSegments = <Uint8List>[];
    for (var index = 0; index < segments.length; index += 1) {
      framedSegments.add(segments[index]);
      if (separators && index + 1 < segments.length) {
        framedSegments.add(Uint8List(1));
      }
    }
    final input = cryptoJoinBytes(framedSegments);
    try {
      return CryptoNativeProtectedKey.hmac(
        algorithm: _nativeHmac(algorithm),
        key: key,
        input: input,
      );
    } finally {
      cryptoWipeSensitive('hmac.input', input);
    }
  }

  void cryptoDisposeKeyHandle(CryptoNativeKeyHandle? key) {
    key?.dispose();
  }

  CryptoNativeHashAlgorithm _nativeHash(
    ToolboxCryptoHashAlgorithm algorithm,
  ) => switch (algorithm) {
    ToolboxCryptoHashAlgorithm.md5 => CryptoNativeHashAlgorithm.md5,
    ToolboxCryptoHashAlgorithm.sha1 => CryptoNativeHashAlgorithm.sha1,
    ToolboxCryptoHashAlgorithm.sha256 => CryptoNativeHashAlgorithm.sha256,
    ToolboxCryptoHashAlgorithm.sha512 => CryptoNativeHashAlgorithm.sha512,
    ToolboxCryptoHashAlgorithm.sha3_256 => CryptoNativeHashAlgorithm.sha3_256,
    ToolboxCryptoHashAlgorithm.sha3_512 => CryptoNativeHashAlgorithm.sha3_512,
    ToolboxCryptoHashAlgorithm.blake2b256 =>
      CryptoNativeHashAlgorithm.blake2b256,
    ToolboxCryptoHashAlgorithm.blake2b512 =>
      CryptoNativeHashAlgorithm.blake2b512,
    ToolboxCryptoHashAlgorithm.whirlpool => CryptoNativeHashAlgorithm.whirlpool,
    ToolboxCryptoHashAlgorithm.sm3 => CryptoNativeHashAlgorithm.sm3,
  };

  CryptoNativeHmacAlgorithm _nativeHmac(ToolboxCryptoMacAlgorithm algorithm) =>
      switch (algorithm) {
        ToolboxCryptoMacAlgorithm.sha256 => CryptoNativeHmacAlgorithm.sha256,
        ToolboxCryptoMacAlgorithm.whirlpool =>
          CryptoNativeHmacAlgorithm.whirlpool,
        ToolboxCryptoMacAlgorithm.sm3 => CryptoNativeHmacAlgorithm.sm3,
      };

  Uint8List cryptoJoinBytes(List<List<int>> segments) {
    var length = 0;
    for (final segment in segments) {
      if (length > cryptoMaxEnvelopeBytes - segment.length) {
        throw const ToolboxCryptoException('Crypto envelope is too large.');
      }
      length += segment.length;
    }
    final output = Uint8List(length);
    var offset = 0;
    for (final segment in segments) {
      output.setRange(offset, offset + segment.length, segment);
      offset += segment.length;
    }
    return output;
  }

  int cryptoMacBytesLength(ToolboxCryptoMacAlgorithm algorithm) {
    return switch (algorithm) {
      ToolboxCryptoMacAlgorithm.sha256 => 32,
      ToolboxCryptoMacAlgorithm.whirlpool => 64,
      ToolboxCryptoMacAlgorithm.sm3 => 32,
    };
  }

  String cryptoPlaceholderBase64(int bytes) {
    return 'A' * (((bytes + 2) ~/ 3) * 4);
  }

  String cryptoPlaceholderHex(int bytes) {
    return '0' * (bytes * 2);
  }

  String? cryptoPlaceholderSignature(ToolboxCryptoSignatureMode mode) {
    return switch (mode) {
      ToolboxCryptoSignatureMode.none => null,
      ToolboxCryptoSignatureMode.mlDsa65 => 'A' * 5120,
      ToolboxCryptoSignatureMode.ecdsaSha256 => 'A' * 1536,
      ToolboxCryptoSignatureMode.sm2Sm3 => 'A' * 1536,
    };
  }

  bool cryptoSignatureModeMatchesAlgorithm(
    ToolboxCryptoSignatureMode mode,
    ToolboxCryptoAsymmetricAlgorithm algorithm,
  ) {
    return switch (mode) {
      ToolboxCryptoSignatureMode.none => false,
      ToolboxCryptoSignatureMode.mlDsa65 =>
        algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      ToolboxCryptoSignatureMode.ecdsaSha256 =>
        algorithm == ToolboxCryptoAsymmetricAlgorithm.ec,
      ToolboxCryptoSignatureMode.sm2Sm3 =>
        algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2,
    };
  }

  Uint8List cryptoEnvelopeSignatureInput({
    required Uint8List associatedData,
    required Uint8List cipherBytes,
    required String mac,
  }) {
    Uint8List lengthBytes(int value) => Uint8List.fromList(<int>[
      (value >> 24) & 0xff,
      (value >> 16) & 0xff,
      (value >> 8) & 0xff,
      value & 0xff,
    ]);

    final domain = ascii.encode('cipher-vault-envelope-signature-v1');
    final macBytes = ascii.encode(mac);
    final builder = BytesBuilder(copy: false)
      ..add(lengthBytes(domain.length))
      ..add(domain)
      ..add(lengthBytes(associatedData.length))
      ..add(associatedData)
      ..add(lengthBytes(cipherBytes.length))
      ..add(cipherBytes)
      ..add(lengthBytes(macBytes.length))
      ..add(macBytes);
    return builder.takeBytes();
  }

  ToolboxCryptoAlgorithm cryptoAlgorithmFromId(String id) {
    for (final algorithm in ToolboxCryptoAlgorithm.values) {
      if (algorithm.id == id) {
        return algorithm;
      }
    }
    throw const ToolboxCryptoException('Unsupported encryption algorithm.');
  }

  ToolboxCryptoStrength cryptoStrengthFromId(String id) {
    for (final strength in ToolboxCryptoStrength.values) {
      if (strength.id == id) {
        return strength;
      }
    }
    throw const ToolboxCryptoException('Unsupported encryption strength.');
  }

  ToolboxCryptoKeyBits cryptoKeyBitsFromValue(Object? value) {
    final bits = value is int
        ? value
        : value is String
        ? int.tryParse(value)
        : null;
    return switch (bits) {
      256 => ToolboxCryptoKeyBits.bits256,
      512 => ToolboxCryptoKeyBits.bits512,
      1024 => ToolboxCryptoKeyBits.bits1024,
      2048 => ToolboxCryptoKeyBits.bits2048,
      4096 => ToolboxCryptoKeyBits.bits4096,
      _ => throw const ToolboxCryptoException('Crypto envelope is invalid.'),
    };
  }

  ToolboxCryptoMacAlgorithm cryptoMacAlgorithmFromId(String id) {
    for (final algorithm in ToolboxCryptoMacAlgorithm.values) {
      if (algorithm.id == id) {
        return algorithm;
      }
    }
    throw const ToolboxCryptoException('Unsupported MAC algorithm.');
  }

  ToolboxCryptoSignatureMode cryptoSignatureModeFromId(String id) {
    for (final mode in ToolboxCryptoSignatureMode.values) {
      if (mode.id == id) {
        return mode;
      }
    }
    throw const ToolboxCryptoException('Unsupported signature algorithm.');
  }

  List<CryptoStage> cryptoValidateCurrentStageProfile({
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoKeyBits keyBits,
    required List<Map<String, Object?>> stageMaps,
  }) {
    if (keyBits != ToolboxCryptoKeyBits.bits256 ||
        stageMaps.isEmpty ||
        stageMaps.length > cryptoMaxStageCount) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }

    final stages = <CryptoStage>[];
    for (final stageMap in stageMaps) {
      if (!cryptoHasExactOrderedKeys(stageMap, const <String>[
        'id',
        'nonce',
        'keyBits',
      ])) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      final id = cryptoReadString(stageMap, 'id');
      final rawKeyBits = stageMap['keyBits'];
      final expectedKeyBits = id == 'sm4_gcm' ? 128 : 256;
      if (rawKeyBits is! int || rawKeyBits != expectedKeyBits) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      final stage = stageFromId(id, keyBytes: rawKeyBits ~/ 8);
      if (stage.id != id || stage.keyBytes * 8 != rawKeyBits) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      final nonce = cryptoReadCurrentBase64Exact(
        stageMap,
        'nonce',
        stage.nonceBytes,
      );
      cryptoWipeSensitive('decrypt.validatedStageNonce', nonce);
      stages.add(stage);
    }

    if (algorithm != ToolboxCryptoAlgorithm.customCascade) {
      final expected = stagesFor(algorithm, keyBits: keyBits);
      if (!sameStageSequence(stages, expected)) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
    }
    return stages;
  }

  bool cryptoHasExactOrderedKeys(
    Map<String, Object?> map,
    List<String> expected,
  ) {
    if (map.length != expected.length) {
      return false;
    }
    var index = 0;
    for (final key in map.keys) {
      if (key != expected[index]) {
        return false;
      }
      index += 1;
    }
    return true;
  }

  List<Map<String, Object?>> cryptoReadStages(Map<String, Object?> map) {
    final raw = map['stages'];
    if (raw is! List<Object?> ||
        raw.isEmpty ||
        raw.length > cryptoMaxStageCount) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return raw
        .map((item) {
          if (item is Map<String, Object?>) {
            return item;
          }
          throw const ToolboxCryptoException('Crypto envelope is invalid.');
        })
        .toList(growable: false);
  }

  String cryptoReadString(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is String) {
      return value;
    }
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }

  Uint8List cryptoReadCurrentBase64Exact(
    Map<String, Object?> map,
    String key,
    int expectedBytes,
  ) {
    final bytes = cryptoBase64ToBytes(
      cryptoReadString(map, key),
      maxBytes: expectedBytes,
    );
    if (bytes.length != expectedBytes) {
      cryptoWipeSensitive('decrypt.rejectedBase64', bytes);
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return bytes;
  }

  Uint8List cryptoBase64ToBytes(String value, {required int maxBytes}) {
    final expectedBytes = cryptoValidateCanonicalBase64Resource(
      value,
      maxBytes: maxBytes,
    );
    try {
      final bytes = base64Decode(value);
      if (bytes.length != expectedBytes || bytes.length > maxBytes) {
        wipeSensitiveListBestEffort(bytes);
        throw const ToolboxCryptoException('Crypto payload is invalid.');
      }
      return bytes;
    } on FormatException {
      throw const ToolboxCryptoException('Crypto payload is invalid.');
    }
  }

  int cryptoValidateCanonicalBase64Resource(
    String value, {
    required int maxBytes,
  }) {
    try {
      return canonicalBase64DecodedLength(value, maximumDecodedBytes: maxBytes);
    } on CanonicalBase64Exception catch (error) {
      if (error.failure == CanonicalBase64Failure.encodedLengthExceeded ||
          error.failure == CanonicalBase64Failure.decodedLengthExceeded) {
        throw const ToolboxCryptoException('Crypto payload is too large.');
      }
      throw const ToolboxCryptoException('Crypto payload is invalid.');
    }
  }

  int cryptoReadUint32(Uint8List bytes, int offset) {
    if (offset < 0 || offset + 4 > bytes.length) {
      throw const ToolboxCryptoException('Payload padding is invalid.');
    }
    return (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
  }

  int cryptoReadUint64(Uint8List bytes, int offset) {
    if (offset < 0 || offset + 8 > bytes.length) {
      throw const ToolboxCryptoException('Payload padding is invalid.');
    }
    var value = 0;
    for (var index = 0; index < 8; index += 1) {
      value = (value << 8) | bytes[offset + index];
    }
    return value;
  }

  int cryptoReadEnvelopeByte(Uint8List bytes, int offset) {
    if (offset < 0 || offset >= bytes.length) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return bytes[offset];
  }

  int cryptoReadEnvelopeUint32(Uint8List bytes, int offset) {
    if (offset < 0 || offset + 4 > bytes.length) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
  }

  Uint8List cryptoReadEnvelopeBytes(Uint8List bytes, int offset, int length) {
    if (length < 0 || offset < 0 || offset + length > bytes.length) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return Uint8List.sublistView(bytes, offset, offset + length);
  }

  Uint8List cryptoRandomBytes(int length) {
    final bytes = Uint8List(length);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = cryptoSecureRandom.nextInt(256);
    }
    return bytes;
  }

  void cryptoWipeSensitive(String label, Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    wipeSensitiveListBestEffort(bytes);
    onSensitiveBytesWiped?.call(label, bytes);
  }

  @pragma('vm:never-inline')
  bool cryptoConstantTimeBytesEquals(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var diff = 0;
    for (var index = 0; index < left.length; index += 1) {
      diff |= left[index] ^ right[index];
    }
    return diff == 0;
  }

  Uint8List? cryptoHexToBytes(String value, {required int byteLength}) =>
      tryDecodeBoundedHex(
        value,
        maximumDecodedBytes: byteLength,
        exactDecodedBytes: byteLength,
      );

  String cryptoHexDigest(List<int> bytes) {
    return encodeLowerHex(bytes);
  }

  String previewBase64(Uint8List bytes, {int limit = 96}) {
    final text = base64Encode(bytes);
    if (text.length <= limit) {
      return text;
    }
    return '${text.substring(0, limit)}...';
  }
}
