import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../root_key_derivation.dart';
import '../symmetric_crypto_stage_engine.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_foundation.dart';
import 'crypto_service_internal_models.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServicePolicy on CryptoServiceFoundation {
  Map<String, Object?> cryptoDecodeProtectedMetadataV1(
    Uint8List metadataBytes,
  ) {
    if (metadataBytes.isEmpty ||
        metadataBytes.length > cryptoMaxProtectedMetadataBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    try {
      final decoded = jsonDecode(utf8.decode(metadataBytes));
      if (decoded is Map) {
        return Map<String, Object?>.from(decoded);
      }
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    } on FormatException {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  Uint8List cryptoOpaqueBootAssociatedData({
    required KdfSettings kdfSettings,
    required Uint8List salt,
    Uint8List? additionalAuthenticatedData,
  }) {
    final builder = BytesBuilder(copy: false)
      ..add(cryptoOpaqueEnvelopeMagic)
      ..addByte(cryptoFormatVersion)
      ..add(cryptoUint32Bytes(kdfSettings.memoryKib))
      ..add(cryptoUint32Bytes(kdfSettings.iterations))
      ..add(cryptoUint32Bytes(kdfSettings.parallelism))
      ..addByte(salt.length)
      ..add(salt);
    return cryptoBindAdditionalAuthenticatedData(
      base: builder.takeBytes(),
      domain: 'opaque-metadata-v1',
      additionalAuthenticatedData: additionalAuthenticatedData,
    );
  }

  Uint8List cryptoCurrentStageAssociatedData({
    required int stageIndex,
    required String stageId,
    required Uint8List? additionalAuthenticatedData,
  }) {
    final base = Uint8List.fromList(
      utf8.encode('cvt-format-v$cryptoFormatVersion|stage$stageIndex|$stageId'),
    );
    return cryptoBindAdditionalAuthenticatedData(
      base: base,
      domain: 'payload-stage-v1',
      additionalAuthenticatedData: additionalAuthenticatedData,
    );
  }

  Uint8List cryptoBindAdditionalAuthenticatedData({
    required Uint8List base,
    required String domain,
    required Uint8List? additionalAuthenticatedData,
  }) {
    final aad = additionalAuthenticatedData;
    if (aad == null) {
      return base;
    }
    final domainBytes = ascii.encode(domain);
    final output = Uint8List(
      base.length + 1 + 4 + domainBytes.length + 4 + aad.length,
    );
    var offset = 0;
    output.setRange(offset, offset + base.length, base);
    offset += base.length;
    output[offset++] = 0;

    void writeLength(int value) {
      output[offset++] = (value >> 24) & 0xff;
      output[offset++] = (value >> 16) & 0xff;
      output[offset++] = (value >> 8) & 0xff;
      output[offset++] = value & 0xff;
    }

    writeLength(domainBytes.length);
    output.setRange(offset, offset + domainBytes.length, domainBytes);
    offset += domainBytes.length;
    writeLength(aad.length);
    output.setRange(offset, offset + aad.length, aad);
    wipeSensitiveListBestEffort(base);
    return output;
  }

  void cryptoValidateAdditionalAuthenticatedData(Uint8List? value) {
    if (value != null &&
        (value.isEmpty ||
            value.length > cryptoMaxAdditionalAuthenticatedDataBytes)) {
      throw const ToolboxCryptoException(
        'Additional authenticated data is invalid.',
      );
    }
  }

  String cryptoReadPaddingMode(Map<String, Object?> map) {
    final raw = map['padding'];
    final mode = raw is Map<String, Object?> ? raw['mode'] : null;
    if (mode is String && mode == cryptoPayloadPaddingMode) {
      return mode;
    }
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }

  void cryptoValidateAlgorithmAndSecret({
    required ToolboxCryptoAlgorithm algorithm,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
  }) {
    cryptoValidateKeyFileBytes(keyFileBytes);
    cryptoValidateCredential(credential);
    final hasKeyFile = keyFileBytes != null && keyFileBytes.isNotEmpty;
    if (credential == null && !hasKeyFile) {
      throw const ToolboxCryptoException(
        'A protected credential or key file is required.',
      );
    }
    if (!algorithm.isAvailable) {
      throw ToolboxCryptoException('${algorithm.label} is not available yet.');
    }
  }

  void cryptoValidateCredential(CryptoNativeCredentialHandle? credential) {
    if (credential != null &&
        (credential.utf8Length <= 0 ||
            credential.utf8Length > cryptoMaxPassphraseUtf8Bytes)) {
      throw const ToolboxCryptoException('Protected credential is invalid.');
    }
  }

  void cryptoValidateKeyFileBytes(Uint8List? keyFileBytes) {
    if (keyFileBytes == null || keyFileBytes.isEmpty) {
      return;
    }
    if (keyFileBytes.length < cryptoMinKeyFileBytes ||
        keyFileBytes.length > cryptoMaxKeyFileBytes) {
      throw const ToolboxCryptoException(
        'Key file length must be between 32 bytes and 1 MB.',
      );
    }
  }

  ToolboxCryptoMacAlgorithm cryptoEffectiveMacAlgorithm(
    ToolboxCryptoAlgorithm algorithm,
    ToolboxCryptoMacAlgorithm selected,
  ) {
    return selected;
  }

  ToolboxCryptoSignatureMode cryptoEffectiveSignatureMode(
    ToolboxCryptoAlgorithm algorithm,
    ToolboxCryptoSignatureMode selected,
  ) {
    return selected;
  }

  int cryptoEstimatedOpaqueEnvelopeBytes({
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required ToolboxCryptoKeyBits keyBits,
    required ToolboxCryptoMacAlgorithm macAlgorithm,
    required ToolboxCryptoSignatureMode signatureMode,
    required List<CryptoStage> stages,
    required int cipherBytes,
    required int paddedPlainBytes,
    required String? fileName,
    required String? mediaType,
  }) {
    final stageMaps = stages
        .map(
          (stage) => <String, Object?>{
            'id': stage.id,
            'nonce': cryptoPlaceholderBase64(stage.nonceBytes),
            'keyBits': stage.keyBytes * 8,
          },
        )
        .toList(growable: false);
    final protectedMetadata = <String, Object?>{
      'algorithm': algorithm.id,
      'strength': strength.id,
      'keyBits': keyBits.bits,
      'macAlgorithm': macAlgorithm.id,
      'signatureMode': signatureMode.id,
      'padding': <String, Object?>{
        'mode': cryptoPayloadPaddingMode,
        'cipherPlainBytes': paddedPlainBytes,
      },
      'stages': stageMaps,
      'encoding': 'bytes',
      'fileName': fileName,
      'mediaType': mediaType,
      'mac': cryptoPlaceholderHex(cryptoMacBytesLength(macAlgorithm)),
      'signature': cryptoPlaceholderSignature(signatureMode),
    };
    final metadataBytes = utf8.encode(jsonEncode(protectedMetadata)).length;
    final metadataCipherBytes = metadataBytes + 16;
    return cryptoOpaqueEnvelopeMagic.length +
        1 +
        12 +
        1 +
        16 +
        1 +
        12 +
        4 +
        metadataCipherBytes +
        cipherBytes;
  }

  Uint8List cryptoPadPlainPayload(Uint8List plainBytes) {
    final maximumPaddingLength = cryptoMaximumPayloadPaddingFor(
      plainBytes.length,
    );
    final paddingLength =
        cryptoMinimumPayloadPaddingBytes +
        cryptoSecureRandom.nextInt(
          maximumPaddingLength - cryptoMinimumPayloadPaddingBytes + 1,
        );
    final padding = cryptoRandomBytes(paddingLength);
    try {
      final output = Uint8List(1 + 4 + 8 + plainBytes.length + padding.length);
      output[0] = 1;
      final paddingLengthBytes = cryptoUint32Bytes(paddingLength);
      final plainLengthBytes = cryptoUint64Bytes(plainBytes.length);
      output.setRange(1, 5, paddingLengthBytes);
      output.setRange(5, 13, plainLengthBytes);
      output.setRange(13, 13 + plainBytes.length, plainBytes);
      output.setRange(13 + plainBytes.length, output.length, padding);
      return output;
    } finally {
      cryptoWipeSensitive('padding.random', padding);
    }
  }

  Uint8List cryptoUnpadPlainPayload(Uint8List paddedBytes) {
    const headerLength = 1 + 4 + 8;
    if (paddedBytes.length < headerLength || paddedBytes[0] != 1) {
      throw const ToolboxCryptoException('Payload padding is invalid.');
    }
    final paddingLength = cryptoReadUint32(paddedBytes, 1);
    final plainLength = cryptoReadUint64(paddedBytes, 5);
    final plainOffset = headerLength;
    final expectedLength = plainOffset + plainLength + paddingLength;
    if (plainLength < 0 ||
        plainLength > cryptoMaxPlainBytes ||
        paddingLength < cryptoMinimumPayloadPaddingBytes ||
        paddingLength > cryptoMaximumPayloadPaddingFor(plainLength) ||
        expectedLength != paddedBytes.length) {
      throw const ToolboxCryptoException('Payload padding is invalid.');
    }
    return Uint8List.fromList(
      Uint8List.sublistView(
        paddedBytes,
        plainOffset,
        plainOffset + plainLength,
      ),
    );
  }

  int cryptoMaximumPayloadPaddingFor(int plainBytes) {
    if (plainBytes < 0 || plainBytes > cryptoMaxPlainBytes) {
      throw const ToolboxCryptoException('Payload padding is invalid.');
    }
    final proportional = (plainBytes + 19) ~/ 20;
    return math.min(
      cryptoMaximumPayloadPaddingBytes,
      math.max(cryptoBaselinePayloadPaddingBytes, proportional),
    );
  }

  String? cryptoKeyFileHash(Uint8List? keyFileBytes) {
    if (keyFileBytes == null || keyFileBytes.isEmpty) {
      return null;
    }
    return cryptoHexDigest(crypto.sha256.convert(keyFileBytes).bytes);
  }

  int cryptoCompareKeyFileInput(
    ToolboxCryptoKeyFileInput left,
    ToolboxCryptoKeyFileInput right,
  ) {
    final nameCompare = left.cryptoSortName.compareTo(right.cryptoSortName);
    if (nameCompare != 0) {
      return nameCompare;
    }
    final exactNameCompare = left.name.compareTo(right.name);
    if (exactNameCompare != 0) {
      return exactNameCompare;
    }
    final hashCompare = left.sha256.compareTo(right.sha256);
    if (hashCompare != 0) {
      return hashCompare;
    }
    final lengthCompare = left.bytes.length.compareTo(right.bytes.length);
    if (lengthCompare != 0) {
      return lengthCompare;
    }
    // Canonical ordering must remain total even under a hypothetical SHA-256
    // collision. Identical entries may still compare equal, but distinct
    // same-name/same-length inputs never fall back to caller selection order.
    for (var index = 0; index < left.bytes.length; index += 1) {
      final byteCompare = left.bytes[index].compareTo(right.bytes[index]);
      if (byteCompare != 0) {
        return byteCompare;
      }
    }
    return 0;
  }

  Uint8List cryptoAssociatedData({
    required int version,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required ToolboxCryptoKeyBits keyBits,
    required ToolboxCryptoMacAlgorithm macAlgorithm,
    required ToolboxCryptoSignatureMode signatureMode,
    required Uint8List salt,
    required List<Map<String, Object?>> stages,
    required String? fileName,
    required String? mediaType,
    KdfSettings? kdfSettings,
    String? paddingMode,
    Uint8List? additionalAuthenticatedData,
  }) {
    final map = <String, Object?>{
      'version': version,
      'algorithm': algorithm.id,
      'strength': strength.id,
      'keyBits': keyBits.bits,
      'macAlgorithm': macAlgorithm.id,
      'signatureMode': signatureMode.id,
      'salt': base64Encode(salt),
      'stages': stages,
      'fileName': fileName,
      'mediaType': mediaType,
    };
    if (kdfSettings != null) {
      map['kdf'] = kdfSettings.toJson();
    }
    if (paddingMode != null) {
      map['paddingMode'] = paddingMode;
    }
    return cryptoBindAdditionalAuthenticatedData(
      base: Uint8List.fromList(utf8.encode(jsonEncode(map))),
      domain: 'envelope-transcript-v1',
      additionalAuthenticatedData: additionalAuthenticatedData,
    );
  }
}
