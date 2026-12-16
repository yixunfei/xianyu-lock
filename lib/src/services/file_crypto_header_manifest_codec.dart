import 'dart:convert';
import 'dart:typed_data';

import '../core/security/sensitive_bytes.dart';

import '../core/crypto/crypto_input_validation.dart';
import '../core/crypto/crypto_types.dart';
import '../features/crypto_tools/infrastructure/symmetric_crypto_stage_engine.dart';
import '../features/file_crypto/infrastructure/bounded_file_stream_support.dart';
import 'file_crypto_format_policy.dart';

export 'file_crypto_format_policy.dart';
export 'file_crypto_chunk_pipeline.dart';

typedef FileCryptoRandomBytes = Uint8List Function(int length);

/// Encodes and validates the fixed header and encrypted manifest plaintext.
///
/// This class owns the complete CVFILE01 bootstrap grammar. It deliberately
/// does not derive keys or encrypt the manifest, keeping format parsing
/// independent from the crypto pipeline.
final class FileCryptoHeaderManifestCodec {
  FileCryptoHeaderManifestCodec({
    required this._randomBytes,
    FileCryptoFormatPolicy? formatPolicy,
  }) : policy = formatPolicy ?? const FileCryptoFormatPolicy();

  final FileCryptoRandomBytes _randomBytes;
  final FileCryptoFormatPolicy policy;

  ToolboxCryptoFileKdfCost inspectHeaderPrefix(Uint8List prefix) {
    if (prefix.length < FileCryptoFormat.headerInspectionBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final magic = Uint8List.sublistView(
      prefix,
      0,
      FileCryptoFormat.magic.length,
    );
    final version = prefix[FileCryptoFormat.magic.length];
    policy.requireRecognizedFormat(magic, version);
    return policy.kdfCostForProfile(prefix[FileCryptoFormat.magic.length + 1]);
  }

  Uint8List bootAssociatedData({
    required int fileFormatVersion,
    required int kdfProfileId,
    required Uint8List recipientCapsuleBytes,
    required Uint8List salt,
    required Uint8List manifestNonce,
  }) {
    if (salt.length != FileCryptoFormat.saltBytes ||
        recipientCapsuleBytes.length >
            FileCryptoFormat.maxRecipientCapsuleBytes ||
        manifestNonce.length != FileCryptoFormat.metadataNonceBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final magic = policy.magicForVersion(fileFormatVersion);
    final capsuleLength = _uint32Bytes(recipientCapsuleBytes.length);
    return Uint8List.fromList(<int>[
      ...utf8.encode('cipher-vault-file-manifest-aad-v$fileFormatVersion'),
      0,
      ...magic,
      fileFormatVersion,
      kdfProfileId,
      ...capsuleLength,
      ...recipientCapsuleBytes,
      ...salt,
      ...manifestNonce,
    ]);
  }

  Uint8List encodeHeader({
    required int fileFormatVersion,
    required int kdfProfileId,
    required Uint8List recipientCapsuleBytes,
    required Uint8List salt,
    required Uint8List manifestNonce,
    required Uint8List manifestCipher,
  }) {
    policy.kdfCostForProfile(kdfProfileId);
    if (salt.length != FileCryptoFormat.saltBytes ||
        recipientCapsuleBytes.length >
            FileCryptoFormat.maxRecipientCapsuleBytes ||
        manifestNonce.length != FileCryptoFormat.metadataNonceBytes ||
        manifestCipher.length !=
            FileCryptoFormat.manifestBytes + FileCryptoFormat.aeadTagBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return (BytesBuilder(copy: false)
          ..add(policy.magicForVersion(fileFormatVersion))
          ..addByte(fileFormatVersion)
          ..addByte(kdfProfileId)
          ..add(_uint32Bytes(recipientCapsuleBytes.length))
          ..add(recipientCapsuleBytes)
          ..add(salt)
          ..add(manifestNonce)
          ..add(manifestCipher))
        .takeBytes();
  }

  Future<FileCryptoParsedHeader> readHeader(FileStreamReader reader) async {
    final builder = BytesBuilder(copy: false);
    final magic = await reader.readExact(FileCryptoFormat.magic.length);
    builder.add(magic);
    final versionBytes = await reader.readExact(1);
    builder.add(versionBytes);
    final fileFormatVersion = versionBytes[0];
    policy.requireRecognizedFormat(magic, fileFormatVersion);
    final profileBytes = await reader.readExact(1);
    builder.add(profileBytes);
    final profile = policy.kdfProfileForId(profileBytes[0]);
    final recipientLengthBytes = await reader.readExact(
      FileCryptoFormat.recipientCapsuleLengthBytes,
    );
    builder.add(recipientLengthBytes);
    final recipientLength = _readUint32(recipientLengthBytes, 0);
    if (recipientLength > FileCryptoFormat.maxRecipientCapsuleBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final recipientCapsuleBytes = await reader.readExact(recipientLength);
    builder.add(recipientCapsuleBytes);
    final salt = await reader.readExact(FileCryptoFormat.saltBytes);
    builder.add(salt);
    final manifestNonce = await reader.readExact(
      FileCryptoFormat.metadataNonceBytes,
    );
    builder.add(manifestNonce);
    final manifestCipher = await reader.readExact(
      FileCryptoFormat.manifestBytes + FileCryptoFormat.aeadTagBytes,
    );
    builder.add(manifestCipher);
    return FileCryptoParsedHeader(
      bytes: builder.takeBytes(),
      formatVersion: fileFormatVersion,
      kdfProfileId: profile.profileId,
      kdf: profile.createKdfSettings(),
      recipientCapsuleBytes: recipientCapsuleBytes,
      salt: salt,
      manifestNonce: manifestNonce,
      manifestCipher: manifestCipher,
    );
  }

  Uint8List encodeManifestPlain(Map<String, Object?> manifest) {
    final structured = Uint8List.fromList(utf8.encode(jsonEncode(manifest)));
    if (structured.isEmpty ||
        structured.length >
            FileCryptoFormat.manifestBytes -
                FileCryptoFormat.manifestUsedLengthBytes) {
      _wipe(structured);
      throw const ToolboxCryptoException('Crypto manifest is too large.');
    }
    final output = _randomBytes(FileCryptoFormat.manifestBytes);
    final lengthBytes = _uint32Bytes(structured.length);
    try {
      output.setRange(0, FileCryptoFormat.manifestUsedLengthBytes, lengthBytes);
      output.setRange(
        FileCryptoFormat.manifestUsedLengthBytes,
        FileCryptoFormat.manifestUsedLengthBytes + structured.length,
        structured,
      );
      return output;
    } catch (_) {
      _wipe(output);
      rethrow;
    } finally {
      _wipe(lengthBytes);
      _wipe(structured);
    }
  }

  FileCryptoManifest parseManifest(
    Uint8List bytes, {
    required int kdfProfileId,
    required int fileFormatVersion,
    int headerBytes = FileCryptoFormat.minimumHeaderBytes,
  }) {
    policy.requireCurrentFormat(fileFormatVersion);
    final map = _decodeCanonicalManifest(bytes);
    _validateManifestEnvelope(map);
    final profile = policy.kdfProfileForId(kdfProfileId);
    final algorithmProfile = _parseAlgorithmProfile(map);
    final derivedKeyMaterialBits = _parseDerivedKeyMaterialBits(map);
    final payload = _parsePayloadMetadata(map, stages: algorithmProfile.stages);
    final padding = _parsePaddingMetadata(
      map,
      plainBytes: payload.plainBytes,
      chunkCount: payload.chunkCount,
      cipherChunkBytes: payload.cipherChunkBytes,
      headerBytes: headerBytes,
    );
    return FileCryptoManifest(
      formatVersion: FileCryptoFormat.version,
      algorithm: algorithmProfile.algorithm,
      strength: profile.strength,
      keyBits: algorithmProfile.keyBits,
      derivedKeyMaterialBits: derivedKeyMaterialBits,
      chunkCount: payload.chunkCount,
      dataChunkCount: payload.dataChunkCount,
      plainBytes: payload.plainBytes,
      stages: List<CryptoStage>.unmodifiable(algorithmProfile.stages),
      nonceSeed: _metadataBase64(
        map,
        'nonceSeed',
        exactBytes: FileCryptoFormat.nonceSeedBytes,
      ),
      fileName: _metadataOptionalString(
        map,
        'fileName',
        maxBytes: FileCryptoFormat.maxFileNameBytes,
      ),
      mediaType: _metadataOptionalString(
        map,
        'mediaType',
        maxBytes: FileCryptoFormat.maxMediaTypeBytes,
      ),
      paddingPolicy: padding.policy,
      coverChunkCount: padding.coverChunkCount,
      lastChunkPlainBytes: padding.lastChunkPlainBytes,
      targetBytes: padding.targetBytes,
    );
  }

  Map<String, Object?> _decodeCanonicalManifest(Uint8List bytes) {
    if (bytes.length != FileCryptoFormat.manifestBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final usedLength = _readUint32(bytes, 0);
    if (usedLength <= 0 ||
        usedLength >
            FileCryptoFormat.manifestBytes -
                FileCryptoFormat.manifestUsedLengthBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final structured = Uint8List.sublistView(
      bytes,
      FileCryptoFormat.manifestUsedLengthBytes,
      FileCryptoFormat.manifestUsedLengthBytes + usedLength,
    );
    try {
      final decoded = jsonDecode(utf8.decode(structured));
      if (decoded is! Map) {
        throw const FormatException();
      }
      final map = Map<String, Object?>.from(decoded);
      final canonical = Uint8List.fromList(utf8.encode(jsonEncode(map)));
      try {
        if (!_constantTimeEquals(canonical, structured)) {
          throw const FormatException();
        }
      } finally {
        _wipe(canonical);
      }
      return map;
    } on Object {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  void _validateManifestEnvelope(Map<String, Object?> map) {
    const currentKeys = <String>[
      'format',
      'version',
      'algorithm',
      'keyBits',
      'derivedKeyBits',
      'chunkSize',
      'chunkCount',
      'plainBytes',
      'stages',
      'nonceSeed',
      'fileName',
      'mediaType',
      'padding',
    ];
    if (!_hasExactOrderedKeys(map, currentKeys) ||
        map['format'] != FileCryptoFormat.manifestFormat ||
        map['version'] is! int ||
        map['version'] != FileCryptoFormat.version ||
        map['chunkSize'] is! int ||
        map['chunkSize'] != FileCryptoFormat.chunkBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  int _parseDerivedKeyMaterialBits(Map<String, Object?> map) {
    final bits = _metadataInt(map, 'derivedKeyBits');
    policy.validateDerivedKeyMaterialBits(bits);
    return bits;
  }

  _FileCryptoAlgorithmProfile _parseAlgorithmProfile(Map<String, Object?> map) {
    final algorithm = _algorithmFromId(_metadataString(map, 'algorithm'));
    final rawKeyBits = _metadataInt(map, 'keyBits');
    if (rawKeyBits != ToolboxCryptoKeyBits.bits256.bits) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    const keyBits = ToolboxCryptoKeyBits.bits256;
    final rawStages = map['stages'];
    if (rawStages is! List<Object?> ||
        rawStages.isEmpty ||
        rawStages.length > FileCryptoFormat.maxStages) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final stages = <CryptoStage>[
      for (final rawStage in rawStages) _parseStage(rawStage, keyBits),
    ];
    if (algorithm != ToolboxCryptoAlgorithm.customCascade) {
      final expected = stagesFor(algorithm, keyBits: keyBits);
      if (!sameStageSequence(stages, expected)) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
    }
    return _FileCryptoAlgorithmProfile(
      algorithm: algorithm,
      keyBits: keyBits,
      stages: stages,
    );
  }

  CryptoStage _parseStage(Object? rawStage, ToolboxCryptoKeyBits keyBits) {
    if (rawStage is! Map || rawStage.length != 2) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final stageMap = Map<String, Object?>.from(rawStage);
    if (!_hasExactOrderedKeys(stageMap, const <String>['id', 'keyBits'])) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final stageId = _metadataString(stageMap, 'id');
    final stageKeyBits = _metadataInt(stageMap, 'keyBits');
    final expectedKeyBits = stageId == 'sm4_gcm' ? 128 : keyBits.bits;
    if (stageKeyBits != expectedKeyBits) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final stage = stageFromId(stageId, keyBytes: stageKeyBits ~/ 8);
    if (!policy.isAeadStage(stage) ||
        stage.id != stageId ||
        stage.keyBytes * 8 != stageKeyBits) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return stage;
  }

  _FileCryptoPayloadMetadata _parsePayloadMetadata(
    Map<String, Object?> map, {
    required List<CryptoStage> stages,
  }) {
    final plainBytes = _metadataInt(map, 'plainBytes');
    final chunkCount = _metadataInt(map, 'chunkCount');
    policy.validatePlainLength(plainBytes);
    final cipherChunkBytes = policy.cipherChunkBytesForStages(stages);
    policy.validateChunkCount(chunkCount, cipherChunkBytes: cipherChunkBytes);
    final dataChunkCount = (plainBytes ~/ FileCryptoFormat.chunkBytes) + 1;
    if (chunkCount < dataChunkCount) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return _FileCryptoPayloadMetadata(
      plainBytes: plainBytes,
      chunkCount: chunkCount,
      dataChunkCount: dataChunkCount,
      cipherChunkBytes: cipherChunkBytes,
    );
  }

  _FileCryptoPaddingMetadata _parsePaddingMetadata(
    Map<String, Object?> map, {
    required int plainBytes,
    required int chunkCount,
    required int cipherChunkBytes,
    required int headerBytes,
  }) {
    final rawPadding = map['padding'];
    if (rawPadding is! Map || rawPadding.length != 4) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final padding = Map<String, Object?>.from(rawPadding);
    const keys = <String>[
      'policy',
      'coverChunks',
      'lastChunkPlainBytes',
      'targetBytes',
    ];
    if (!_hasExactOrderedKeys(padding, keys)) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final paddingPolicy = policy.paddingPolicyFromId(
      _metadataString(padding, 'policy'),
    );
    final coverChunks = _metadataInt(padding, 'coverChunks');
    final lastChunkPlainBytes = _metadataInt(padding, 'lastChunkPlainBytes');
    final targetBytes = _metadataInt(padding, 'targetBytes');
    final dataChunkCount = (plainBytes ~/ FileCryptoFormat.chunkBytes) + 1;
    if (coverChunks != chunkCount - dataChunkCount) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    policy.validatePaddingManifest(
      policy: paddingPolicy,
      plainLength: plainBytes,
      chunkCount: chunkCount,
      lastChunkPlainBytes: lastChunkPlainBytes,
      targetBytes: targetBytes,
      cipherChunkBytes: cipherChunkBytes,
      headerBytes: headerBytes,
    );
    return _FileCryptoPaddingMetadata(
      policy: paddingPolicy,
      coverChunkCount: coverChunks,
      lastChunkPlainBytes: lastChunkPlainBytes,
      targetBytes: targetBytes,
    );
  }

  ToolboxCryptoAlgorithm _algorithmFromId(String id) {
    for (final algorithm in ToolboxCryptoAlgorithm.values) {
      if (algorithm.id == id) {
        return algorithm;
      }
    }
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }

  bool _hasExactOrderedKeys(
    Map<String, Object?> map,
    List<String> expectedKeys,
  ) {
    if (map.length != expectedKeys.length) {
      return false;
    }
    final actualKeys = map.keys.iterator;
    for (final expectedKey in expectedKeys) {
      if (!actualKeys.moveNext() || actualKeys.current != expectedKey) {
        return false;
      }
    }
    return !actualKeys.moveNext();
  }

  String _metadataString(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is! String) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return value;
  }

  int _metadataInt(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is! int || value < 0 || value > FileCryptoFormat.maxUnsigned63) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return value;
  }

  Uint8List _metadataBase64(
    Map<String, Object?> map,
    String key, {
    required int exactBytes,
  }) {
    final text = _metadataString(map, key);
    if (text.length != ((exactBytes + 2) ~/ 3) * 4) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    try {
      final bytes = Uint8List.fromList(base64Decode(text));
      if (bytes.length != exactBytes || base64Encode(bytes) != text) {
        _wipe(bytes);
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      return bytes;
    } on FormatException {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  String? _metadataOptionalString(
    Map<String, Object?> map,
    String key, {
    required int maxBytes,
  }) {
    final value = map[key];
    if (value == null) {
      return null;
    }
    if (value is! String) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    CryptoInputValidation.validateBoundedUtf8Resource(
      value,
      maximumBytes: maxBytes,
      oversizedMessage: 'Crypto envelope is invalid.',
      invalidUnicodeMessage: 'Crypto envelope is invalid.',
    );
    return value;
  }

  int _readUint32(Uint8List bytes, int offset) {
    if (offset < 0 || offset + 4 > bytes.length) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
  }
}

@pragma('vm:never-inline')
bool _constantTimeEquals(List<int> left, List<int> right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

void _wipe(Uint8List bytes) {
  wipeSensitiveListBestEffort(bytes);
}

final class _FileCryptoAlgorithmProfile {
  const _FileCryptoAlgorithmProfile({
    required this.algorithm,
    required this.keyBits,
    required this.stages,
  });

  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoKeyBits keyBits;
  final List<CryptoStage> stages;
}

final class _FileCryptoPayloadMetadata {
  const _FileCryptoPayloadMetadata({
    required this.plainBytes,
    required this.chunkCount,
    required this.dataChunkCount,
    required this.cipherChunkBytes,
  });

  final int plainBytes;
  final int chunkCount;
  final int dataChunkCount;
  final int cipherChunkBytes;
}

final class _FileCryptoPaddingMetadata {
  const _FileCryptoPaddingMetadata({
    required this.policy,
    required this.coverChunkCount,
    required this.lastChunkPlainBytes,
    required this.targetBytes,
  });

  final ToolboxCryptoFilePaddingPolicy policy;
  final int coverChunkCount;
  final int lastChunkPlainBytes;
  final int targetBytes;
}

Uint8List _uint32Bytes(int value) {
  return Uint8List.fromList(
    List<int>.generate(4, (index) => (value >> ((3 - index) * 8)) & 255),
  );
}
