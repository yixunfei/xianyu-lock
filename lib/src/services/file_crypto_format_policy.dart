import 'dart:convert';
import 'dart:typed_data';

import '../core/crypto/crypto_input_validation.dart';
import '../core/crypto/crypto_types.dart';
import '../features/crypto_tools/infrastructure/root_key_derivation.dart';
import '../features/crypto_tools/infrastructure/symmetric_crypto_stage_engine.dart';
import '../features/file_crypto/application/file_crypto_stream_contracts.dart';

/// Wire-frozen constants for the CVFILE01 container.
abstract final class FileCryptoFormat {
  static const int version = 1;
  static const int headerInspectionBytes = 10;
  static const int chunkBytes = 256 * 1024;
  static const int manifestBytes = 4 * 1024;
  static const int transcriptMacBytes = 32;
  static const int maxRandomCoverChunks = 128;

  /// The payload KDF may expand a root key into a caller-selected amount of
  /// independent material.  The value is deliberately bounded before any
  /// allocation so a malformed manifest cannot turn into an unbounded HKDF.
  static const int minDerivedKeyMaterialBits = 128;
  static const int maxDerivedKeyMaterialBits = 4096;
  static const int maxFileNameBytes = 1024;
  static const int maxMediaTypeBytes = 256;
  static const int metadataNonceBytes = 12;
  static const int nonceSeedBytes = 32;
  static const int aeadTagBytes = 16;
  static const int maxStages = 8;
  static const int saltBytes = 32;
  static const int recipientCapsuleLengthBytes = 4;
  static const int maxRecipientCapsuleBytes = 20 * 1024;
  static const int manifestUsedLengthBytes = 4;
  static const int minimumHeaderBytes =
      8 +
      1 +
      1 +
      recipientCapsuleLengthBytes +
      saltBytes +
      metadataNonceBytes +
      manifestBytes +
      aeadTagBytes;
  static const int maxUnsigned32 = 0xffffffff;
  static const int maxUnsigned63 = 0x7fffffffffffffff;
  static const int maxPlainBytes = 256 * 1024 * 1024;
  static const String manifestFormat = 'cipher_vault_file_manifest_v1';
  static final Uint8List magic = Uint8List.fromList(utf8.encode('CVFILE01'));
  static const List<int> sizeClasses = <int>[
    1 * 1024 * 1024,
    2 * 1024 * 1024,
    4 * 1024 * 1024,
    8 * 1024 * 1024,
    16 * 1024 * 1024,
    32 * 1024 * 1024,
    64 * 1024 * 1024,
    128 * 1024 * 1024,
    256 * 1024 * 1024,
    CryptoInputValidation.maxEnvelopeBytes,
  ];
}

/// Central validation policy for CVFILE01 framing and resource limits.
final class FileCryptoFormatPolicy {
  const FileCryptoFormatPolicy();

  static const List<FileCryptoKdfProfile> kdfProfiles = <FileCryptoKdfProfile>[
    FileCryptoKdfProfile(
      profileId: 0x01,
      strength: ToolboxCryptoStrength.standard,
      memoryKib: 64 * 1024,
      iterations: 3,
      parallelism: 1,
    ),
    FileCryptoKdfProfile(
      profileId: 0x02,
      strength: ToolboxCryptoStrength.strong,
      memoryKib: 128 * 1024,
      iterations: 3,
      parallelism: 2,
    ),
    FileCryptoKdfProfile(
      profileId: 0x03,
      strength: ToolboxCryptoStrength.extreme,
      memoryKib: 256 * 1024,
      iterations: 4,
      parallelism: 4,
    ),
  ];

  int cipherChunkBytesForStages(List<CryptoStage> stages) {
    if (stages.isEmpty ||
        stages.length > FileCryptoFormat.maxStages ||
        stages.any((stage) => !isAeadStage(stage))) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return FileCryptoFormat.chunkBytes +
        (stages.length * FileCryptoFormat.aeadTagBytes);
  }

  bool isAeadStage(CryptoStage stage) {
    return stage.id == 'aes_gcm' ||
        stage.id == 'xchacha20_poly1305' ||
        stage.id == 'camellia_gcm' ||
        stage.id == 'twofish_gcm' ||
        stage.id == 'serpent_gcm' ||
        stage.id == 'kuznyechik_gcm' ||
        stage.id == 'sm4_gcm';
  }

  String formatLabel(int fileFormatVersion) {
    requireCurrentFormat(fileFormatVersion);
    return 'CVFILE01';
  }

  String manifestFormatForVersion(int fileFormatVersion) {
    requireCurrentFormat(fileFormatVersion);
    return FileCryptoFormat.manifestFormat;
  }

  Uint8List magicForVersion(int fileFormatVersion) {
    requireCurrentFormat(fileFormatVersion);
    return FileCryptoFormat.magic;
  }

  void requireRecognizedFormat(Uint8List magic, int fileFormatVersion) {
    final expected = magicForVersion(fileFormatVersion);
    if (magic.length != expected.length ||
        !_constantTimeEquals(magic, expected)) {
      throw const ToolboxCryptoException('Unsupported crypto version.');
    }
  }

  void requireCurrentFormat(int fileFormatVersion) {
    if (fileFormatVersion != FileCryptoFormat.version) {
      throw const ToolboxCryptoException('Unsupported crypto version.');
    }
  }

  int checkedEnvelopeLength({
    required int headerBytes,
    required int chunkCount,
    required int cipherChunkBytes,
    required int lastChunkPlainBytes,
  }) {
    final tagBytesPerChunk = cipherChunkBytes - FileCryptoFormat.chunkBytes;
    if (!_isValidEnvelopeShape(
      headerBytes: headerBytes,
      chunkCount: chunkCount,
      tagBytesPerChunk: tagBytesPerChunk,
      lastChunkPlainBytes: lastChunkPlainBytes,
    )) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final payloadBytes =
        ((chunkCount - 1) * cipherChunkBytes) +
        lastChunkPlainBytes +
        tagBytesPerChunk;
    final result =
        headerBytes + payloadBytes + FileCryptoFormat.transcriptMacBytes;
    if (payloadBytes > FileCryptoFormat.maxUnsigned63 ||
        result > CryptoInputValidation.maxEnvelopeBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    return result;
  }

  bool _isValidEnvelopeShape({
    required int headerBytes,
    required int chunkCount,
    required int tagBytesPerChunk,
    required int lastChunkPlainBytes,
  }) {
    return headerBytes > 0 &&
        chunkCount > 0 &&
        _isValidTagBytes(tagBytesPerChunk) &&
        lastChunkPlainBytes >= 0 &&
        lastChunkPlainBytes <= FileCryptoFormat.chunkBytes &&
        chunkCount <= FileCryptoFormat.maxUnsigned32;
  }

  void validatePaddingManifest({
    required ToolboxCryptoFilePaddingPolicy policy,
    required int plainLength,
    required int chunkCount,
    required int lastChunkPlainBytes,
    required int targetBytes,
    required int cipherChunkBytes,
    required int headerBytes,
  }) {
    final dataChunkCount = (plainLength ~/ FileCryptoFormat.chunkBytes) + 1;
    final minimumBytes = checkedEnvelopeLength(
      headerBytes: headerBytes,
      chunkCount: dataChunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: FileCryptoFormat.chunkBytes,
    );
    final actualBytes = checkedEnvelopeLength(
      headerBytes: headerBytes,
      chunkCount: chunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: lastChunkPlainBytes,
    );
    if (targetBytes != actualBytes ||
        (chunkCount == dataChunkCount &&
            lastChunkPlainBytes != FileCryptoFormat.chunkBytes)) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    _validatePaddingPolicy(
      policy: policy,
      targetBytes: targetBytes,
      minimumBytes: minimumBytes,
      coverChunks: chunkCount - dataChunkCount,
      lastChunkPlainBytes: lastChunkPlainBytes,
    );
  }

  void _validatePaddingPolicy({
    required ToolboxCryptoFilePaddingPolicy policy,
    required int targetBytes,
    required int minimumBytes,
    required int coverChunks,
    required int lastChunkPlainBytes,
  }) {
    switch (policy) {
      case ToolboxCryptoFilePaddingPolicy.compact:
        if (lastChunkPlainBytes != FileCryptoFormat.chunkBytes ||
            coverChunks > FileCryptoFormat.maxRandomCoverChunks) {
          throw const ToolboxCryptoException('Crypto envelope is invalid.');
        }
      case ToolboxCryptoFilePaddingPolicy.sizeClass:
        if (!FileCryptoFormat.sizeClasses.contains(targetBytes) ||
            targetBytes < minimumBytes) {
          throw const ToolboxCryptoException('Crypto envelope is invalid.');
        }
      case ToolboxCryptoFilePaddingPolicy.powerOfTwo:
        if (!_isPowerOfTwo(targetBytes) || targetBytes < minimumBytes) {
          throw const ToolboxCryptoException('Crypto envelope is invalid.');
        }
      case ToolboxCryptoFilePaddingPolicy.fixedTarget:
        if (targetBytes < minimumBytes ||
            targetBytes > CryptoInputValidation.maxEnvelopeBytes) {
          throw const ToolboxCryptoException('Crypto envelope is invalid.');
        }
    }
  }

  ToolboxCryptoFilePaddingPolicy paddingPolicyFromId(String id) {
    for (final policy in ToolboxCryptoFilePaddingPolicy.values) {
      if (policy.id == id) {
        return policy;
      }
    }
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }

  void validatePlainLength(int length) {
    if (length <= 0) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    if (length > FileCryptoFormat.maxPlainBytes ||
        length > FileCryptoFormat.maxUnsigned63) {
      throw const ToolboxCryptoException('Input file is too large.');
    }
  }

  void validateDerivedKeyMaterialBits(int bits) {
    if (bits < FileCryptoFormat.minDerivedKeyMaterialBits ||
        bits > FileCryptoFormat.maxDerivedKeyMaterialBits) {
      throw const ToolboxCryptoException(
        'Derived key material strength is outside the allowed range.',
      );
    }
  }

  void validateChunkCount(int count, {required int cipherChunkBytes}) {
    final tagBytesPerChunk = cipherChunkBytes - FileCryptoFormat.chunkBytes;
    if (!_isValidTagBytes(tagBytesPerChunk)) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final availablePayloadBytes =
        CryptoInputValidation.maxEnvelopeBytes -
        FileCryptoFormat.minimumHeaderBytes -
        FileCryptoFormat.maxRecipientCapsuleBytes -
        FileCryptoFormat.transcriptMacBytes;
    final maxCount = (availablePayloadBytes ~/ cipherChunkBytes) + 1;
    if (count <= 0 ||
        count > maxCount ||
        count > FileCryptoFormat.maxUnsigned32) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
  }

  void validateChunkIndex(int index, int count) {
    if (index < 0 || index >= count || index > FileCryptoFormat.maxUnsigned63) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  void validateOptionalText(String? value, {required int maxBytes}) {
    if (value == null) {
      return;
    }
    CryptoInputValidation.validateBoundedUtf8Resource(
      value,
      maximumBytes: maxBytes,
      oversizedMessage: 'Crypto envelope is too large.',
      invalidUnicodeMessage: 'Crypto envelope is invalid.',
    );
  }

  ToolboxCryptoFileKdfCost kdfCostForProfile(int profileId) {
    return kdfProfileForId(profileId).toPublicCost();
  }

  FileCryptoKdfProfile kdfProfileForId(int profileId) {
    for (final profile in kdfProfiles) {
      if (profile.profileId == profileId) {
        return profile;
      }
    }
    throw const ToolboxCryptoException('Crypto KDF profile is invalid.');
  }

  FileCryptoKdfProfile kdfProfileForStrength(ToolboxCryptoStrength strength) {
    for (final profile in kdfProfiles) {
      if (profile.strength == strength) {
        return profile;
      }
    }
    throw const ToolboxCryptoException('Crypto KDF profile is invalid.');
  }

  bool _isValidTagBytes(int value) {
    return value >= FileCryptoFormat.aeadTagBytes &&
        value <= FileCryptoFormat.maxStages * FileCryptoFormat.aeadTagBytes &&
        value % FileCryptoFormat.aeadTagBytes == 0;
  }

  bool _isPowerOfTwo(int value) => value > 0 && (value & (value - 1)) == 0;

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
}

final class FileCryptoParsedHeader {
  const FileCryptoParsedHeader({
    required this.bytes,
    required this.formatVersion,
    required this.kdfProfileId,
    required this.kdf,
    required this.recipientCapsuleBytes,
    required this.salt,
    required this.manifestNonce,
    required this.manifestCipher,
  });

  final Uint8List bytes;
  final int formatVersion;
  final int kdfProfileId;
  final KdfSettings kdf;
  final Uint8List recipientCapsuleBytes;
  final Uint8List salt;
  final Uint8List manifestNonce;
  final Uint8List manifestCipher;
}

final class FileCryptoKdfProfile {
  const FileCryptoKdfProfile({
    required this.profileId,
    required this.strength,
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
  });

  final int profileId;
  final ToolboxCryptoStrength strength;
  final int memoryKib;
  final int iterations;
  final int parallelism;
  int get estimatedMemoryBytes => memoryKib * 1024;

  KdfSettings createKdfSettings() {
    return KdfSettings(
      memoryKib: memoryKib,
      iterations: iterations,
      parallelism: parallelism,
    );
  }

  ToolboxCryptoFileKdfCost toPublicCost() {
    return ToolboxCryptoFileKdfCost(
      profileId: profileId,
      strength: strength,
      estimatedMemoryBytes: estimatedMemoryBytes,
      memoryKib: memoryKib,
      iterations: iterations,
      parallelism: parallelism,
    );
  }
}

final class FileCryptoManifest {
  const FileCryptoManifest({
    required this.formatVersion,
    required this.algorithm,
    required this.strength,
    required this.keyBits,
    required this.derivedKeyMaterialBits,
    required this.chunkCount,
    required this.dataChunkCount,
    required this.plainBytes,
    required this.stages,
    required this.nonceSeed,
    required this.fileName,
    required this.mediaType,
    required this.paddingPolicy,
    required this.coverChunkCount,
    required this.lastChunkPlainBytes,
    required this.targetBytes,
  });

  final int formatVersion;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final ToolboxCryptoKeyBits keyBits;

  final int derivedKeyMaterialBits;
  final int chunkCount;
  final int dataChunkCount;
  final int plainBytes;
  final List<CryptoStage> stages;
  final Uint8List nonceSeed;
  final String? fileName;
  final String? mediaType;
  final ToolboxCryptoFilePaddingPolicy paddingPolicy;
  final int coverChunkCount;
  final int lastChunkPlainBytes;
  final int targetBytes;
}
