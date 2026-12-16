import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../../../../core/crypto/crypto_input_validation.dart';
import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';

const int cryptoFormatVersion = 1;
const int cryptoMaxSm2PlainBytes = CryptoInputValidation.maxSm2PlainBytes;
const int cryptoMaxPlainBytes = 256 * 1024 * 1024;
const int cryptoMaxCipherBytes = cryptoMaxPlainBytes + 2 * 1024 * 1024;
const int cryptoMaxEnvelopeBytes = CryptoInputValidation.maxEnvelopeBytes;
const int cryptoMaxAdditionalAuthenticatedDataBytes = 16 * 1024;
const int cryptoMaxPassphraseUtf8Bytes =
    CryptoInputValidation.maxPassphraseUtf8Bytes;
const int cryptoMaxDerivationSaltUtf8Bytes =
    CryptoInputValidation.maxDerivationSaltUtf8Bytes;
const int cryptoMinKeyFileBytes = 32;
const int cryptoMaxKeyFileBytes = 1024 * 1024;
const int cryptoMaxCombinedKeyFileCount = 64;
const int cryptoMaxKeyFileNameCodeUnits =
    CryptoInputValidation.maxKeyFileNameCodeUnits;
const int cryptoMaxKeyFileNameUtf8Bytes =
    CryptoInputValidation.maxKeyFileNameUtf8Bytes;
const int cryptoMinDerivationSaltLength = 8;
const int cryptoMaxCombinedKeyFileBytes = 8 * cryptoMaxKeyFileBytes;
const int cryptoMaxCombinedKeyFileMetadataBytes = 4096;
const int cryptoMaxCombinedKeyFileCanonicalBytes =
    cryptoMaxCombinedKeyFileBytes + cryptoMaxCombinedKeyFileMetadataBytes;
const int cryptoCombinedKeyFileDigestBytes = 32;
const int cryptoMaxAsymmetricJsonCharacters =
    CryptoInputValidation.maxAsymmetricJsonCharacters;
const int cryptoMaxAsymmetricJsonUtf8Bytes =
    CryptoInputValidation.maxAsymmetricJsonUtf8Bytes;
const int cryptoMaxAsymmetricTextUtf8Bytes =
    CryptoInputValidation.maxAsymmetricTextUtf8Bytes;

int cryptoValidateDerivationSaltResource(String saltText) =>
    CryptoInputValidation.validateDerivationSaltResource(saltText);

int cryptoValidateKeyFileNameResource(
  String name, {
  int maximumCodeUnits = cryptoMaxKeyFileNameCodeUnits,
  int maximumUtf8Bytes = cryptoMaxKeyFileNameUtf8Bytes,
}) => CryptoInputValidation.validateKeyFileNameResource(
  name,
  maximumCodeUnits: maximumCodeUnits,
  maximumUtf8Bytes: maximumUtf8Bytes,
);

int cryptoValidateAsymmetricTextResource(
  String text, {
  int maximumBytes = cryptoMaxAsymmetricTextUtf8Bytes,
}) => CryptoInputValidation.validateAsymmetricTextResource(
  text,
  maximumBytes: maximumBytes,
);

int cryptoValidateAsymmetricEncryptionPlainTextResource(
  String text, {
  required ToolboxCryptoAsymmetricAlgorithm algorithm,
  int? maximumBytes,
}) => CryptoInputValidation.validateAsymmetricEncryptionPlainTextResource(
  text,
  algorithm: algorithm,
  maximumBytes: maximumBytes,
);

int cryptoValidateAsymmetricJsonResource(
  String text, {
  int maximumCharacters = cryptoMaxAsymmetricJsonCharacters,
}) => CryptoInputValidation.validateAsymmetricJsonResource(
  text,
  maximumCharacters: maximumCharacters,
);

class ToolboxCryptoEncryptResult {
  const ToolboxCryptoEncryptResult({
    required this.envelopeBytes,
    required this.cipherBytes,
    required this.algorithm,
    required this.strength,
    required this.cipherPreview,
    required this.plainBytes,
    required this.keyFileSha256,
    required this.keyProtection,
    required this.workspaceProtection,
    this.fileName,
    this.mediaType,
  });

  final Uint8List envelopeBytes;
  final Uint8List cipherBytes;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final String cipherPreview;
  final int plainBytes;
  final String? keyFileSha256;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
  final String? fileName;
  final String? mediaType;
}

class ToolboxCryptoEnvelopeSizeEstimate {
  const ToolboxCryptoEnvelopeSizeEstimate({
    required this.minimumBytes,
    required this.recommendedBytes,
    required this.minimumCipherBytes,
    required this.recommendedCipherBytes,
  });

  final int minimumBytes;
  final int recommendedBytes;
  final int minimumCipherBytes;
  final int recommendedCipherBytes;
}

class ToolboxCryptoKdfResourceEstimate {
  const ToolboxCryptoKdfResourceEstimate.internal({
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
    required this.estimatedMemoryBytes,
  });

  final int memoryKib;
  final int iterations;
  final int parallelism;
  final int estimatedMemoryBytes;

  bool get requiresExplicitResourceConfirmation =>
      memoryKib != ToolboxCryptoStrength.standard.argon2MemoryKib ||
      iterations != ToolboxCryptoStrength.standard.argon2Iterations ||
      parallelism != ToolboxCryptoStrength.standard.argon2Parallelism;

  bool matches(ToolboxCryptoKdfResourceEstimate other) =>
      memoryKib == other.memoryKib &&
      iterations == other.iterations &&
      parallelism == other.parallelism &&
      estimatedMemoryBytes == other.estimatedMemoryBytes;
}

class ToolboxCryptoDecryptResult {
  const ToolboxCryptoDecryptResult({
    required this.plainBytes,
    required this.algorithm,
    required this.strength,
    required this.cipherPreview,
    required this.keyFileSha256,
    required this.keyProtection,
    required this.workspaceProtection,
    this.fileName,
    this.mediaType,
  });

  final Uint8List plainBytes;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final String cipherPreview;
  final String? keyFileSha256;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
  final String? fileName;
  final String? mediaType;
}

class ToolboxCryptoHashResult {
  const ToolboxCryptoHashResult({
    required this.algorithm,
    required this.hex,
    required this.base64,
  });

  final ToolboxCryptoHashAlgorithm algorithm;
  final String hex;
  final String base64;
}

class ToolboxCryptoKeyFileResult {
  final CryptoNativeMemoryProtection? workspaceProtection;

  const ToolboxCryptoKeyFileResult({
    this.workspaceProtection,
    required this.bytes,
    required this.length,
    required this.sha256,
    required this.fileName,
  });

  final Uint8List bytes;
  final int length;
  final String sha256;
  final String fileName;
}

class ToolboxCryptoKeyFileInput {
  factory ToolboxCryptoKeyFileInput({
    required String name,
    required Uint8List bytes,
  }) {
    final nameUtf8Bytes = cryptoValidateKeyFileNameResource(name);
    if (bytes.length < cryptoMinKeyFileBytes ||
        bytes.length > cryptoMaxKeyFileBytes) {
      throw const ToolboxCryptoException(
        'Key file length must be between 32 bytes and 1 MB.',
      );
    }
    final sortName = name.toLowerCase();
    final ownedBytes = Uint8List.fromList(bytes);
    Uint8List? digestBytes;
    try {
      final digest = crypto.sha256.convert(ownedBytes);
      digestBytes = Uint8List.fromList(digest.bytes);
      return ToolboxCryptoKeyFileInput._owned(
        name: name,
        cryptoSortName: sortName,
        cryptoNameUtf8Bytes: nameUtf8Bytes,
        bytes: ownedBytes,
        cryptoSha256Bytes: digestBytes,
        sha256: digest.toString(),
        sha256Base64: base64Encode(digest.bytes),
      );
    } catch (_) {
      wipeSensitiveListBestEffort(ownedBytes);
      wipeSensitiveListBestEffort(digestBytes);
      rethrow;
    }
  }

  ToolboxCryptoKeyFileInput._owned({
    required this.name,
    required this.cryptoSortName,
    required this.cryptoNameUtf8Bytes,
    required this.bytes,
    required this.cryptoSha256Bytes,
    required this.sha256,
    required this.sha256Base64,
  });

  final String name;
  final Uint8List bytes;
  final String sha256;
  final String sha256Base64;
  final String cryptoSortName;
  final int cryptoNameUtf8Bytes;
  final Uint8List cryptoSha256Bytes;

  Uint8List copySha256Bytes() => Uint8List.fromList(cryptoSha256Bytes);

  void wipeDigestBytes() {
    wipeSensitiveListBestEffort(cryptoSha256Bytes);
  }

  void wipe() {
    wipeSensitiveListBestEffort(bytes);
    wipeDigestBytes();
  }
}

class ToolboxCryptoKeyFileEntryInfo {
  const ToolboxCryptoKeyFileEntryInfo({
    required this.name,
    required this.length,
    required this.sha256,
  });

  final String name;
  final int length;
  final String sha256;
}

class ToolboxCryptoCombinedKeyFileResult {
  const ToolboxCryptoCombinedKeyFileResult({
    required this.bytes,
    required this.length,
    required this.sha256,
    required this.fileName,
    required this.entries,
  });

  final Uint8List bytes;
  final int length;
  final String sha256;
  final String fileName;
  final List<ToolboxCryptoKeyFileEntryInfo> entries;
}

class ToolboxCryptoKeyFileBundleResourceEstimate {
  const ToolboxCryptoKeyFileBundleResourceEstimate({
    required this.entryCount,
    required this.rawBytes,
    required this.metadataBytes,
    required this.canonicalBytes,
    required this.outputBytes,
  });

  final int entryCount;
  final int rawBytes;
  final int metadataBytes;
  final int canonicalBytes;
  final int outputBytes;
}

final class ToolboxCryptoDigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _value;

  crypto.Digest get value {
    final value = _value;
    if (value == null) {
      throw StateError('Key-file digest is not available.');
    }
    return value;
  }

  @override
  void add(crypto.Digest data) {
    if (_value != null) {
      throw StateError('Key-file digest was emitted more than once.');
    }
    _value = data;
  }

  @override
  void close() {}
}
