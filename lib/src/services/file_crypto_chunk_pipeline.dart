import 'dart:convert';
import 'dart:typed_data';

import '../core/security/sensitive_bytes.dart';

import '../core/crypto/crypto_types.dart';
import '../features/crypto_tools/infrastructure/symmetric_crypto_stage_engine.dart';
import 'crypto_native/crypto_native.dart';
import 'file_crypto_format_policy.dart';

/// Owns CVFILE01 protected-key expansion and native cascade sessions.
final class FileCryptoChunkPipeline {
  FileCryptoChunkPipeline({FileCryptoFormatPolicy? formatPolicy})
    : _formatPolicy = formatPolicy ?? const FileCryptoFormatPolicy();

  final FileCryptoFormatPolicy _formatPolicy;

  /// Derives the caller-selected amount of intermediate payload material.
  ///
  /// Arbitrary bit lengths are supported. Unused low bits in the final byte
  /// are cleared before the material becomes an HKDF input key.
  CryptoNativeKeyHandle derivePayloadKeyMaterial({
    required CryptoNativeKeyHandle rootKey,
    required Uint8List fileSalt,
    required int materialBits,
    int fileFormatVersion = FileCryptoFormat.version,
  }) {
    _formatPolicy.validateDerivedKeyMaterialBits(materialBits);
    final materialBytes = (materialBits + 7) ~/ 8;
    return deriveFileKey(
      rootKey,
      fileSalt,
      'payload-derived-material|$materialBits',
      materialBytes,
      fileFormatVersion: fileFormatVersion,
    );
  }

  /// RFC 5869 HKDF-SHA256 dedicated to CVFILE01 and executed by Rust.
  CryptoNativeKeyHandle deriveFileKey(
    CryptoNativeKeyHandle rootKey,
    Uint8List fileSalt,
    String purpose,
    int length, {
    int fileFormatVersion = FileCryptoFormat.version,
  }) {
    if (rootKey.length <= 0 ||
        fileSalt.length != FileCryptoFormat.saltBytes ||
        purpose.isEmpty ||
        length <= 0 ||
        length > 255 * 32) {
      throw const ToolboxCryptoException('Crypto key derivation is invalid.');
    }
    final formatLabel = _formatPolicy.formatLabel(fileFormatVersion);
    final hkdfSalt = Uint8List.fromList(<int>[
      ...utf8.encode('$formatLabel/HKDF-SHA256/salt'),
      0,
      ...fileSalt,
    ]);
    final info = Uint8List.fromList(
      utf8.encode('$formatLabel/HKDF-SHA256/$purpose'),
    );
    try {
      return CryptoNativeProtectedKey.deriveHkdfSha256Key(
        key: rootKey,
        salt: hkdfSalt,
        info: info,
        outputLength: length,
      );
    } on Object {
      throw const ToolboxCryptoException('Crypto key derivation is invalid.');
    } finally {
      _wipe(hkdfSalt);
      _wipe(info);
    }
  }

  CryptoNativeFileSession createSession({
    required CryptoNativeKeyHandle payloadKeyMaterial,
    required int payloadKeyMaterialBits,
    required Uint8List fileSalt,
    required ToolboxCryptoAlgorithm algorithm,
    required List<CryptoStage> stages,
    required Uint8List nonceSeed,
    required Uint8List header,
    required int fileFormatVersion,
  }) {
    _formatPolicy.requireCurrentFormat(fileFormatVersion);
    final expectedMaterialBytes = (payloadKeyMaterialBits + 7) ~/ 8;
    if (payloadKeyMaterial.length != expectedMaterialBytes ||
        fileSalt.length != FileCryptoFormat.saltBytes ||
        nonceSeed.length != FileCryptoFormat.nonceSeedBytes ||
        header.isEmpty ||
        stages.isEmpty ||
        stages.length > FileCryptoFormat.maxStages ||
        stages.any((stage) => !_formatPolicy.isAeadStage(stage))) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    try {
      return CryptoNative.createFileSession(
        payloadKeyMaterial: payloadKeyMaterial,
        payloadKeyMaterialBits: payloadKeyMaterialBits,
        fileSalt: fileSalt,
        algorithmId: algorithm.id,
        stages: stages.map(_nativeAlgorithm).toList(growable: false),
        nonceSeed: nonceSeed,
        header: header,
      );
    } on Object {
      throw const ToolboxCryptoException('Crypto session creation failed.');
    }
  }

  Uint8List encryptChunk({
    required CryptoNativeFileSession session,
    required Uint8List plainChunk,
    required int chunkIndex,
    required int chunkCount,
  }) {
    _formatPolicy.validateChunkIndex(chunkIndex, chunkCount);
    if (plainChunk.length > FileCryptoFormat.chunkBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return _processSession(
      session: session,
      encrypt: true,
      chunkIndex: chunkIndex,
      chunkCount: chunkCount,
      expectedPlainLength: plainChunk.length,
      input: plainChunk,
    );
  }

  Uint8List decryptChunk({
    required CryptoNativeFileSession session,
    required Uint8List cipherChunk,
    required int chunkIndex,
    required int chunkCount,
    required int expectedPlainLength,
  }) {
    _formatPolicy.validateChunkIndex(chunkIndex, chunkCount);
    if (expectedPlainLength < 0 ||
        expectedPlainLength > FileCryptoFormat.chunkBytes ||
        cipherChunk.length !=
            expectedPlainLength +
                session.stageCount * FileCryptoFormat.aeadTagBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return _processSession(
      session: session,
      encrypt: false,
      chunkIndex: chunkIndex,
      chunkCount: chunkCount,
      expectedPlainLength: expectedPlainLength,
      input: cipherChunk,
    );
  }

  Uint8List _processSession({
    required CryptoNativeFileSession session,
    required bool encrypt,
    required int chunkIndex,
    required int chunkCount,
    required int expectedPlainLength,
    required Uint8List input,
  }) {
    try {
      return session.processChunk(
        encrypt: encrypt,
        chunkIndex: chunkIndex,
        chunkCount: chunkCount,
        expectedPlainLength: expectedPlainLength,
        input: input,
      );
    } on CryptoNativeException catch (error) {
      if (!encrypt && error.isAuthenticationFailure) {
        throw const ToolboxCryptoAuthenticationException();
      }
      throw const ToolboxCryptoException('Encryption engine error.');
    } on Object {
      if (!encrypt) {
        throw const ToolboxCryptoAuthenticationException();
      }
      throw const ToolboxCryptoException('Encryption engine error.');
    }
  }

  CryptoNativeAeadAlgorithm _nativeAlgorithm(CryptoStage stage) {
    final algorithm = switch (stage.id) {
      'aes_gcm' => CryptoNativeAeadAlgorithm.aes256Gcm,
      'xchacha20_poly1305' => CryptoNativeAeadAlgorithm.xchacha20Poly1305,
      'camellia_gcm' => CryptoNativeAeadAlgorithm.camellia256Gcm,
      'twofish_gcm' => CryptoNativeAeadAlgorithm.twofish256Gcm,
      'serpent_gcm' => CryptoNativeAeadAlgorithm.serpent256Gcm,
      'kuznyechik_gcm' => CryptoNativeAeadAlgorithm.kuznyechikGcm,
      'sm4_gcm' => CryptoNativeAeadAlgorithm.sm4Gcm,
      _ => throw const ToolboxCryptoException('Crypto envelope is invalid.'),
    };
    if (algorithm.keyBytes != stage.keyBytes ||
        algorithm.nonceBytes != stage.nonceBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return algorithm;
  }
}

void _wipe(Uint8List? bytes) {
  wipeSensitiveListBestEffort(bytes);
}
