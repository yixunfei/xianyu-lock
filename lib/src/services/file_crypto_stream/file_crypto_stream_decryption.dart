import 'dart:math' as math;

import '../../core/security/sensitive_bytes.dart';
import 'file_crypto_stream_dependencies.dart';
import 'file_crypto_stream_models.dart';
import 'file_crypto_stream_support.dart';

/// Takes ownership immediately, including when the first checkpoint fails.
Future<void> consumeFileCryptoPlainChunk(
  Uint8List chunk,
  ToolboxCryptoOperationBudget budget,
  Future<void> Function(Uint8List) consume,
) async {
  try {
    budget.checkpoint();
    await consume(chunk);
  } finally {
    wipeSensitiveListBestEffort(chunk);
  }
}

final class _FileCryptoDecryptionRequest {
  const _FileCryptoDecryptionRequest({
    required this.envelopeStream,
    required this.envelopeLength,
    required this.write,
    required this.credential,
    required this.keyFileBytes,
    required this.confirmedKdfCost,
    required this.operationBudget,
    required this.inputWaitsAreCancelable,
    required this.recipientPrivateKey,
  });

  final Stream<List<int>> envelopeStream;
  final int envelopeLength;
  final ToolboxCryptoStreamWriter write;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final ToolboxCryptoFileKdfCost? confirmedKdfCost;
  final ToolboxCryptoOperationBudget? operationBudget;
  final bool inputWaitsAreCancelable;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
}

@internal
final class FileCryptoStreamDecryptor extends FileCryptoStreamSupport {
  FileCryptoStreamDecryptor(super.runtime);

  Future<ToolboxCryptoFileStreamResult> decryptStream({
    required Stream<List<int>> envelopeStream,
    required int envelopeLength,
    required ToolboxCryptoStreamWriter write,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoFileKdfCost? confirmedKdfCost,
    ToolboxCryptoOperationBudget? operationBudget,
    bool inputWaitsAreCancelable = true,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    final request = _FileCryptoDecryptionRequest(
      envelopeStream: envelopeStream,
      envelopeLength: envelopeLength,
      write: write,
      credential: credential,
      keyFileBytes: keyFileBytes,
      confirmedKdfCost: confirmedKdfCost,
      operationBudget: operationBudget,
      inputWaitsAreCancelable: inputWaitsAreCancelable,
      recipientPrivateKey: recipientPrivateKey,
    );
    return _prepareDecryption(request).run();
  }

  _FileCryptoDecryptionSession _prepareDecryption(
    _FileCryptoDecryptionRequest request,
  ) {
    if (request.envelopeLength <= 0) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    if (request.envelopeLength > ToolboxCryptoService.maxEnvelopeBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    fileCryptoValidateFileKeyMaterial(request.keyFileBytes);
    final budget =
        request.operationBudget ??
        ToolboxCryptoOperationBudget.forDeclaredBytes(request.envelopeLength);
    budget.checkpoint();
    return _FileCryptoDecryptionSession(
      runtime: fileCryptoRuntime,
      request: request,
      budget: budget,
    );
  }
}

final class _FileCryptoDecryptionSession extends FileCryptoStreamSupport {
  _FileCryptoDecryptionSession({
    required FileCryptoStreamRuntime runtime,
    required this.request,
    required this.budget,
  }) : reader = FileStreamReader(
         request.envelopeStream,
         declaredLength: request.envelopeLength,
         budget: budget,
         inputWaitsAreCancelable: request.inputWaitsAreCancelable,
       ),
       super(runtime);

  final _FileCryptoDecryptionRequest request;
  final ToolboxCryptoOperationBudget budget;
  final FileStreamReader reader;
  final FileCryptoIncrementalDigest outputDigest =
      FileCryptoIncrementalDigest();

  CryptoNativeKeyHandle? rootKey;
  CryptoNativeKeyHandle? payloadKeyMaterial;
  CryptoNativeMemoryProtection? keyProtection;
  CryptoNativeMemoryProtection? workspaceProtection;
  CryptoNativeFileSession? payloadSession;
  Uint8List? manifestPlain;
  Uint8List? activeChunk;
  Uint8List? header;
  FileCryptoParsedHeader? parsedHeader;
  FileCryptoManifest? manifest;
  FileCryptoIncrementalMac? transcript;
  RecoveredRecipientKeySecret? recipientSecret;
  int? cipherChunkBytes;
  int? expectedEnvelopeBytes;
  int writtenPlainBytes = 0;

  Future<ToolboxCryptoFileStreamResult> run() async {
    try {
      await _readAndValidateHeader();
      _recoverRecipientSecret();
      _deriveRootKey();
      _decryptManifest();
      _initializePayload();
      await _decryptPayload();
      await _verifyTranscript();
      budget.checkpoint();
      return _buildResult();
    } finally {
      await _cleanup();
    }
  }

  void _recoverRecipientSecret() {
    final capsule = parsedHeader!.recipientCapsuleBytes;
    final privateKey = request.recipientPrivateKey;
    if (capsule.isEmpty) {
      if (privateKey != null) {
        throw const ToolboxCryptoException(
          'This file uses a passphrase or key file, not a recipient private key.',
        );
      }
      return;
    }
    if (privateKey == null) {
      throw const ToolboxCryptoException('Recipient private key is required.');
    }
    if (request.credential != null ||
        (request.keyFileBytes?.isNotEmpty ?? false)) {
      throw const ToolboxCryptoException(
        'Recipient-key decryption cannot be combined with a passphrase or key file.',
      );
    }
    recipientSecret = fileCryptoRecoverRecipientKeyCapsuleWithNativeKey(
      envelopeBytes: capsule,
      privateKey: privateKey,
    );
  }

  Future<void> _readAndValidateHeader() async {
    parsedHeader = await fileCryptoReadHeader(reader);
    header = parsedHeader!.bytes;
    fileCryptoKdf.validate(parsedHeader!.kdf);
    final untrustedCost = fileCryptoKdfCostForProfile(
      parsedHeader!.kdfProfileId,
    );
    final confirmed = request.confirmedKdfCost;
    if (confirmed != null &&
        (confirmed.profileId != untrustedCost.profileId ||
            confirmed.memoryKib != untrustedCost.memoryKib ||
            confirmed.iterations != untrustedCost.iterations ||
            confirmed.parallelism != untrustedCost.parallelism)) {
      throw const ToolboxCryptoException(
        'Crypto KDF changed after confirmation.',
      );
    }
    if (untrustedCost.requiresExplicitResourceConfirmation &&
        confirmed == null) {
      throw const ToolboxCryptoException(
        'High-cost KDF requires explicit confirmation.',
      );
    }
  }

  void _deriveRootKey() {
    budget.checkpoint();
    final derived = fileCryptoKdf.derive(
      credential: recipientSecret == null ? request.credential : null,
      keyFileBytes: recipientSecret?.secret ?? request.keyFileBytes,
      salt: parsedHeader!.salt,
      macAlgorithm: ToolboxCryptoMacAlgorithm.sha256,
      kdfSettings: parsedHeader!.kdf,
    );
    rootKey = derived.key;
    keyProtection = derived.key.protection;
    workspaceProtection = derived.workspaceProtection;
    budget.checkpoint();
  }

  void _decryptManifest() {
    final metadataKey = fileCryptoChunkPipeline.deriveFileKey(
      rootKey!,
      parsedHeader!.salt,
      'manifest-aead-key',
      32,
      fileFormatVersion: parsedHeader!.formatVersion,
    );
    final bootAad = fileCryptoBootAssociatedData(
      fileFormatVersion: parsedHeader!.formatVersion,
      kdfProfileId: parsedHeader!.kdfProfileId,
      recipientCapsuleBytes: parsedHeader!.recipientCapsuleBytes,
      salt: parsedHeader!.salt,
      manifestNonce: parsedHeader!.manifestNonce,
    );
    try {
      manifestPlain = symmetricAes256GcmTransform(
        encrypt: false,
        input: parsedHeader!.manifestCipher,
        key: metadataKey,
        nonce: parsedHeader!.manifestNonce,
        associatedData: bootAad,
      );
    } finally {
      metadataKey.dispose();
      wipeFileCryptoBytes(bootAad);
    }
    manifest = fileCryptoParseManifest(
      manifestPlain!,
      kdfProfileId: parsedHeader!.kdfProfileId,
      fileFormatVersion: parsedHeader!.formatVersion,
      headerBytes: header!.length,
    );
    validateFileCryptoAlgorithmAndSecret(
      algorithm: manifest!.algorithm,
      credential: recipientSecret == null ? request.credential : null,
      keyFileBytes: recipientSecret?.secret ?? request.keyFileBytes,
    );
    if (recipientSecret?.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2 &&
        manifest!.algorithm != ToolboxCryptoAlgorithm.sm4Gcm) {
      throw const ToolboxCryptoException(
        'SM2 recipient encryption requires the SM4-GCM content cipher.',
      );
    }
  }

  void _initializePayload() {
    cipherChunkBytes = fileCryptoCipherChunkBytesForStages(manifest!.stages);
    expectedEnvelopeBytes = fileCryptoCheckedEnvelopeLength(
      headerBytes: header!.length,
      chunkCount: manifest!.chunkCount,
      cipherChunkBytes: cipherChunkBytes!,
      lastChunkPlainBytes: manifest!.lastChunkPlainBytes,
    );
    if (expectedEnvelopeBytes != request.envelopeLength ||
        expectedEnvelopeBytes != manifest!.targetBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    payloadKeyMaterial = fileCryptoChunkPipeline.derivePayloadKeyMaterial(
      rootKey: rootKey!,
      fileSalt: parsedHeader!.salt,
      materialBits: manifest!.derivedKeyMaterialBits,
      fileFormatVersion: manifest!.formatVersion,
    );
    final payloadKeySource = payloadKeyMaterial!;
    payloadSession = fileCryptoChunkPipeline.createSession(
      payloadKeyMaterial: payloadKeySource,
      payloadKeyMaterialBits: manifest!.derivedKeyMaterialBits,
      fileSalt: parsedHeader!.salt,
      algorithm: manifest!.algorithm,
      stages: manifest!.stages,
      nonceSeed: manifest!.nonceSeed,
      header: header!,
      fileFormatVersion: manifest!.formatVersion,
    );
    transcript = FileCryptoIncrementalMac(payloadSession!);
    fileCryptoInitializeTranscript(
      transcript: transcript!,
      fileFormatVersion: manifest!.formatVersion,
      algorithm: manifest!.algorithm,
      stages: manifest!.stages,
      header: header!,
      chunkCount: manifest!.chunkCount,
      cipherChunkBytes: cipherChunkBytes!,
      lastChunkPlainBytes: manifest!.lastChunkPlainBytes,
      envelopeBytes: expectedEnvelopeBytes!,
    );
  }

  Future<void> _decryptPayload() async {
    for (
      var chunkIndex = 0;
      chunkIndex < manifest!.chunkCount;
      chunkIndex += 1
    ) {
      final expectedPlainChunkBytes = chunkIndex == manifest!.chunkCount - 1
          ? manifest!.lastChunkPlainBytes
          : chunkBytes;
      activeChunk = await reader.readExact(
        expectedPlainChunkBytes +
            (manifest!.stages.length * fileCryptoAeadTagBytes),
      );
      fileCryptoUpdateTranscriptRecord(
        transcript!,
        fileFormatVersion: manifest!.formatVersion,
        chunkIndex: chunkIndex,
        cipherChunk: activeChunk!,
      );
      final plainChunk = fileCryptoChunkPipeline.decryptChunk(
        session: payloadSession!,
        cipherChunk: activeChunk!,
        chunkIndex: chunkIndex,
        chunkCount: manifest!.chunkCount,
        expectedPlainLength: expectedPlainChunkBytes,
      );
      await consumeFileCryptoPlainChunk(plainChunk, budget, (chunk) {
        wipeFileCryptoBytes(activeChunk);
        activeChunk = null;
        return _writePlainChunk(chunk, chunkIndex);
      });
    }
    if (writtenPlainBytes != manifest!.plainBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  Future<void> _writePlainChunk(Uint8List plainChunk, int chunkIndex) async {
    final isDataChunk = chunkIndex < manifest!.dataChunkCount;
    final remaining = manifest!.plainBytes - writtenPlainBytes;
    final writeLength = isDataChunk
        ? math.min(chunkBytes, math.max(remaining, 0))
        : 0;
    if (isDataChunk &&
        chunkIndex < manifest!.dataChunkCount - 1 &&
        writeLength != chunkBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    if (writeLength > 0) {
      final output = Uint8List.sublistView(plainChunk, 0, writeLength);
      outputDigest.update(output);
      await budget.complete(() => request.write(output));
      budget.checkpoint();
      writtenPlainBytes += writeLength;
    }
  }

  Future<void> _verifyTranscript() async {
    final actualMac = await reader.readExact(transcriptMacBytes);
    await reader.ensureDone();
    final expectedMac = transcript!.finish();
    try {
      if (!fileCryptoConstantTimeEquals(actualMac, expectedMac)) {
        throw const ToolboxCryptoException(
          'Passphrase mismatch or payload is damaged.',
        );
      }
    } finally {
      wipeFileCryptoBytes(actualMac);
      wipeFileCryptoBytes(expectedMac);
    }
  }

  ToolboxCryptoFileStreamResult _buildResult() {
    return ToolboxCryptoFileStreamResult(
      inputBytes: request.envelopeLength,
      outputBytes: manifest!.plainBytes,
      outputSha256: finishFileCryptoIncrementalDigestHex(outputDigest),
      algorithm: manifest!.algorithm,
      strength: manifest!.strength,
      chunkCount: manifest!.chunkCount,
      paddingPolicy: manifest!.paddingPolicy,
      coverChunkCount: manifest!.coverChunkCount,
      maximumChunkBufferBytes: math.max(maxStreamEventBytes, cipherChunkBytes!),
      keyProtection: keyProtection!,
      workspaceProtection: workspaceProtection!,
      fileName: manifest!.fileName,
      mediaType: manifest!.mediaType,
    );
  }

  Future<void> _cleanup() async {
    try {
      await reader.cancel();
    } on Object {
      // Cleanup must not replace the primary parser/authentication failure.
    } finally {
      disposeFileCryptoBestEffort(() => payloadSession?.dispose());
      payloadSession = null;
      disposeFileCryptoBestEffort(outputDigest.dispose);
      disposeFileCryptoBestEffort(() => rootKey?.dispose());
      rootKey = null;
      disposeFileCryptoBestEffort(() => payloadKeyMaterial?.dispose());
      payloadKeyMaterial = null;
      wipeFileCryptoBytes(manifestPlain);
      wipeFileCryptoBytes(activeChunk);
      wipeFileCryptoBytes(header);
      wipeFileCryptoBytes(parsedHeader?.salt);
      wipeFileCryptoBytes(parsedHeader?.manifestNonce);
      wipeFileCryptoBytes(parsedHeader?.manifestCipher);
      wipeFileCryptoBytes(parsedHeader?.recipientCapsuleBytes);
      wipeFileCryptoBytes(manifest?.nonceSeed);
      recipientSecret?.wipe();
    }
  }
}
