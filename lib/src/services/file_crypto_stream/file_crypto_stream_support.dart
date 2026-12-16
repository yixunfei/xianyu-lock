import '../../core/security/sensitive_bytes.dart';

import 'file_crypto_stream_dependencies.dart';
import 'file_crypto_stream_models.dart';

String finishFileCryptoIncrementalDigestHex(
  FileCryptoIncrementalDigest digest,
) {
  Uint8List? bytes;
  try {
    bytes = digest.finish();
    return fileCryptoHexDigest(bytes);
  } finally {
    wipeSensitiveBytes(bytes);
  }
}

void disposeFileCryptoBestEffort(void Function() dispose) {
  try {
    dispose();
  } on Object {
    // Continue releasing the remaining native handles and owned buffers.
  }
}

@internal
class FileCryptoStreamSupport {
  FileCryptoStreamSupport(FileCryptoStreamRuntime runtime)
    : fileCryptoRuntime = runtime,
      fileCryptoKdf = runtime.kdf,
      fileCryptoRecipientCodec = runtime.recipientCodec,
      fileCryptoHeaderManifestCodec = runtime.headerManifestCodec,
      fileCryptoChunkPipeline = runtime.chunkPipeline;

  final FileCryptoStreamRuntime fileCryptoRuntime;
  final RootKeyDerivation fileCryptoKdf;
  final RecipientEnvelopeCodec fileCryptoRecipientCodec;
  final FileCryptoHeaderManifestCodec fileCryptoHeaderManifestCodec;
  final FileCryptoChunkPipeline fileCryptoChunkPipeline;

  void validateManifestMapForTesting(
    Map<String, Object?> manifest, {
    int kdfProfileId = 0x01,
    int fileFormatVersion = formatVersion,
  }) {
    Uint8List? manifestPlain;
    FileCryptoManifest? parsed;
    try {
      manifestPlain = fileCryptoEncodeManifestPlain(manifest);
      parsed = fileCryptoParseManifest(
        manifestPlain,
        kdfProfileId: kdfProfileId,
        fileFormatVersion: fileFormatVersion,
      );
    } finally {
      wipeFileCryptoBytes(parsed?.nonceSeed);
      wipeFileCryptoBytes(manifestPlain);
    }
  }

  Uint8List fileCryptoBootAssociatedData({
    required int fileFormatVersion,
    required int kdfProfileId,
    required Uint8List recipientCapsuleBytes,
    required Uint8List salt,
    required Uint8List manifestNonce,
  }) {
    return fileCryptoHeaderManifestCodec.bootAssociatedData(
      fileFormatVersion: fileFormatVersion,
      kdfProfileId: kdfProfileId,
      recipientCapsuleBytes: recipientCapsuleBytes,
      salt: salt,
      manifestNonce: manifestNonce,
    );
  }

  Uint8List fileCryptoEncodeHeader({
    required int fileFormatVersion,
    required int kdfProfileId,
    required Uint8List recipientCapsuleBytes,
    required Uint8List salt,
    required Uint8List manifestNonce,
    required Uint8List manifestCipher,
  }) {
    return fileCryptoHeaderManifestCodec.encodeHeader(
      fileFormatVersion: fileFormatVersion,
      kdfProfileId: kdfProfileId,
      recipientCapsuleBytes: recipientCapsuleBytes,
      salt: salt,
      manifestNonce: manifestNonce,
      manifestCipher: manifestCipher,
    );
  }

  Future<FileCryptoParsedHeader> fileCryptoReadHeader(FileStreamReader reader) {
    return fileCryptoHeaderManifestCodec.readHeader(reader);
  }

  Uint8List fileCryptoEncodeManifestPlain(Map<String, Object?> manifest) {
    return fileCryptoHeaderManifestCodec.encodeManifestPlain(manifest);
  }

  FileCryptoManifest fileCryptoParseManifest(
    Uint8List bytes, {
    required int kdfProfileId,
    required int fileFormatVersion,
    int headerBytes = FileCryptoFormat.minimumHeaderBytes,
  }) {
    return fileCryptoHeaderManifestCodec.parseManifest(
      bytes,
      kdfProfileId: kdfProfileId,
      fileFormatVersion: fileFormatVersion,
      headerBytes: headerBytes,
    );
  }

  RecipientKeyCapsuleContext fileCryptoCreateRecipientKeyCapsule(
    String publicKeyText,
  ) {
    final result = fileCryptoRecipientCodec.createKeyCapsule(publicKeyText);
    if (result.envelopeBytes.length >
        FileCryptoFormat.maxRecipientCapsuleBytes) {
      result.wipe();
      throw const ToolboxCryptoException('Recipient key capsule is too large.');
    }
    return result;
  }

  int fileCryptoEstimateRecipientKeyCapsuleLength(String publicKeyText) {
    final length = fileCryptoRecipientCodec.estimateKeyCapsuleLength(
      publicKeyText,
    );
    if (length > FileCryptoFormat.maxRecipientCapsuleBytes) {
      throw const ToolboxCryptoException('Recipient key capsule is too large.');
    }
    return length;
  }

  RecoveredRecipientKeySecret
  fileCryptoRecoverRecipientKeyCapsuleWithNativeKey({
    required Uint8List envelopeBytes,
    required CryptoNativeAsymmetricKey privateKey,
  }) {
    return fileCryptoRecipientCodec.recoverKeyCapsuleWithNativeKey(
      envelopeBytes: envelopeBytes,
      privateKey: privateKey,
    );
  }

  FileCryptoEncryptionPlan fileCryptoPlanForEncryption({
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoKeyBits keyBits,
    required List<ToolboxCryptoCascadeCipher>? cascade,
  }) {
    if (keyBits != ToolboxCryptoKeyBits.bits256) {
      throw const ToolboxCryptoException(
        'File encryption requires a 256-bit KDF profile.',
      );
    }
    final stages = stagesFor(algorithm, cascade: cascade, keyBits: keyBits);
    if (stages.isEmpty ||
        stages.length > fileCryptoMaxStages ||
        stages.any((stage) => !fileCryptoIsAeadStage(stage))) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    return FileCryptoEncryptionPlan(
      stages: List<CryptoStage>.unmodifiable(stages),
    );
  }

  int fileCryptoCipherChunkBytesForStages(List<CryptoStage> stages) {
    return fileCryptoHeaderManifestCodec.policy.cipherChunkBytesForStages(
      stages,
    );
  }

  bool fileCryptoIsAeadStage(CryptoStage stage) {
    return fileCryptoHeaderManifestCodec.policy.isAeadStage(stage);
  }

  String fileCryptoFormatLabel(int fileFormatVersion) {
    return fileCryptoHeaderManifestCodec.policy.formatLabel(fileFormatVersion);
  }

  String fileCryptoManifestFormatForVersion(int fileFormatVersion) {
    return fileCryptoHeaderManifestCodec.policy.manifestFormatForVersion(
      fileFormatVersion,
    );
  }

  void fileCryptoRequireCurrentFormat(int fileFormatVersion) {
    fileCryptoHeaderManifestCodec.policy.requireCurrentFormat(
      fileFormatVersion,
    );
  }

  void fileCryptoValidateDerivedKeyMaterialBits(int bits) {
    fileCryptoHeaderManifestCodec.policy.validateDerivedKeyMaterialBits(bits);
  }

  int fileCryptoCheckedEnvelopeLength({
    required int headerBytes,
    required int chunkCount,
    required int cipherChunkBytes,
    required int lastChunkPlainBytes,
  }) {
    return fileCryptoHeaderManifestCodec.policy.checkedEnvelopeLength(
      headerBytes: headerBytes,
      chunkCount: chunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: lastChunkPlainBytes,
    );
  }

  FileCryptoPaddingPlan fileCryptoPaddingPlanForEncryption({
    required ToolboxCryptoFilePaddingPolicy policy,
    required int compactChunkCount,
    required int cipherChunkBytes,
    required int? fixedTargetBytes,
    required int maximumRandomCoverChunks,
    required int headerBytes,
  }) {
    if (maximumRandomCoverChunks < 0 ||
        maximumRandomCoverChunks > maxRandomCoverChunks) {
      throw const ToolboxCryptoException('Cover chunk limit is invalid.');
    }
    final minimumBytes = fileCryptoCheckedEnvelopeLength(
      headerBytes: headerBytes,
      chunkCount: compactChunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: chunkBytes,
    );
    final requestedCoverChunks = maximumRandomCoverChunks == 0
        ? 0
        : fileCryptoSecureRandom.nextInt(maximumRandomCoverChunks + 1);
    switch (policy) {
      case ToolboxCryptoFilePaddingPolicy.compact:
        final chunkCount = compactChunkCount + requestedCoverChunks;
        final compactTarget = fileCryptoCheckedEnvelopeLength(
          headerBytes: headerBytes,
          chunkCount: chunkCount,
          cipherChunkBytes: cipherChunkBytes,
          lastChunkPlainBytes: chunkBytes,
        );
        return FileCryptoPaddingPlan(
          chunkCount: chunkCount,
          coverChunkCount: requestedCoverChunks,
          lastChunkPlainBytes: chunkBytes,
          targetBytes: compactTarget,
        );
      case ToolboxCryptoFilePaddingPolicy.sizeClass:
        final requestedMinimum = fileCryptoCheckedEnvelopeLength(
          headerBytes: headerBytes,
          chunkCount: compactChunkCount + requestedCoverChunks,
          cipherChunkBytes: cipherChunkBytes,
          lastChunkPlainBytes: chunkBytes,
        );
        return fileCryptoPaddingPlanForExactTarget(
          compactChunkCount: compactChunkCount,
          headerBytes: headerBytes,
          targetBytes: fileCryptoNextSizeClass(requestedMinimum),
          cipherChunkBytes: cipherChunkBytes,
        );
      case ToolboxCryptoFilePaddingPolicy.powerOfTwo:
        final requestedMinimum = fileCryptoCheckedEnvelopeLength(
          headerBytes: headerBytes,
          chunkCount: compactChunkCount + requestedCoverChunks,
          cipherChunkBytes: cipherChunkBytes,
          lastChunkPlainBytes: chunkBytes,
        );
        return fileCryptoPaddingPlanForExactTarget(
          compactChunkCount: compactChunkCount,
          headerBytes: headerBytes,
          targetBytes: fileCryptoNextPowerOfTwoEnvelopeLength(requestedMinimum),
          cipherChunkBytes: cipherChunkBytes,
        );
      case ToolboxCryptoFilePaddingPolicy.fixedTarget:
        if (fixedTargetBytes == null ||
            fixedTargetBytes < minimumBytes ||
            fixedTargetBytes > ToolboxCryptoService.maxEnvelopeBytes) {
          throw const ToolboxCryptoException(
            'Fixed target is outside the allowed range.',
          );
        }
        return fileCryptoPaddingPlanForExactTarget(
          compactChunkCount: compactChunkCount,
          headerBytes: headerBytes,
          targetBytes: fixedTargetBytes,
          cipherChunkBytes: cipherChunkBytes,
        );
    }
  }

  FileCryptoPaddingPlan fileCryptoPaddingPlanForExactTarget({
    required int compactChunkCount,
    required int headerBytes,
    required int targetBytes,
    required int cipherChunkBytes,
  }) {
    return _fileCryptoPaddingPlanForExactTarget(
      compactChunkCount: compactChunkCount,
      headerBytes: headerBytes,
      targetBytes: targetBytes,
      cipherChunkBytes: cipherChunkBytes,
    );
  }

  int fileCryptoNextSizeClass(int minimumBytes) {
    for (final sizeClass in fileCryptoSizeClasses) {
      if (sizeClass >= minimumBytes) {
        return sizeClass;
      }
    }
    throw const ToolboxCryptoException('No size class can contain this file.');
  }

  int fileCryptoNextPowerOfTwoEnvelopeLength(int minimumBytes) {
    var result = 1;
    while (result < minimumBytes &&
        result <= ToolboxCryptoService.maxEnvelopeBytes) {
      result <<= 1;
    }
    if (result < minimumBytes ||
        result > ToolboxCryptoService.maxEnvelopeBytes) {
      throw const ToolboxCryptoException(
        'Power-of-two padding exceeds the container limit.',
      );
    }
    return result;
  }

  void fileCryptoValidatePlainLength(int length) {
    fileCryptoHeaderManifestCodec.policy.validatePlainLength(length);
  }

  ToolboxCryptoFileKdfCost fileCryptoKdfCostForProfile(int profileId) {
    return fileCryptoHeaderManifestCodec.policy.kdfCostForProfile(profileId);
  }

  FileCryptoKdfProfile fileCryptoKdfProfileForStrength(
    ToolboxCryptoStrength strength,
  ) {
    return fileCryptoHeaderManifestCodec.policy.kdfProfileForStrength(strength);
  }

  void fileCryptoValidateChunkCount(
    int count, {
    int cipherChunkBytes = chunkBytes + fileCryptoAeadTagBytes,
  }) {
    fileCryptoHeaderManifestCodec.policy.validateChunkCount(
      count,
      cipherChunkBytes: cipherChunkBytes,
    );
  }

  void fileCryptoValidateOptionalText(String? value, {required int maxBytes}) {
    fileCryptoHeaderManifestCodec.policy.validateOptionalText(
      value,
      maxBytes: maxBytes,
    );
  }

  void fileCryptoValidateFileKeyMaterial(Uint8List? keyFileBytes) {
    if (keyFileBytes != null &&
        (keyFileBytes.length < ToolboxCryptoService.minKeyFileBytes ||
            keyFileBytes.length > ToolboxCryptoService.maxKeyFileBytes)) {
      throw const ToolboxCryptoException(
        'Key file must be absent or contain 32 to 1048576 bytes.',
      );
    }
  }

  void fileCryptoInitializeTranscript({
    required FileCryptoIncrementalMac transcript,
    required int fileFormatVersion,
    required ToolboxCryptoAlgorithm algorithm,
    required List<CryptoStage> stages,
    required Uint8List header,
    required int chunkCount,
    required int cipherChunkBytes,
    required int lastChunkPlainBytes,
    required int envelopeBytes,
  }) {
    fileCryptoRequireCurrentFormat(fileFormatVersion);
    final algorithmBytes = Uint8List.fromList(utf8.encode(algorithm.id));
    final stageFraming = BytesBuilder(copy: false)
      ..add(fileCryptoUint32Bytes(stages.length));
    for (var stageIndex = 0; stageIndex < stages.length; stageIndex += 1) {
      final stage = stages[stageIndex];
      final stageIdBytes = Uint8List.fromList(utf8.encode(stage.id));
      try {
        stageFraming
          ..add(fileCryptoUint32Bytes(stageIndex))
          ..add(fileCryptoUint32Bytes(stageIdBytes.length))
          ..add(stageIdBytes)
          ..add(fileCryptoUint32Bytes(stage.keyBytes * 8));
      } finally {
        wipeFileCryptoBytes(stageIdBytes);
      }
    }
    final orderedStages = stageFraming.takeBytes();
    final framing = Uint8List.fromList(<int>[
      ...fileCryptoTranscriptDomain,
      formatVersion,
      ...fileCryptoUint32Bytes(header.length),
      ...fileCryptoUint64Bytes(chunkCount),
      ...fileCryptoUint32Bytes(chunkBytes),
      ...fileCryptoUint32Bytes(cipherChunkBytes),
      ...fileCryptoUint32Bytes(lastChunkPlainBytes),
      ...fileCryptoUint64Bytes(envelopeBytes),
      ...fileCryptoUint32Bytes(algorithmBytes.length),
      ...algorithmBytes,
      ...orderedStages,
    ]);
    try {
      transcript.update(framing);
      transcript.update(header);
    } finally {
      wipeFileCryptoBytes(framing);
      wipeFileCryptoBytes(orderedStages);
      wipeFileCryptoBytes(algorithmBytes);
    }
  }

  void fileCryptoUpdateTranscriptRecord(
    FileCryptoIncrementalMac transcript, {
    required int fileFormatVersion,
    required int chunkIndex,
    required Uint8List cipherChunk,
  }) {
    final formatLabel = fileCryptoFormatLabel(fileFormatVersion);
    final framing = Uint8List.fromList(<int>[
      ...utf8.encode('$formatLabel/record'),
      0,
      ...fileCryptoUint64Bytes(chunkIndex),
      ...fileCryptoUint32Bytes(cipherChunk.length),
    ]);
    try {
      transcript.update(framing);
      transcript.update(cipherChunk);
    } finally {
      wipeFileCryptoBytes(framing);
    }
  }

  Future<void> fileCryptoWriteAndDigest(
    ToolboxCryptoStreamWriter write,
    FileCryptoIncrementalDigest digest,
    Uint8List bytes, {
    required ToolboxCryptoOperationBudget budget,
  }) async {
    budget.checkpoint();
    digest.update(bytes);
    await budget.complete(() => write(bytes));
    budget.checkpoint();
  }

  Future<bool> fileCryptoMoveNextBudgeted(
    StreamIterator<List<int>> iterator, {
    required ToolboxCryptoOperationBudget budget,
    required bool inputWaitsAreCancelable,
  }) async {
    Future<bool> moveNextUntrusted() async {
      try {
        return await iterator.moveNext();
      } on Object {
        // Wrap every producer-controlled exception, including a deliberately
        // spoofed public ToolboxCryptoException, in a private provenance tag.
        throw const UntrustedFileStreamFailure();
      }
    }

    try {
      if (inputWaitsAreCancelable) {
        return await budget.waitForCancelable(moveNextUntrusted);
      }
      final moved = await budget.complete(moveNextUntrusted);
      budget.checkpoint();
      return moved;
    } on UntrustedFileStreamFailure {
      throw const ToolboxCryptoException('Crypto input stream is invalid.');
    } on ToolboxCryptoException {
      rethrow;
    } on Object {
      // Do not let a hostile producer leak paths or platform exception text
      // across the crypto service boundary.
      throw const ToolboxCryptoException('Crypto input stream is invalid.');
    }
  }

  bool fileCryptoConstantTimeEquals(List<int> left, List<int> right) {
    return constantTimeFileCryptoBytesEqual(left, right);
  }

  String fileCryptoHex(Uint8List bytes) => fileCryptoHexDigest(bytes);

  void wipeFileCryptoBytes(Uint8List? bytes) {
    if (bytes != null) {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  void wipeAllFileCryptoBytes(Iterable<Uint8List>? buffers) {
    if (buffers == null) {
      return;
    }
    for (final buffer in buffers) {
      wipeFileCryptoBytes(buffer);
    }
  }
}

FileCryptoPaddingPlan _fileCryptoPaddingPlanForExactTarget({
  required int compactChunkCount,
  required int headerBytes,
  required int targetBytes,
  required int cipherChunkBytes,
}) {
  if (targetBytes <= headerBytes + transcriptMacBytes ||
      targetBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw const ToolboxCryptoException(
      'Fixed target is outside the allowed range.',
    );
  }
  final payloadBytes = targetBytes - headerBytes - transcriptMacBytes;
  final tagBytesPerChunk = cipherChunkBytes - chunkBytes;
  if (tagBytesPerChunk < fileCryptoAeadTagBytes ||
      tagBytesPerChunk > fileCryptoMaxStages * fileCryptoAeadTagBytes ||
      tagBytesPerChunk % fileCryptoAeadTagBytes != 0) {
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }
  final fullChunks = payloadBytes ~/ cipherChunkBytes;
  final remainder = payloadBytes % cipherChunkBytes;
  late final int chunkCount;
  late final int lastChunkPlainBytes;
  if (remainder == 0) {
    chunkCount = fullChunks;
    lastChunkPlainBytes = chunkBytes;
  } else {
    if (remainder < tagBytesPerChunk) {
      throw const ToolboxCryptoException(
        'Target cannot contain the final AEAD tag.',
      );
    }
    chunkCount = fullChunks + 1;
    lastChunkPlainBytes = remainder - tagBytesPerChunk;
  }
  if (chunkCount < compactChunkCount ||
      (chunkCount == compactChunkCount && lastChunkPlainBytes != chunkBytes)) {
    throw const ToolboxCryptoException(
      'Fixed target is outside the allowed range.',
    );
  }
  return FileCryptoPaddingPlan(
    chunkCount: chunkCount,
    coverChunkCount: chunkCount - compactChunkCount,
    lastChunkPlainBytes: lastChunkPlainBytes,
    targetBytes: targetBytes,
  );
}

@internal
final class FileCryptoStreamRuntime {
  FileCryptoStreamRuntime(ToolboxCryptoService cryptoService)
    : kdf = cryptoService.fileCryptoRootKeyDerivation,
      recipientCodec = RecipientEnvelopeCodec(
        cryptoService.fileCryptoAsymmetricEngine,
      ),
      headerManifestCodec = FileCryptoHeaderManifestCodec(
        randomBytes: fileCryptoRandomBytes,
      ) {
    chunkPipeline = FileCryptoChunkPipeline(
      formatPolicy: headerManifestCodec.policy,
    );
  }

  final RootKeyDerivation kdf;
  final RecipientEnvelopeCodec recipientCodec;
  final FileCryptoHeaderManifestCodec headerManifestCodec;
  late final FileCryptoChunkPipeline chunkPipeline;
}
