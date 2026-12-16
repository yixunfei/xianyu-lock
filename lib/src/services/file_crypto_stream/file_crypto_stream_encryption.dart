import 'dart:math' as math;

import 'file_crypto_stream_dependencies.dart';
import 'file_crypto_stream_models.dart';
import 'file_crypto_stream_support.dart';

final class _FileCryptoEncryptionRequest {
  const _FileCryptoEncryptionRequest({
    required this.plainStream,
    required this.plainLength,
    required this.write,
    required this.algorithm,
    required this.strength,
    required this.credential,
    required this.keyFileBytes,
    required this.fileName,
    required this.mediaType,
    required this.keyBits,
    required this.derivedKeyMaterialBits,
    required this.cascade,
    required this.paddingPolicy,
    required this.fixedTargetBytes,
    required this.maximumRandomCoverChunks,
    required this.operationBudget,
    required this.inputWaitsAreCancelable,
    required this.recipientPublicKeyText,
  });

  final Stream<List<int>> plainStream;
  final int plainLength;
  final ToolboxCryptoStreamWriter write;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final String? fileName;
  final String? mediaType;
  final ToolboxCryptoKeyBits keyBits;
  final int derivedKeyMaterialBits;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoFilePaddingPolicy paddingPolicy;
  final int? fixedTargetBytes;
  final int maximumRandomCoverChunks;
  final ToolboxCryptoOperationBudget? operationBudget;
  final bool inputWaitsAreCancelable;
  final String? recipientPublicKeyText;
}

@internal
final class FileCryptoStreamEncryptor extends FileCryptoStreamSupport {
  FileCryptoStreamEncryptor(super.runtime);

  Future<ToolboxCryptoFileStreamResult> encryptStream({
    required Stream<List<int>> plainStream,
    required int plainLength,
    required ToolboxCryptoStreamWriter write,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    int derivedKeyMaterialBits = 256,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoFilePaddingPolicy paddingPolicy =
        ToolboxCryptoFilePaddingPolicy.compact,
    int? fixedTargetBytes,
    int maximumRandomCoverChunks = 0,
    ToolboxCryptoOperationBudget? operationBudget,
    bool inputWaitsAreCancelable = true,
    String? recipientPublicKeyText,
  }) {
    final request = _FileCryptoEncryptionRequest(
      plainStream: plainStream,
      plainLength: plainLength,
      write: write,
      algorithm: algorithm,
      strength: strength,
      credential: credential,
      keyFileBytes: keyFileBytes,
      fileName: fileName,
      mediaType: mediaType,
      keyBits: keyBits,
      derivedKeyMaterialBits: derivedKeyMaterialBits,
      cascade: cascade,
      paddingPolicy: paddingPolicy,
      fixedTargetBytes: fixedTargetBytes,
      maximumRandomCoverChunks: maximumRandomCoverChunks,
      operationBudget: operationBudget,
      inputWaitsAreCancelable: inputWaitsAreCancelable,
      recipientPublicKeyText: recipientPublicKeyText,
    );
    return _prepareEncryption(request).run();
  }

  _FileCryptoEncryptionSession _prepareEncryption(
    _FileCryptoEncryptionRequest request,
  ) {
    fileCryptoValidatePlainLength(request.plainLength);
    fileCryptoValidateFileKeyMaterial(request.keyFileBytes);
    if (!request.algorithm.isAuthenticatedEncryption) {
      throw const ToolboxCryptoException(
        'Selected algorithm is not authenticated encryption.',
      );
    }
    validateSymmetricKeyBits(request.keyBits);
    fileCryptoValidateDerivedKeyMaterialBits(request.derivedKeyMaterialBits);
    if (request.recipientPublicKeyText == null) {
      validateFileCryptoAlgorithmAndSecret(
        algorithm: request.algorithm,
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
      );
    } else if (request.credential != null ||
        (request.keyFileBytes?.isNotEmpty ?? false)) {
      throw const ToolboxCryptoException(
        'Recipient-key encryption cannot be combined with a passphrase or key file.',
      );
    }
    fileCryptoValidateOptionalText(
      request.fileName,
      maxBytes: maxFileNameBytes,
    );
    fileCryptoValidateOptionalText(
      request.mediaType,
      maxBytes: maxMediaTypeBytes,
    );
    final stages = fileCryptoPlanForEncryption(
      algorithm: request.algorithm,
      keyBits: request.keyBits,
      cascade: request.cascade,
    ).stages;
    final cipherChunkBytes = fileCryptoCipherChunkBytesForStages(stages);
    RecipientKeyCapsuleContext? recipientContext;
    try {
      final recipientPublicKeyText = request.recipientPublicKeyText;
      if (recipientPublicKeyText != null) {
        recipientContext = fileCryptoCreateRecipientKeyCapsule(
          recipientPublicKeyText,
        );
        if (recipientContext.algorithm ==
                ToolboxCryptoAsymmetricAlgorithm.sm2 &&
            request.algorithm != ToolboxCryptoAlgorithm.sm4Gcm) {
          throw const ToolboxCryptoException(
            'SM2 recipient encryption requires the SM4-GCM content cipher.',
          );
        }
      }
      final headerBytes =
          fileCryptoMinimumHeaderBytes +
          (recipientContext?.envelopeBytes.length ?? 0);
      final paddingPlan = fileCryptoPaddingPlanForEncryption(
        policy: request.paddingPolicy,
        compactChunkCount: (request.plainLength ~/ chunkBytes) + 1,
        cipherChunkBytes: cipherChunkBytes,
        fixedTargetBytes: request.fixedTargetBytes,
        maximumRandomCoverChunks: request.maximumRandomCoverChunks,
        headerBytes: headerBytes,
      );
      fileCryptoValidateChunkCount(
        paddingPlan.chunkCount,
        cipherChunkBytes: cipherChunkBytes,
      );
      final budget =
          request.operationBudget ??
          ToolboxCryptoOperationBudget.forDeclaredBytes(
            paddingPlan.targetBytes,
          );
      budget.checkpoint();
      final kdfProfile = fileCryptoKdfProfileForStrength(request.strength);
      final kdf = kdfProfile.createKdfSettings();
      fileCryptoKdf.validate(kdf);
      return _FileCryptoEncryptionSession(
        runtime: fileCryptoRuntime,
        request: request,
        stages: stages,
        cipherChunkBytes: cipherChunkBytes,
        paddingPlan: paddingPlan,
        budget: budget,
        kdf: kdf,
        kdfProfileId: kdfProfile.profileId,
        recipientContext: recipientContext,
      );
    } catch (_) {
      recipientContext?.wipe();
      rethrow;
    }
  }
}

final class _FileCryptoEncryptionSession extends FileCryptoStreamSupport {
  _FileCryptoEncryptionSession({
    required FileCryptoStreamRuntime runtime,
    required this.request,
    required this.stages,
    required this.cipherChunkBytes,
    required this.paddingPlan,
    required this.budget,
    required this.kdf,
    required this.kdfProfileId,
    required this.recipientContext,
  }) : plainIterator = StreamIterator<List<int>>(request.plainStream),
       salt = fileCryptoRandomBytes(fileCryptoSaltBytes),
       nonceSeed = fileCryptoRandomBytes(fileCryptoNonceSeedBytes),
       metadataNonce = fileCryptoRandomBytes(fileCryptoMetadataNonceBytes),
       super(runtime);

  final _FileCryptoEncryptionRequest request;
  final List<CryptoStage> stages;
  final int cipherChunkBytes;
  final FileCryptoPaddingPlan paddingPlan;
  final ToolboxCryptoOperationBudget budget;
  final KdfSettings kdf;
  final int kdfProfileId;
  final RecipientKeyCapsuleContext? recipientContext;
  final StreamIterator<List<int>> plainIterator;
  final Uint8List salt;
  final Uint8List nonceSeed;
  final Uint8List metadataNonce;
  final FileCryptoIncrementalDigest outputDigest =
      FileCryptoIncrementalDigest();

  CryptoNativeKeyHandle? rootKey;
  CryptoNativeKeyHandle? payloadKeyMaterial;
  CryptoNativeMemoryProtection? keyProtection;
  CryptoNativeMemoryProtection? workspaceProtection;
  CryptoNativeFileSession? payloadSession;
  Uint8List? manifestPlain;
  Uint8List? manifestCipher;
  Uint8List? header;
  Uint8List? activeChunk;
  Uint8List? plainBuffer;
  FileCryptoIncrementalMac? transcript;
  int? envelopeBytes;
  int plainOffset = 0;
  int observedPlainBytes = 0;
  int chunkIndex = 0;
  int consecutiveEmptyEvents = 0;
  int streamEvents = 0;

  Future<ToolboxCryptoFileStreamResult> run() async {
    try {
      _deriveRootKey();
      _buildManifestPlain();
      _buildHeader();
      await _initializePayload();
      await _consumePlainStream();
      await _writeFinalDataChunk();
      await _writeCoverChunks();
      return await _finish();
    } finally {
      await _cleanup();
    }
  }

  void _deriveRootKey() {
    budget.checkpoint();
    final derived = fileCryptoKdf.derive(
      credential: recipientContext == null ? request.credential : null,
      keyFileBytes: recipientContext?.secret ?? request.keyFileBytes,
      salt: salt,
      macAlgorithm: ToolboxCryptoMacAlgorithm.sha256,
      kdfSettings: kdf,
    );
    rootKey = derived.key;
    keyProtection = derived.key.protection;
    workspaceProtection = derived.workspaceProtection;
    budget.checkpoint();
  }

  void _buildManifestPlain() {
    final manifest = <String, Object?>{
      'format': fileCryptoManifestFormatForVersion(formatVersion),
      'version': formatVersion,
      'algorithm': request.algorithm.id,
      'keyBits': request.keyBits.bits,
      'derivedKeyBits': request.derivedKeyMaterialBits,
      'chunkSize': chunkBytes,
      'chunkCount': paddingPlan.chunkCount,
      'plainBytes': request.plainLength,
      'stages': <Object?>[
        for (final stage in stages)
          <String, Object?>{'id': stage.id, 'keyBits': stage.keyBytes * 8},
      ],
      'nonceSeed': base64Encode(nonceSeed),
      'fileName': request.fileName,
      'mediaType': request.mediaType,
      'padding': <String, Object?>{
        'policy': request.paddingPolicy.id,
        'coverChunks': paddingPlan.coverChunkCount,
        'lastChunkPlainBytes': paddingPlan.lastChunkPlainBytes,
        'targetBytes': paddingPlan.targetBytes,
      },
    };
    manifestPlain = fileCryptoEncodeManifestPlain(manifest);
  }

  void _buildHeader() {
    final bootAad = fileCryptoBootAssociatedData(
      fileFormatVersion: formatVersion,
      kdfProfileId: kdfProfileId,
      recipientCapsuleBytes: recipientContext?.envelopeBytes ?? Uint8List(0),
      salt: salt,
      manifestNonce: metadataNonce,
    );
    final metadataKey = fileCryptoChunkPipeline.deriveFileKey(
      rootKey!,
      salt,
      'manifest-aead-key',
      32,
      fileFormatVersion: formatVersion,
    );
    try {
      manifestCipher = symmetricAes256GcmTransform(
        encrypt: true,
        input: manifestPlain!,
        key: metadataKey,
        nonce: metadataNonce,
        associatedData: bootAad,
      );
    } finally {
      metadataKey.dispose();
      wipeFileCryptoBytes(bootAad);
    }
    if (manifestCipher!.length != manifestBytes + fileCryptoAeadTagBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    header = fileCryptoEncodeHeader(
      fileFormatVersion: formatVersion,
      kdfProfileId: kdfProfileId,
      recipientCapsuleBytes: recipientContext?.envelopeBytes ?? Uint8List(0),
      salt: salt,
      manifestNonce: metadataNonce,
      manifestCipher: manifestCipher!,
    );
    envelopeBytes = fileCryptoCheckedEnvelopeLength(
      headerBytes: header!.length,
      chunkCount: paddingPlan.chunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: paddingPlan.lastChunkPlainBytes,
    );
    if (envelopeBytes != paddingPlan.targetBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
  }

  Future<void> _initializePayload() async {
    payloadKeyMaterial = fileCryptoChunkPipeline.derivePayloadKeyMaterial(
      rootKey: rootKey!,
      fileSalt: salt,
      materialBits: request.derivedKeyMaterialBits,
      fileFormatVersion: formatVersion,
    );
    payloadSession = fileCryptoChunkPipeline.createSession(
      payloadKeyMaterial: payloadKeyMaterial!,
      payloadKeyMaterialBits: request.derivedKeyMaterialBits,
      fileSalt: salt,
      algorithm: request.algorithm,
      stages: stages,
      nonceSeed: nonceSeed,
      header: header!,
      fileFormatVersion: formatVersion,
    );
    transcript = FileCryptoIncrementalMac(payloadSession!);
    fileCryptoInitializeTranscript(
      transcript: transcript!,
      fileFormatVersion: formatVersion,
      algorithm: request.algorithm,
      stages: stages,
      header: header!,
      chunkCount: paddingPlan.chunkCount,
      cipherChunkBytes: cipherChunkBytes,
      lastChunkPlainBytes: paddingPlan.lastChunkPlainBytes,
      envelopeBytes: paddingPlan.targetBytes,
    );
    await fileCryptoWriteAndDigest(
      request.write,
      outputDigest,
      header!,
      budget: budget,
    );
    plainBuffer = Uint8List(chunkBytes);
  }

  Future<void> _consumePlainStream() async {
    while (await fileCryptoMoveNextBudgeted(
      plainIterator,
      budget: budget,
      inputWaitsAreCancelable: request.inputWaitsAreCancelable,
    )) {
      streamEvents += 1;
      if (streamEvents > maxStreamEvents) {
        throw const ToolboxCryptoException(
          'Crypto stream contains too many chunks.',
        );
      }
      Uint8List? ownedEvent;
      try {
        ownedEvent = copyAndValidateStreamEvent(
          plainIterator.current,
          accessFailureMessage: 'Crypto input stream is invalid.',
        );
        if (ownedEvent.isEmpty) {
          consecutiveEmptyEvents += 1;
          if (consecutiveEmptyEvents > maxConsecutiveEmptyStreamEvents) {
            throw const ToolboxCryptoException(
              'Crypto stream contains too many empty chunks.',
            );
          }
          continue;
        }
        consecutiveEmptyEvents = 0;
        await _consumeEvent(ownedEvent);
      } finally {
        wipeFileCryptoBytes(ownedEvent);
      }
    }
    budget.checkpoint();
    if (observedPlainBytes != request.plainLength) {
      throw const ToolboxCryptoException(
        'Input file changed while it was being encrypted.',
      );
    }
  }

  Future<void> _consumeEvent(Uint8List event) async {
    if (observedPlainBytes + event.length > request.plainLength) {
      throw const ToolboxCryptoException(
        'Input file changed while it was being encrypted.',
      );
    }
    var eventOffset = 0;
    while (eventOffset < event.length) {
      final copyLength = math.min(
        chunkBytes - plainOffset,
        event.length - eventOffset,
      );
      plainBuffer!.setRange(
        plainOffset,
        plainOffset + copyLength,
        event,
        eventOffset,
      );
      plainOffset += copyLength;
      eventOffset += copyLength;
      observedPlainBytes += copyLength;
      if (plainOffset == chunkBytes) {
        await _encryptAndWriteChunk(plainBuffer!, checkpointAfterEncrypt: true);
        plainOffset = 0;
      }
    }
  }

  Future<void> _encryptAndWriteChunk(
    Uint8List plainChunk, {
    required bool checkpointAfterEncrypt,
  }) async {
    activeChunk = fileCryptoChunkPipeline.encryptChunk(
      session: payloadSession!,
      plainChunk: plainChunk,
      chunkIndex: chunkIndex,
      chunkCount: paddingPlan.chunkCount,
    );
    if (checkpointAfterEncrypt) {
      budget.checkpoint();
    }
    fileCryptoUpdateTranscriptRecord(
      transcript!,
      fileFormatVersion: formatVersion,
      chunkIndex: chunkIndex,
      cipherChunk: activeChunk!,
    );
    await fileCryptoWriteAndDigest(
      request.write,
      outputDigest,
      activeChunk!,
      budget: budget,
    );
    wipeFileCryptoBytes(activeChunk);
    activeChunk = null;
    chunkIndex += 1;
  }

  Future<void> _writeFinalDataChunk() async {
    if (chunkIndex >= paddingPlan.chunkCount ||
        chunkIndex != request.plainLength ~/ chunkBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    for (var index = plainOffset; index < plainBuffer!.length; index += 1) {
      plainBuffer![index] = fileCryptoSecureRandom.nextInt(256);
    }
    await _encryptAndWriteChunk(plainBuffer!, checkpointAfterEncrypt: true);
  }

  Future<void> _writeCoverChunks() async {
    for (
      var coverIndex = 0;
      coverIndex < paddingPlan.coverChunkCount;
      coverIndex += 1
    ) {
      budget.checkpoint();
      final coverPlainLength = chunkIndex == paddingPlan.chunkCount - 1
          ? paddingPlan.lastChunkPlainBytes
          : chunkBytes;
      final coverPlain = fileCryptoRandomBytes(coverPlainLength);
      try {
        await _encryptAndWriteChunk(coverPlain, checkpointAfterEncrypt: false);
      } finally {
        wipeFileCryptoBytes(coverPlain);
      }
    }
  }

  Future<ToolboxCryptoFileStreamResult> _finish() async {
    if (chunkIndex != paddingPlan.chunkCount) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    wipeFileCryptoBytes(plainBuffer);
    plainBuffer = null;
    final mac = transcript!.finish();
    try {
      await fileCryptoWriteAndDigest(
        request.write,
        outputDigest,
        mac,
        budget: budget,
      );
    } finally {
      wipeFileCryptoBytes(mac);
    }
    return ToolboxCryptoFileStreamResult(
      inputBytes: request.plainLength,
      outputBytes: envelopeBytes!,
      outputSha256: finishFileCryptoIncrementalDigestHex(outputDigest),
      algorithm: request.algorithm,
      strength: request.strength,
      chunkCount: paddingPlan.chunkCount,
      paddingPolicy: request.paddingPolicy,
      coverChunkCount: paddingPlan.coverChunkCount,
      maximumChunkBufferBytes: math.max(maxStreamEventBytes, cipherChunkBytes),
      keyProtection: keyProtection!,
      workspaceProtection: workspaceProtection!,
      fileName: request.fileName,
      mediaType: request.mediaType,
    );
  }

  Future<void> _cleanup() async {
    try {
      await budget.waitForCancellation(plainIterator.cancel);
    } on Object {
      // Cleanup must not replace the primary encryption failure.
    } finally {
      disposeFileCryptoBestEffort(() => payloadSession?.dispose());
      payloadSession = null;
      disposeFileCryptoBestEffort(outputDigest.dispose);
      disposeFileCryptoBestEffort(() => rootKey?.dispose());
      rootKey = null;
      disposeFileCryptoBestEffort(() => payloadKeyMaterial?.dispose());
      payloadKeyMaterial = null;
      wipeFileCryptoBytes(manifestPlain);
      wipeFileCryptoBytes(manifestCipher);
      wipeFileCryptoBytes(header);
      wipeFileCryptoBytes(activeChunk);
      wipeFileCryptoBytes(plainBuffer);
      wipeFileCryptoBytes(salt);
      wipeFileCryptoBytes(nonceSeed);
      wipeFileCryptoBytes(metadataNonce);
      recipientContext?.wipe();
    }
  }
}
