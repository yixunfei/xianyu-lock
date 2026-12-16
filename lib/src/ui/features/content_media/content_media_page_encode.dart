import 'dart:math' as math;

import 'package:path/path.dart' as path;

import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';
import '../../shared/complex_cascade_notice_coordinator.dart';

final class _ContentMediaEncodePlan {
  const _ContentMediaEncodePlan({
    required this.operationEpoch,
    required this.ownsPlainBytes,
    required this.sourceName,
    required this.sourcePath,
    required this.textRevision,
    required this.keyFileSha256,
    required this.keyFileLength,
    required this.plainLength,
    required this.credential,
    required this.algorithm,
    required this.strength,
    required this.format,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.cascade,
    required this.fileName,
    required this.mediaType,
    required this.workSpec,
    required this.minimumWidth,
    required this.minimumHeight,
    required this.outputFileName,
    required this.imageFillMode,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
  });
  final int operationEpoch;
  final bool ownsPlainBytes;
  final String? sourceName;
  final String? sourcePath;
  final int textRevision;
  final String? keyFileSha256;
  final int keyFileLength;
  final int plainLength;
  final CryptoNativeCredentialHandle? credential;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final ToolboxContentMediaFormat format;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final String? fileName;
  final String? mediaType;
  final ToolboxSecurityWorkSpec workSpec;
  final int minimumWidth;
  final int minimumHeight;
  final String outputFileName;
  final ToolboxContentMediaImageFillMode imageFillMode;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
  _ContentMediaEncodePlan withSigningPrivateKey(
    CryptoNativeAsymmetricKey? value,
  ) => _ContentMediaEncodePlan(
    operationEpoch: operationEpoch,
    ownsPlainBytes: ownsPlainBytes,
    sourceName: sourceName,
    sourcePath: sourcePath,
    textRevision: textRevision,
    keyFileSha256: keyFileSha256,
    keyFileLength: keyFileLength,
    plainLength: plainLength,
    credential: credential,
    algorithm: algorithm,
    strength: strength,
    format: format,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
    cascade: cascade,
    fileName: fileName,
    mediaType: mediaType,
    workSpec: workSpec,
    minimumWidth: minimumWidth,
    minimumHeight: minimumHeight,
    outputFileName: outputFileName,
    imageFillMode: imageFillMode,
    recipientPublicKeyText: recipientPublicKeyText,
    signingPrivateKey: value,
  );
}

mixin ContentMediaPageEncode<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<void> contentMediaEncodeContent() => _runContentMediaEncode();

  Future<void> _runContentMediaEncode() async {
    if (!contentMediaCheckInput(encode: true)) return;
    final inputEpoch = contentMediaOperationEpoch.begin();
    if (!await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
      context,
      algorithm: contentMediaAlgorithm,
      customCascade: contentMediaCascade,
    )) {
      return;
    }
    if (!mounted || !contentMediaIsOperationCurrent(inputEpoch)) {
      return;
    }
    NativeOperationCredentials? credentials;
    try {
      credentials = await NativeOperationCredentialAcquirer.acquire(
        context: context,
        isMounted: () => contentMediaIsOperationCurrent(inputEpoch),
        privateKeyRequired: contentMediaSigningKey != null,
        symmetricRequired:
            contentMediaCredentialMode == ContentMediaCredentialMode.passphrase,
        privateKeyInput: contentMediaSigningKeyCredentialInput,
        privateKeyCoordinator: contentMediaPrivateKeyCredential,
        symmetricInput: contentMediaCredentialInput,
        symmetricCoordinator: contentMediaCredential,
        argon2MemoryKib: contentMediaStrength.argon2MemoryKib,
        symmetricConfirmation: contentMediaConfirmNewCredentials,
        allowEmptySymmetric: contentMediaCombinedKeyFile != null,
        minimumSymmetricUnicodeScalars: contentMediaCombinedKeyFile != null
            ? 0
            : 1,
        symmetricPurpose: NativeCryptoCredentialPurpose.mediaEncrypt,
        warnIfWeakSymmetric: true,
      );
      if (credentials == null || !contentMediaIsOperationCurrent(inputEpoch)) {
        credentials?.dispose();
        return;
      }
    } catch (error) {
      credentials?.dispose();
      contentMediaSetError(
        'toolbox.crypto.content_media.encode_failed',
        error,
        operationEpoch: inputEpoch,
      );
      return;
    }
    final preparedPlan = _prepareContentMediaEncode(credentials.symmetric);
    if (preparedPlan == null) {
      credentials.dispose();
      return;
    }
    late final _ContentMediaEncodePlan plan;
    CryptoNativeAsymmetricKey? signingPrivateKey;
    try {
      final signingSelection = contentMediaSigningKey;
      if (signingSelection != null && credentials.privateKey != null) {
        signingPrivateKey = await contentMediaManagedKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: signingSelection.record.fingerprint,
              passphrase: credentials.privateKey!,
            );
      }
      plan = preparedPlan.withSigningPrivateKey(signingPrivateKey);
    } catch (error) {
      signingPrivateKey?.dispose();
      credentials.dispose();
      contentMediaSetError(
        'toolbox.crypto.content_media.encode_failed',
        error,
        operationEpoch: preparedPlan.operationEpoch,
      );
      return;
    }
    await _completeContentMediaEncode(plan, credentials);
  }

  Future<void> _completeContentMediaEncode(
    _ContentMediaEncodePlan plan,
    NativeOperationCredentials credentials,
  ) async {
    if (!_canContinueContentMediaEncode(plan, credentials)) {
      return;
    }
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      _setContentMediaEncodeBusy();
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      final result = await contentMediaAdmissionController.schedule(
        spec: plan.workSpec,
        cancellationToken: cancellation,
        body: () => _runContentMediaEncodeWorker(plan, cancellation),
        disposeCancelledResult: contentMediaDisposeCancelledContentEncodeResult,
      );
      if (!contentMediaIsOperationCurrent(plan.operationEpoch)) {
        contentMediaDisposeCancelledContentEncodeResult(result);
        return;
      }
      _adoptContentMediaEncodeResult(result);
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.content_media.encode_failed',
        error,
        operationEpoch: plan.operationEpoch,
      );
    } finally {
      plan.signingPrivateKey?.dispose();
      credentials.dispose();
      _clearContentMediaEncodeAdmission(admissionCancellation);
    }
  }

  void _clearContentMediaEncodeAdmission(
    ToolboxSecurityWorkCancellationToken? cancellation,
  ) {
    if (identical(
      contentMediaActiveContentAdmissionCancellation,
      cancellation,
    )) {
      contentMediaActiveContentAdmissionCancellation = null;
    }
  }

  void _setContentMediaEncodeBusy() {
    setState(() {
      contentMediaBusy = true;
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.encoding',
      );
    });
  }

  bool _canContinueContentMediaEncode(
    _ContentMediaEncodePlan plan,
    NativeOperationCredentials credentials,
  ) {
    if (mounted && contentMediaIsOperationCurrent(plan.operationEpoch)) {
      return true;
    }
    credentials.dispose();
    plan.signingPrivateKey?.dispose();
    return false;
  }

  _ContentMediaEncodePlan? _prepareContentMediaEncode(
    CryptoNativeCredentialHandle? symmetricCredential,
  ) {
    if (!contentMediaCheckInput(encode: true)) return null;
    final inputKind = contentMediaInputKind;
    final ownsPlainBytes = inputKind == ContentMediaInputKind.text;
    final sourceFile = ownsPlainBytes ? null : contentMediaSourceFile;
    final operationEpoch = contentMediaOperationEpoch.begin();
    final algorithm = contentMediaAlgorithm;
    final strength = contentMediaStrength;
    final format = contentMediaFormat;
    final recipientKey =
        contentMediaCredentialMode == ContentMediaCredentialMode.managedKey
        ? contentMediaRecipientKey
        : null;
    final signingKey = contentMediaSigningKey;
    final cascade = algorithm == ToolboxCryptoAlgorithm.customCascade
        ? List<ToolboxCryptoCascadeCipher>.unmodifiable(contentMediaCascade)
        : null;
    final fileName = inputKind == ContentMediaInputKind.file
        ? sourceFile?.name
        : 'content_text.txt';
    final mediaType = inputKind == ContentMediaInputKind.text
        ? 'text/plain;charset=utf-8'
        : null;
    try {
      final preflight = _preflightContentMediaEncode(
        ownsPlainBytes: ownsPlainBytes,
        sourceFile: sourceFile,
        fileName: fileName,
        mediaType: mediaType,
        algorithm: algorithm,
        strength: strength,
        cascade: cascade,
        recipientKey: recipientKey,
        credential: symmetricCredential,
      );
      return _ContentMediaEncodePlan(
        operationEpoch: operationEpoch,
        ownsPlainBytes: ownsPlainBytes,
        sourceName: sourceFile?.name,
        sourcePath: sourceFile?.path,
        textRevision: contentMediaContentTextRevision,
        keyFileSha256: recipientKey == null
            ? contentMediaCombinedKeyFile?.sha256
            : null,
        keyFileLength: recipientKey == null
            ? contentMediaCombinedKeyFile?.bytes.length ?? 0
            : 0,
        plainLength: preflight.plainLength,
        credential: recipientKey == null ? symmetricCredential : null,
        algorithm: algorithm,
        strength: strength,
        format: format,
        keyBits: contentMediaKeyBits,
        macAlgorithm: contentMediaMacAlgorithm,
        signatureMode:
            signingKey?.signatureMode ?? ToolboxCryptoSignatureMode.none,
        cascade: cascade,
        fileName: fileName,
        mediaType: mediaType,
        workSpec: preflight.workSpec,
        minimumWidth: contentMediaMinimumImageWidth,
        minimumHeight: contentMediaMinimumImageHeight,
        outputFileName: _contentMediaEncodedOutputName(
          sourceFile?.name,
          format,
        ),
        imageFillMode: contentMediaImageFillMode,
        recipientPublicKeyText: recipientKey?.publicKeyPem,
        signingPrivateKey: null,
      );
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.content_media.encode_failed',
        error,
        operationEpoch: operationEpoch,
      );
      return null;
    }
  }

  ({int plainLength, ToolboxSecurityWorkSpec workSpec})
  _preflightContentMediaEncode({
    required bool ownsPlainBytes,
    required CryptoPickedFile? sourceFile,
    required String? fileName,
    required String? mediaType,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required List<ToolboxCryptoCascadeCipher>? cascade,
    required ToolboxManagedAsymmetricKeySelection? recipientKey,
    required CryptoNativeCredentialHandle? credential,
  }) {
    parseContentMediaAsciiDecimal(
      contentMediaMaxErrorsController.text,
      minimum: 0,
      maximum: 99,
      errorMessage: 'Content media session limit is invalid.',
    );
    parseContentMediaAsciiDecimal(
      contentMediaMaxDecryptsController.text,
      minimum: 0,
      maximum: 999,
      errorMessage: 'Content media session limit is invalid.',
    );
    final plainLength = ownsPlainBytes
        ? contentMediaTextUtf8UpperBound(
            contentMediaTextController.text,
            maximumBytes: widget.textUtf8Limit,
          )
        : sourceFile!.bytes.length;
    if (recipientKey == null) {
      if (credential == null && contentMediaCombinedKeyFile == null) {
        throw const ToolboxCryptoException(
          'A protected credential or key file is required.',
        );
      }
    } else if (recipientKey.record.algorithm ==
            ToolboxCryptoAsymmetricAlgorithm.sm2 &&
        algorithm != ToolboxCryptoAlgorithm.sm4Gcm) {
      throw const ToolboxCryptoException(
        'SM2 recipient encryption requires SM4-GCM.',
      );
    }
    final signatureMode =
        contentMediaSigningKey?.signatureMode ??
        ToolboxCryptoSignatureMode.none;
    final estimate = contentMediaCryptoService.estimateEnvelopeSize(
      plainBytes: plainLength,
      algorithm: algorithm,
      strength: strength,
      fileName: fileName,
      mediaType: mediaType,
      cascade: cascade,
      keyBits: contentMediaKeyBits,
      macAlgorithm: contentMediaMacAlgorithm,
      signatureMode: signatureMode,
    );
    if (estimate.recommendedBytes >
        ToolboxContentMediaCodecService.maxMediaEnvelopeBytes) {
      throw const ToolboxContentMediaException(
        'Encrypted envelope is too large for media encoding.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    final estimatedOutputBytes = math.min(
      ToolboxContentMediaCodecService.maxEncodedMediaBytes,
      1024 * 1024 + 2 * (48 + estimate.recommendedBytes),
    );
    return (
      plainLength: plainLength,
      workSpec: buildContentMediaWorkSpec(
        operationId: nextContentMediaAdmissionOperationId('encode'),
        decoding: false,
        kdfMemoryBytes: strength.argon2WorkingMemoryBytes,
        inputBytes: plainLength,
        estimatedOutputBytes: estimatedOutputBytes,
        keyFileBytes: recipientKey == null
            ? contentMediaCombinedKeyFile?.bytes.length ?? 0
            : 0,
      ),
    );
  }

  Future<ToolboxContentMediaEncodeResult> _runContentMediaEncodeWorker(
    _ContentMediaEncodePlan plan,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) async {
    Uint8List? workerPlainBytes;
    Uint8List? workerKeyFileBytes;
    ToolboxContentMediaEncodeResult? workerResult;
    var handedOff = false;
    try {
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      workerPlainBytes = _copyContentMediaPlainBytes(plan);
      workerKeyFileBytes = _copyContentMediaKeyFileBytes(plan);
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      final request = _buildContentMediaEncodeRequest(
        plan,
        workerPlainBytes,
        workerKeyFileBytes,
      );
      final testingWorker = widget.encodeWorkerForTesting;
      final completed = testingWorker == null
          ? plan.credential == null && plan.signingPrivateKey == null
                ? await compute(runContentMediaEncode, request)
                : runContentMediaEncode(request)
          : await testingWorker(workerPlainBytes);
      workerResult = completed;
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      handedOff = true;
      return completed;
    } finally {
      wipeSensitiveBytes(workerPlainBytes);
      wipeSensitiveBytes(workerKeyFileBytes);
      if (!handedOff && workerResult != null) {
        contentMediaDisposeCancelledContentEncodeResult(workerResult);
      }
    }
  }

  Uint8List _copyContentMediaPlainBytes(_ContentMediaEncodePlan plan) {
    late final Uint8List bytes;
    if (plan.ownsPlainBytes) {
      if (contentMediaContentTextRevision != plan.textRevision) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      final currentText = contentMediaTextController.text;
      final exactLength = validateContentMediaTextResource(
        currentText,
        maximumBytes: widget.textUtf8Limit,
        onExactScanForTesting: widget.onEncodeExactScanForTesting,
      );
      if (exactLength > plan.plainLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      bytes = Uint8List.fromList(utf8.encode(currentText));
      if (bytes.length != exactLength) {
        wipeSensitiveBytes(bytes);
        throw const ToolboxContentMediaException(
          'Content text UTF-8 encoding changed unexpectedly.',
        );
      }
    } else {
      final currentSource = contentMediaSourceFile;
      if (currentSource == null ||
          currentSource.name != plan.sourceName ||
          currentSource.path != plan.sourcePath ||
          currentSource.bytes.length != plan.plainLength) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      bytes = Uint8List.fromList(currentSource.bytes);
    }
    if (bytes.length > plan.plainLength ||
        (!plan.ownsPlainBytes && bytes.length != plan.plainLength)) {
      wipeSensitiveBytes(bytes);
      throw const ToolboxSecurityWorkCancelledException();
    }
    return bytes;
  }

  Uint8List? _copyContentMediaKeyFileBytes(_ContentMediaEncodePlan plan) {
    final currentKeyFile = contentMediaCombinedKeyFile;
    if (plan.keyFileSha256 == null) {
      if (currentKeyFile != null) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      return null;
    }
    if (currentKeyFile == null ||
        currentKeyFile.sha256 != plan.keyFileSha256 ||
        currentKeyFile.bytes.length != plan.keyFileLength) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    return Uint8List.fromList(currentKeyFile.bytes);
  }

  ContentMediaEncodeRequest _buildContentMediaEncodeRequest(
    _ContentMediaEncodePlan plan,
    Uint8List plainBytes,
    Uint8List? keyFileBytes,
  ) {
    return ContentMediaEncodeRequest(
      plainBytes: plainBytes,
      format: plan.format,
      algorithm: plan.algorithm,
      strength: plan.strength,
      credential: plan.credential,
      keyFileBytes: keyFileBytes,
      fileName: plan.fileName,
      mediaType: plan.mediaType,
      cascade: plan.cascade,
      keyBits: plan.keyBits,
      macAlgorithm: plan.macAlgorithm,
      signatureMode: plan.signatureMode,
      outputFileName: plan.outputFileName,
      minimumImageWidth: plan.minimumWidth,
      minimumImageHeight: plan.minimumHeight,
      imageFillMode: plan.imageFillMode,
      recipientPublicKeyText: plan.recipientPublicKeyText,
      signingPrivateKey: plan.signingPrivateKey,
    );
  }

  void _adoptContentMediaEncodeResult(ToolboxContentMediaEncodeResult result) {
    setState(() {
      contentMediaStopAudioPreviewSilently();
      contentMediaWipeResultBuffers();
      contentMediaPreviewPlaying = false;
      contentMediaBusy = false;
      contentMediaEncodeResult = result;
      contentMediaDecodeResult = null;
      contentMediaShareResult = null;
      contentMediaOutputBytes = result.bytes;
      contentMediaOutputName = result.fileName;
      contentMediaRestoredText = null;
      contentMediaSavedPath = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.encode_success',
        params: <String, Object?>{
          'size': formatCryptoBytes(result.bytes.length),
        },
      );
    });
  }

  String _contentMediaEncodedOutputName(
    String? sourceName,
    ToolboxContentMediaFormat format,
  ) {
    final extension = format == ToolboxContentMediaFormat.imagePng
        ? 'png'
        : 'wav';
    final baseName = sourceName == null
        ? 'content_text'
        : path.basenameWithoutExtension(sourceName);
    return '${baseName}_encrypted_media.$extension';
  }
}
