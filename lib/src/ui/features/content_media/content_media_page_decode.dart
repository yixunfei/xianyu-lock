import '../../shared/crypto_picker/final_decrypt_delivery.dart';
import 'content_media_output_export.dart';
import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

final class _ContentMediaDecodePlan {
  const _ContentMediaDecodePlan({
    required this.operationEpoch,
    required this.policy,
    required this.credential,
    required this.mediaName,
    required this.mediaPath,
    required this.mediaLength,
    required this.mediaExtension,
    required this.keyFileSha256,
    required this.keyFileLength,
    required this.extractionWorkSpec,
    required this.verificationPublicKeyText,
    required this.recipientPrivateKey,
  });
  final int operationEpoch;
  final ToolboxContentMediaAttemptPolicy policy;
  final CryptoNativeCredentialHandle? credential;
  final String mediaName;
  final String? mediaPath;
  final int mediaLength;
  final String? mediaExtension;
  final String? keyFileSha256;
  final int keyFileLength;
  final ToolboxSecurityWorkSpec extractionWorkSpec;
  final String? verificationPublicKeyText;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
  _ContentMediaDecodePlan withRecipientPrivateKey(
    CryptoNativeAsymmetricKey? value,
  ) => _ContentMediaDecodePlan(
    operationEpoch: operationEpoch,
    policy: policy,
    credential: credential,
    mediaName: mediaName,
    mediaPath: mediaPath,
    mediaLength: mediaLength,
    mediaExtension: mediaExtension,
    keyFileSha256: keyFileSha256,
    keyFileLength: keyFileLength,
    extractionWorkSpec: extractionWorkSpec,
    verificationPublicKeyText: verificationPublicKeyText,
    recipientPrivateKey: value,
  );
}

mixin ContentMediaPageDecode<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<void> contentMediaDecodeContent() async {
    if (!contentMediaCheckInput(encode: false)) return;
    final inputEpoch = contentMediaOperationEpoch.begin();
    NativeOperationCredentials? credentials;
    try {
      credentials = await NativeOperationCredentialAcquirer.acquire(
        context: context,
        isMounted: () => contentMediaIsOperationCurrent(inputEpoch),
        privateKeyRequired:
            contentMediaRecipientKey != null &&
            (contentMediaRecipientKeyCredentialInput.configured ||
                widget.decodeKdfWorkerForTesting == null),
        symmetricRequired:
            contentMediaCredentialMode ==
                ContentMediaCredentialMode.passphrase &&
            (contentMediaCredentialInput.configured ||
                widget.decodeKdfWorkerForTesting == null),
        privateKeyInput: contentMediaRecipientKeyCredentialInput,
        privateKeyCoordinator: contentMediaPrivateKeyCredential,
        symmetricInput: contentMediaCredentialInput,
        symmetricCoordinator: contentMediaCredential,
        argon2MemoryKib: ToolboxCryptoStrength.extreme.argon2MemoryKib,
        symmetricConfirmation: false,
        allowEmptySymmetric: contentMediaCombinedKeyFile != null,
        minimumSymmetricUnicodeScalars: contentMediaCombinedKeyFile != null
            ? 0
            : 1,
        symmetricPurpose: NativeCryptoCredentialPurpose.mediaDecrypt,
      );
      if (credentials == null || !contentMediaIsOperationCurrent(inputEpoch)) {
        credentials?.dispose();
        return;
      }
    } catch (error) {
      credentials?.dispose();
      contentMediaSetError(
        'toolbox.crypto.content_media.decode_failed',
        error,
        operationEpoch: inputEpoch,
      );
      return;
    }
    final preparedPlan = _prepareContentMediaDecode(credentials.symmetric);
    if (preparedPlan == null) {
      credentials.dispose();
      return;
    }
    late final _ContentMediaDecodePlan plan;
    CryptoNativeAsymmetricKey? recipientPrivateKey;
    try {
      final recipientSelection = contentMediaRecipientKey;
      if (recipientSelection != null && credentials.privateKey != null) {
        recipientPrivateKey = await contentMediaManagedKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: recipientSelection.record.fingerprint,
              passphrase: credentials.privateKey!,
            );
      }
      plan = preparedPlan.withRecipientPrivateKey(recipientPrivateKey);
    } catch (error) {
      recipientPrivateKey?.dispose();
      credentials.dispose();
      contentMediaSetError(
        'toolbox.crypto.content_media.decode_failed',
        error,
        operationEpoch: preparedPlan.operationEpoch,
      );
      return;
    }
    await _completeContentMediaDecode(plan, credentials);
  }

  Future<void> _completeContentMediaDecode(
    _ContentMediaDecodePlan plan,
    NativeOperationCredentials credentials,
  ) async {
    if (plan.policy.blocksBeforeDecrypt) {
      await contentMediaTriggerThresholdClear(
        'toolbox.crypto.content_media.decrypt_limit_cleared',
      );
      credentials.dispose();
      plan.recipientPrivateKey?.dispose();
      return;
    }
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    ToolboxContentMediaDecodeDescriptor? extractedDescriptor;
    try {
      String? finalTarget;
      if (plan.policy.clearsAfterDecryptSuccess) {
        finalTarget = await _chooseFinalMediaTarget(plan);
        if (finalTarget == null ||
            !contentMediaIsOperationCurrent(plan.operationEpoch)) {
          return;
        }
      }
      _setContentMediaDecodeBusy();
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      final descriptor = await _extractContentMediaDecodeDescriptor(
        plan,
        cancellation,
      );
      extractedDescriptor = descriptor;
      if (!contentMediaIsOperationCurrent(plan.operationEpoch)) {
        return;
      }
      final result = await _runContentMediaDecodeKdf(
        plan,
        descriptor,
        cancellation,
      );
      if (!contentMediaIsOperationCurrent(plan.operationEpoch)) {
        contentMediaDisposeCancelledContentDecodeResult(result);
        return;
      }
      if (finalTarget != null) {
        final target = finalTarget;
        try {
          await deliverFinalDecryption(
            isCurrent: () =>
                contentMediaIsOperationCurrent(plan.operationEpoch),
            clear: contentMediaTriggerThresholdClear,
            commit: () => commitFinalContentMedia(
              controller: contentMediaAdmissionController,
              bytes: result.plainBytes,
              target: target,
              cancellation: cancellation,
              ensureCurrent: () => contentMediaEnsureContentAdmissionCurrent(
                plan.operationEpoch,
                cancellation,
              ),
            ),
          );
        } finally {
          contentMediaDisposeCancelledContentDecodeResult(result);
        }
        return;
      }
      final restoredText = contentMediaDecodedTextOrNull(result);
      _adoptContentMediaDecodeResult(plan, result, restoredText);
      if (restoredText != null && mounted) {
        await contentMediaShowRestoredTextDialog(restoredText);
      }
    } catch (error) {
      await _handleContentMediaDecodeFailure(plan, error);
    } finally {
      plan.recipientPrivateKey?.dispose();
      _finishContentMediaDecode(
        credentials: credentials,
        descriptor: extractedDescriptor,
        cancellation: admissionCancellation,
      );
    }
  }

  Future<String?> _chooseFinalMediaTarget(_ContentMediaDecodePlan plan) async {
    try {
      return await chooseFinalDecryptTarget(
        context: context,
        coordinator: contentMediaPickerCoordinator,
        isCurrent: () => contentMediaIsOperationCurrent(plan.operationEpoch),
        fileName: 'decrypted.bin',
        extension: 'bin',
      );
    } catch (error) {
      if (contentMediaIsOperationCurrent(plan.operationEpoch)) {
        contentMediaSetError(
          'toolbox.crypto.file.export_failed',
          error,
          operationEpoch: plan.operationEpoch,
        );
      }
      return null;
    }
  }

  void _setContentMediaDecodeBusy() {
    setState(() {
      contentMediaBusy = true;
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.decoding',
      );
    });
  }

  void _finishContentMediaDecode({
    required NativeOperationCredentials credentials,
    required ToolboxContentMediaDecodeDescriptor? descriptor,
    required ToolboxSecurityWorkCancellationToken? cancellation,
  }) {
    credentials.dispose();
    if (descriptor != null) {
      contentMediaDisposeContentMediaDecodeDescriptor(descriptor);
    }
    if (identical(
      contentMediaActiveContentAdmissionCancellation,
      cancellation,
    )) {
      contentMediaActiveContentAdmissionCancellation = null;
    }
  }

  _ContentMediaDecodePlan? _prepareContentMediaDecode(
    CryptoNativeCredentialHandle? symmetricCredential,
  ) {
    if (!contentMediaCheckInput(encode: false)) return null;
    final media = contentMediaMediaFile!;
    final operationEpoch = contentMediaOperationEpoch.begin();
    final recipientKey =
        contentMediaCredentialMode == ContentMediaCredentialMode.managedKey
        ? contentMediaRecipientKey
        : null;
    try {
      final policy = contentMediaAttemptPolicy;
      if (recipientKey == null &&
          symmetricCredential == null &&
          contentMediaCombinedKeyFile == null) {
        throw const ToolboxCryptoException(
          'A protected credential or key file is required.',
        );
      }
      return _ContentMediaDecodePlan(
        operationEpoch: operationEpoch,
        policy: policy,
        credential: recipientKey == null ? symmetricCredential : null,
        mediaName: media.name,
        mediaPath: media.path,
        mediaLength: media.bytes.length,
        mediaExtension: media.extension,
        keyFileSha256: recipientKey == null
            ? contentMediaCombinedKeyFile?.sha256
            : null,
        keyFileLength: recipientKey == null
            ? contentMediaCombinedKeyFile?.bytes.length ?? 0
            : 0,
        extractionWorkSpec: buildContentMediaDecodeExtractionWorkSpec(
          operationId: nextContentMediaAdmissionOperationId('decode-inspect'),
          mediaBytes: media.bytes,
          webRuntime: kIsWeb,
          extension: media.extension,
        ),
        verificationPublicKeyText: contentMediaVerificationKey?.publicKeyPem,
        recipientPrivateKey: null,
      );
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.content_media.decode_failed',
        error,
        operationEpoch: operationEpoch,
      );
      return null;
    }
  }

  Future<ToolboxContentMediaDecodeDescriptor>
  _extractContentMediaDecodeDescriptor(
    _ContentMediaDecodePlan plan,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    return contentMediaAdmissionController
        .schedule<ToolboxContentMediaDecodeDescriptor>(
          spec: plan.extractionWorkSpec,
          cancellationToken: cancellation,
          body: () => _runContentMediaDecodeInspectWorker(plan, cancellation),
          disposeCancelledResult:
              contentMediaDisposeContentMediaDecodeDescriptor,
        );
  }

  Future<ToolboxContentMediaDecodeDescriptor>
  _runContentMediaDecodeInspectWorker(
    _ContentMediaDecodePlan plan,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) async {
    Uint8List? workerMediaBytes;
    ToolboxContentMediaDecodeDescriptor? workerResult;
    var handedOff = false;
    try {
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      final currentMedia = _requireCurrentContentMediaDecodeSource(plan);
      workerMediaBytes = Uint8List.fromList(currentMedia.bytes);
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      final testingWorker = widget.decodeInspectWorkerForTesting;
      final completed = testingWorker == null
          ? await compute(
              runContentMediaDecodeInspect,
              ContentMediaDecodeInspectRequest(
                mediaBytes: workerMediaBytes,
                extension: plan.mediaExtension,
              ),
            )
          : await testingWorker(workerMediaBytes);
      workerResult = completed;
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      handedOff = true;
      return completed;
    } finally {
      wipeSensitiveBytes(workerMediaBytes);
      if (!handedOff && workerResult != null) {
        contentMediaDisposeContentMediaDecodeDescriptor(workerResult);
      }
    }
  }

  Future<ToolboxContentMediaDecodeResult> _runContentMediaDecodeKdf(
    _ContentMediaDecodePlan plan,
    ToolboxContentMediaDecodeDescriptor descriptor,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    final workSpec = buildContentMediaDecodeKdfWorkSpec(
      operationId: nextContentMediaAdmissionOperationId('decode-kdf'),
      descriptor: descriptor,
      keyFileBytes: plan.keyFileLength,
      webRuntime: kIsWeb,
    );
    return contentMediaAdmissionController
        .schedule<ToolboxContentMediaDecodeResult>(
          spec: workSpec,
          cancellationToken: cancellation,
          body: () =>
              _runContentMediaDecodeKdfWorker(plan, descriptor, cancellation),
          disposeCancelledResult:
              contentMediaDisposeCancelledContentDecodeResult,
        );
  }

  Future<ToolboxContentMediaDecodeResult> _runContentMediaDecodeKdfWorker(
    _ContentMediaDecodePlan plan,
    ToolboxContentMediaDecodeDescriptor descriptor,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) async {
    Uint8List? workerEnvelopeBytes;
    Uint8List? workerKeyFileBytes;
    ToolboxContentMediaDecodeResult? workerResult;
    var handedOff = false;
    try {
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      _requireCurrentContentMediaDecodeSource(plan);
      ToolboxContentMediaCodecService().validateDecodeDescriptor(descriptor);
      workerEnvelopeBytes = Uint8List.fromList(descriptor.envelopeBytes);
      final workerDescriptor = copyContentMediaDecodeDescriptor(
        descriptor,
        workerEnvelopeBytes,
      );
      workerKeyFileBytes = _copyContentMediaDecodeKeyFile(plan);
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      final testingWorker = widget.decodeKdfWorkerForTesting;
      final request = ContentMediaDecodeKdfRequest(
        descriptor: workerDescriptor,
        credential: plan.credential,
        keyFileBytes: workerKeyFileBytes,
        verificationPublicKeyText: plan.verificationPublicKeyText,
        recipientPrivateKey: plan.recipientPrivateKey,
      );
      final completed = testingWorker == null
          ? plan.credential == null && plan.recipientPrivateKey == null
                ? await compute(runContentMediaDecodeKdf, request)
                : runContentMediaDecodeKdf(request)
          : await testingWorker(workerDescriptor, workerKeyFileBytes);
      workerResult = completed;
      contentMediaEnsureContentAdmissionCurrent(
        plan.operationEpoch,
        cancellation,
      );
      handedOff = true;
      return completed;
    } finally {
      wipeSensitiveBytes(workerKeyFileBytes);
      if (!handedOff && workerResult != null) {
        contentMediaDisposeCancelledContentDecodeResult(workerResult);
      }
      if (!handedOff ||
          workerResult == null ||
          !identical(workerResult.envelopeBytes, workerEnvelopeBytes)) {
        wipeSensitiveBytes(workerEnvelopeBytes);
      }
    }
  }

  CryptoPickedFile _requireCurrentContentMediaDecodeSource(
    _ContentMediaDecodePlan plan,
  ) {
    final currentMedia = contentMediaMediaFile;
    if (currentMedia == null ||
        currentMedia.name != plan.mediaName ||
        currentMedia.path != plan.mediaPath ||
        currentMedia.extension != plan.mediaExtension ||
        currentMedia.bytes.length != plan.mediaLength) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    return currentMedia;
  }

  Uint8List? _copyContentMediaDecodeKeyFile(_ContentMediaDecodePlan plan) {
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

  void _adoptContentMediaDecodeResult(
    _ContentMediaDecodePlan plan,
    ToolboxContentMediaDecodeResult result,
    String? restoredText,
  ) {
    contentMediaSuccessfulDecrypts += 1;
    setState(() {
      contentMediaStopAudioPreviewSilently();
      contentMediaWipeResultBuffers();
      contentMediaPreviewPlaying = false;
      contentMediaBusy = false;
      contentMediaFailedAttempts = 0;
      contentMediaDecodeResult = result;
      contentMediaEncodeResult = null;
      contentMediaShareResult = null;
      contentMediaOutputBytes = result.plainBytes;
      contentMediaOutputName =
          result.fileName ?? contentMediaDecryptedOutputName(plan.mediaName);
      contentMediaRestoredText = restoredText;
      contentMediaSavedPath = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.decode_success',
        params: <String, Object?>{
          'size': formatCryptoBytes(result.plainBytes.length),
        },
      );
    });
  }

  Future<void> _handleContentMediaDecodeFailure(
    _ContentMediaDecodePlan plan,
    Object error,
  ) async {
    if (!contentMediaIsOperationCurrent(plan.operationEpoch)) {
      return;
    }
    final countFailure = shouldCountContentMediaDecodeFailure(error);
    if (countFailure) {
      contentMediaFailedAttempts += 1;
    }
    setState(() => contentMediaBusy = false);
    if (countFailure && plan.policy.clearsAfterDecryptFailure) {
      await contentMediaTriggerThresholdClear(
        'toolbox.crypto.content_media.error_limit_cleared',
      );
      return;
    }
    contentMediaSetError(
      countFailure
          ? 'toolbox.crypto.content_media.decode_failed_with_count'
          : 'toolbox.crypto.content_media.decode_failed',
      error,
      extraParams: countFailure
          ? <String, Object?>{'count': contentMediaFailedAttempts}
          : const <String, Object?>{},
      operationEpoch: plan.operationEpoch,
    );
  }
}
