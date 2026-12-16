import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageDamageShare<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<void> contentMediaSimulatePngDamage() async {
    final bytes = contentMediaOutputBytes;
    final fileName = contentMediaOutputName;
    if (bytes == null ||
        fileName == null ||
        contentMediaEncodeResult?.format !=
            ToolboxContentMediaFormat.imagePng) {
      contentMediaSetPlainError('toolbox.crypto.content_media.damage_need_png');
      return;
    }
    final operationEpoch = contentMediaOperationEpoch.begin();
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      ToolboxContentMediaCodecService.validatePngProcessingBudget(bytes);
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.content_media.damage_generating',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      final damaged = await contentMediaAdmissionController.schedule(
        spec: buildContentMediaDamageWorkSpec(
          operationId: nextContentMediaAdmissionOperationId('damage'),
        ),
        cancellationToken: cancellation,
        body: () => _runContentMediaDamageWorker(
          bytes: bytes,
          fileName: fileName,
          operationEpoch: operationEpoch,
          cancellation: cancellation,
        ),
        disposeCancelledResult: wipeSensitiveBytes,
      );
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        contentMediaWipeBytes(damaged);
        return;
      }
      try {
        if (!identical(bytes, contentMediaOutputBytes) ||
            fileName != contentMediaOutputName) {
          return;
        }
        await contentMediaSaveDamageCopy(
          damaged,
          contentMediaDamagedPngName(fileName),
        );
      } finally {
        contentMediaWipeBytes(damaged);
      }
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.content_media.damage_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(
        contentMediaActiveContentAdmissionCancellation,
        admissionCancellation,
      )) {
        contentMediaActiveContentAdmissionCancellation = null;
      }
    }
  }

  Future<Uint8List> _runContentMediaDamageWorker({
    required Uint8List bytes,
    required String fileName,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) async {
    Uint8List? workerBytes;
    Uint8List? workerResult;
    var handedOff = false;
    try {
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      if (!identical(contentMediaOutputBytes, bytes) ||
          contentMediaOutputName != fileName) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      workerBytes = Uint8List.fromList(bytes);
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      final testingWorker = widget.damageWorkerForTesting;
      final completed = testingWorker == null
          ? await compute(
              runContentMediaDamage,
              ContentMediaDamageRequest(
                imageBytes: workerBytes,
                level: ToolboxContentMediaDamageLevel.light,
              ),
            )
          : await testingWorker(workerBytes);
      workerResult = completed;
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      handedOff = true;
      return completed;
    } finally {
      wipeSensitiveBytes(workerBytes);
      if (!handedOff && workerResult != null) {
        wipeSensitiveBytes(workerResult);
      }
    }
  }

  @override
  Future<void> contentMediaUploadEncryptedPngToUguu() {
    return _uploadContentMediaOutput(
      provider: ToolboxPublicShareProviderId.uguu,
      requirePng: true,
    );
  }

  @override
  Future<void> contentMediaUploadOutput() {
    return _uploadContentMediaOutput(provider: contentMediaShareProvider);
  }

  @override
  void contentMediaCancelPublicShare() {
    contentMediaActiveContentUploadCancellation?.cancel();
    contentMediaActiveContentUploadCancellation = null;
    contentMediaActiveContentAdmissionCancellation?.cancel();
    contentMediaActiveContentAdmissionCancellation = null;
  }

  Future<void> _uploadContentMediaOutput({
    required ToolboxPublicShareProviderId provider,
    bool requirePng = false,
  }) async {
    final bytes = contentMediaOutputBytes;
    final fileName = contentMediaOutputName;
    if (bytes == null || fileName == null) {
      contentMediaSetPlainError('toolbox.crypto.public_share.no_output');
      return;
    }
    if (requirePng && !_contentMediaOutputIsPng()) {
      contentMediaSetPlainError('toolbox.crypto.content_media.share_need_png');
      return;
    }
    final providerInfo = ToolboxPublicShareService.providerInfo(provider);
    final kind = contentMediaOutputKind;
    if (kind == null || contentMediaBusy || contentMediaUploading) return;
    final operationEpoch = contentMediaOperationEpoch.begin();
    final confirmed = await confirmPublicOutput(
      context,
      kind: kind,
      host: providerInfo.host,
      fileName: fileName,
      size: formatCryptoBytes(bytes.length),
    );
    if (confirmed != true ||
        !mounted ||
        ModalRoute.of(context)?.isCurrent == false ||
        contentMediaOutputKind != kind ||
        fileName != contentMediaOutputName ||
        (!requirePng && contentMediaShareProvider != provider) ||
        !contentMediaIsOperationCurrent(operationEpoch) ||
        !identical(contentMediaOutputBytes, bytes)) {
      return;
    }
    await _executeContentMediaPublicShare(
      bytes: bytes,
      fileName: fileName,
      provider: provider,
      operationEpoch: operationEpoch,
    );
  }

  bool _contentMediaOutputIsPng() {
    return contentMediaEncodeResult?.format ==
        ToolboxContentMediaFormat.imagePng;
  }

  Future<void> _executeContentMediaPublicShare({
    required Uint8List bytes,
    required String fileName,
    required ToolboxPublicShareProviderId provider,
    required int operationEpoch,
  }) async {
    final admissionCancellation = ToolboxSecurityWorkCancellationToken();
    final uploadCancellation = ToolboxPublicShareCancellationToken();
    contentMediaCancelActiveContentAdmission();
    contentMediaActiveContentAdmissionCancellation = admissionCancellation;
    contentMediaActiveContentUploadCancellation = uploadCancellation;
    try {
      final result = await _scheduleContentMediaPublicShare(
        bytes: bytes,
        fileName: fileName,
        provider: provider,
        operationEpoch: operationEpoch,
        admissionCancellation: admissionCancellation,
        uploadCancellation: uploadCancellation,
      );
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        contentMediaUploading = false;
        contentMediaShareResult = result;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.public_share.success',
        );
      });
    } on ToolboxPublicShareCancelledException {
      if (contentMediaIsOperationCurrent(operationEpoch)) {
        setState(() {
          contentMediaUploading = false;
          contentMediaStatusMessage = cryptoToolText(
            context,
            'toolbox.crypto.public_space.upload_cancelled_unconfirmed',
          );
        });
      }
    } catch (error) {
      _handleContentMediaShareFailure(error, operationEpoch);
    } finally {
      _clearContentMediaPublicShareCancellation(
        admissionCancellation,
        uploadCancellation,
      );
    }
  }

  Future<ToolboxPublicShareResult> _scheduleContentMediaPublicShare({
    required Uint8List bytes,
    required String fileName,
    required ToolboxPublicShareProviderId provider,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken admissionCancellation,
    required ToolboxPublicShareCancellationToken uploadCancellation,
  }) {
    final workSpec = buildContentMediaPublicShareWorkSpec(
      operationId: nextContentMediaAdmissionOperationId('upload'),
      bytes: bytes.length,
    );
    setState(() {
      contentMediaUploading = true;
      contentMediaShareResult = null;
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.public_share.uploading',
      );
    });
    return contentMediaAdmissionController.schedule<ToolboxPublicShareResult>(
      spec: workSpec,
      cancellationToken: admissionCancellation,
      body: () => _runContentMediaPublicShareWorker(
        bytes: bytes,
        fileName: fileName,
        operationEpoch: operationEpoch,
        cancellation: admissionCancellation,
        shareCancellation: uploadCancellation,
        provider: provider,
      ),
    );
  }

  void _handleContentMediaShareFailure(Object error, int operationEpoch) {
    if (!contentMediaIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      contentMediaUploading = false;
      contentMediaError = cryptoToolText(
        context,
        'toolbox.crypto.public_share.failed',
        params: <String, Object?>{
          'error': publicShareFriendlyErrorText(context, error),
        },
      );
      contentMediaStatusMessage = null;
    });
  }

  void _clearContentMediaPublicShareCancellation(
    ToolboxSecurityWorkCancellationToken admissionCancellation,
    ToolboxPublicShareCancellationToken uploadCancellation,
  ) {
    if (identical(
      contentMediaActiveContentAdmissionCancellation,
      admissionCancellation,
    )) {
      contentMediaActiveContentAdmissionCancellation = null;
    }
    if (identical(
      contentMediaActiveContentUploadCancellation,
      uploadCancellation,
    )) {
      contentMediaActiveContentUploadCancellation = null;
    }
  }

  Future<ToolboxPublicShareResult> _runContentMediaPublicShareWorker({
    required Uint8List bytes,
    required String fileName,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required ToolboxPublicShareCancellationToken shareCancellation,
    required ToolboxPublicShareProviderId provider,
  }) async {
    contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
    if (!identical(contentMediaOutputBytes, bytes) ||
        contentMediaOutputName != fileName) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
    final uploaded = await ToolboxPublicShareService.uploadBytes(
      provider: provider,
      // The output buffer is already owned by the page. Avoid a second
      // full-size copy before MultipartFile starts its stream; this is the
      // difference between a large upload fitting and being rejected by the
      // transient-memory admission budget.
      bytes: bytes,
      fileName: fileName,
      mediaType: _contentMediaOutputMediaType(fileName),
      cancellationToken: shareCancellation,
    );
    contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
    shareCancellation.throwIfCancelled();
    return uploaded;
  }

  @override
  Future<void> contentMediaCopyShareLink() async {
    final result = contentMediaShareResult;
    if (result == null) {
      return;
    }
    final operationEpoch = contentMediaOperationEpoch.begin();
    final copied = await contentMediaClipboardClearer.copyWithConsent(
      context: context,
      text: result.url.toString(),
      contentClass: ToolboxClipboardContentClass.bearerLink,
      isCurrent: () =>
          contentMediaIsOperationCurrent(operationEpoch) &&
          identical(result, contentMediaShareResult),
    );
    if (!copied) {
      return;
    }
    if (!contentMediaIsOperationCurrent(operationEpoch) ||
        !identical(result, contentMediaShareResult)) {
      contentMediaClipboardClearer.clear();
      return;
    }
    setState(() {
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.share_link_copied',
      );
    });
  }

  @override
  Future<void> contentMediaOpenShareLink() async {
    final result = contentMediaShareResult;
    if (result == null) {
      return;
    }
    final operationEpoch = contentMediaOperationEpoch.begin();
    final ok = await runPurposeBoundExternalNavigation(
      coordinator: contentMediaExternalNavigationCoordinator,
      purpose: 'open-share-link',
      launch: () => launchUrl(result.url, mode: LaunchMode.externalApplication),
    );
    if (!ok &&
        contentMediaIsOperationCurrent(operationEpoch) &&
        identical(result, contentMediaShareResult)) {
      contentMediaSetPlainError(
        'toolbox.crypto.content_media.share_open_failed',
      );
    }
  }
}

String? _contentMediaOutputMediaType(String fileName) {
  final extension = fileName.split('.').last.trim().toLowerCase();
  return switch (extension) {
    'png' => 'image/png',
    'wav' => 'audio/wav',
    _ => 'application/octet-stream',
  };
}
