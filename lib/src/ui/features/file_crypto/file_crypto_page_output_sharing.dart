import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

final class _FileCryptoPublicShareSource {
  const _FileCryptoPublicShareSource({
    required this.fileName,
    required this.sizeBytes,
    this.bytes,
    this.path,
  });

  final String fileName;
  final int sizeBytes;
  final Uint8List? bytes;
  final String? path;

  bool get isFileBacked => path != null;
}

mixin FileCryptoPageOutputSharing<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<void> fileCryptoUploadOutput() async {
    if (fileCryptoBusy || fileCryptoUploading || fileCryptoExporting) return;
    final kind = fileCryptoOutputKind;
    if (kind == null) return;
    final operationEpoch = fileCryptoOperationEpoch.begin();
    final path = fileCryptoOutputPath;
    final name = fileCryptoOutputName;
    final bytes = fileCryptoOutputBytes;
    final _FileCryptoPublicShareSource source;
    try {
      source = await _resolveFileCryptoShareSource();
    } on Object catch (error) {
      if (mounted &&
          fileCryptoIsOperationCurrent(operationEpoch) &&
          kind == fileCryptoOutputKind &&
          path == fileCryptoOutputPath &&
          identical(bytes, fileCryptoOutputBytes) &&
          name == fileCryptoOutputName) {
        fileCryptoSetPlainError(
          error is _ShareUnavailable
              ? error.key
              : 'toolbox.crypto.public_share.file_unavailable',
        );
      }
      return;
    }
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    final providerId = fileCryptoShareProvider;
    final provider = ToolboxPublicShareService.providerInfo(providerId);
    if (!mounted ||
        ModalRoute.of(context)?.isCurrent == false ||
        kind != fileCryptoOutputKind ||
        !_isFileCryptoShareSourceCurrent(source)) {
      return;
    }
    final confirmed = await confirmPublicOutput(
      context,
      kind: kind,
      host: provider.host,
      fileName: source.fileName,
      size: formatCryptoBytes(source.sizeBytes),
    );
    if (confirmed != true ||
        !mounted ||
        ModalRoute.of(context)?.isCurrent == false ||
        kind != fileCryptoOutputKind ||
        providerId != fileCryptoShareProvider ||
        !fileCryptoIsOperationCurrent(operationEpoch) ||
        !_isFileCryptoShareSourceCurrent(source)) {
      return;
    }
    await _executeFileCryptoPublicShare(source, operationEpoch, providerId);
  }

  Future<void> _executeFileCryptoPublicShare(
    _FileCryptoPublicShareSource source,
    int operationEpoch,
    ToolboxPublicShareProviderId provider,
  ) async {
    final admissionCancellation = ToolboxSecurityWorkCancellationToken();
    final uploadCancellation = ToolboxPublicShareCancellationToken();
    fileCryptoActivePublicShareAdmissionCancellation = admissionCancellation;
    fileCryptoActivePublicShareCancellation = uploadCancellation;
    try {
      final result = await _scheduleFileCryptoPublicShare(
        source: source,
        operationEpoch: operationEpoch,
        provider: provider,
        admissionCancellation: admissionCancellation,
        uploadCancellation: uploadCancellation,
      );
      if (!fileCryptoIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        fileCryptoUploading = false;
        fileCryptoShareResult = result;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.public_share.success',
        );
      });
    } on ToolboxPublicShareCancelledException {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        setState(() {
          fileCryptoUploading = false;
          fileCryptoUploadUnconfirmed = true;
          fileCryptoStatusMessage = null;
        });
      }
    } catch (error) {
      _handleFileCryptoShareFailure(error, operationEpoch);
    } finally {
      if (identical(
        fileCryptoActivePublicShareAdmissionCancellation,
        admissionCancellation,
      )) {
        fileCryptoActivePublicShareAdmissionCancellation = null;
      }
      if (identical(
        fileCryptoActivePublicShareCancellation,
        uploadCancellation,
      )) {
        fileCryptoActivePublicShareCancellation = null;
        if (mounted && fileCryptoUploading) {
          setState(() {
            fileCryptoUploading = false;
            fileCryptoUploadUnconfirmed = true;
            fileCryptoStatusMessage = null;
          });
        }
      }
    }
  }

  Future<ToolboxPublicShareResult> _scheduleFileCryptoPublicShare({
    required _FileCryptoPublicShareSource source,
    required int operationEpoch,
    required ToolboxPublicShareProviderId provider,
    required ToolboxSecurityWorkCancellationToken admissionCancellation,
    required ToolboxPublicShareCancellationToken uploadCancellation,
  }) {
    final workSpec = buildFileCryptoPublicShareWorkSpec(
      operationId: nextFileCryptoAdmissionOperationId('public-share'),
      bytes: source.sizeBytes,
      residentCopyBytes: source.isFileBacked ? 0 : source.sizeBytes,
    );
    setState(() {
      fileCryptoUploading = true;
      fileCryptoUploadUnconfirmed = false;
      fileCryptoShareResult = null;
      fileCryptoError = null;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.public_share.uploading',
      );
    });
    return fileCryptoAdmissionController.schedule<ToolboxPublicShareResult>(
      spec: workSpec,
      cancellationToken: admissionCancellation,
      body: () => _runFileCryptoPublicShareWorker(
        source: source,
        operationEpoch: operationEpoch,
        provider: provider,
        admissionCancellation: admissionCancellation,
        uploadCancellation: uploadCancellation,
      ),
    );
  }

  void _handleFileCryptoShareFailure(Object error, int operationEpoch) {
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      fileCryptoUploading = false;
      fileCryptoError = cryptoToolText(
        context,
        'toolbox.crypto.public_share.failed',
        params: <String, Object?>{
          'error': publicShareFriendlyErrorText(context, error),
        },
      );
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoCancelPublicShare() {
    if (fileCryptoUploading) {
      fileCryptoUploading = false;
      fileCryptoUploadUnconfirmed = true;
      fileCryptoStatusMessage = null;
    }
    fileCryptoActivePublicShareCancellation?.cancel();
    fileCryptoActivePublicShareCancellation = null;
    fileCryptoActivePublicShareAdmissionCancellation?.cancel();
    fileCryptoActivePublicShareAdmissionCancellation = null;
  }

  @override
  Future<void> fileCryptoCopyShareLink() async {
    final result = fileCryptoShareResult;
    if (result == null) {
      return;
    }
    final operationEpoch = fileCryptoOperationEpoch.capture();
    final copied = await fileCryptoClipboardClearer.copyWithConsent(
      context: context,
      text: result.url.toString(),
      contentClass: ToolboxClipboardContentClass.bearerLink,
      isCurrent: () =>
          fileCryptoIsOperationCurrent(operationEpoch) &&
          identical(result, fileCryptoShareResult),
    );
    if (!copied) {
      return;
    }
    if (!fileCryptoIsOperationCurrent(operationEpoch) ||
        !identical(result, fileCryptoShareResult)) {
      fileCryptoClipboardClearer.clear();
      return;
    }
    setState(() {
      fileCryptoError = null;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.public_share.link_copied',
      );
    });
  }

  @override
  Future<void> fileCryptoOpenShareLink() async {
    final result = fileCryptoShareResult;
    if (result == null) {
      return;
    }
    final operationEpoch = fileCryptoOperationEpoch.capture();
    final opened = await runPurposeBoundExternalNavigation(
      coordinator: fileCryptoExternalNavigationCoordinator,
      purpose: 'open-share-link',
      launch: () => launchUrl(result.url, mode: LaunchMode.externalApplication),
    );
    if (!opened &&
        fileCryptoIsOperationCurrent(operationEpoch) &&
        identical(result, fileCryptoShareResult)) {
      fileCryptoSetPlainError('toolbox.crypto.public_share.open_failed');
    }
  }

  Future<_FileCryptoPublicShareSource> _resolveFileCryptoShareSource() async {
    final fileName = fileCryptoOutputName;
    final sizeBytes = fileCryptoOutputLength;
    if (fileName == null || fileName.trim().isEmpty || sizeBytes == null) {
      throw const _ShareUnavailable('toolbox.crypto.public_share.no_output');
    }
    final bytes = fileCryptoOutputBytes;
    if (bytes != null) {
      if (bytes.isEmpty || bytes.length != sizeBytes) {
        throw const _ShareUnavailable(
          'toolbox.crypto.public_share.file_changed',
        );
      }
      return _FileCryptoPublicShareSource(
        fileName: fileName,
        sizeBytes: sizeBytes,
        bytes: bytes,
      );
    }
    final outputPath = fileCryptoOutputPath;
    if (outputPath == null || outputPath.trim().isEmpty || kIsWeb) {
      throw const _ShareUnavailable('toolbox.crypto.public_share.no_output');
    }
    final type = await FileSystemEntity.type(outputPath, followLinks: false);
    if (type != FileSystemEntityType.file) {
      throw const _ShareUnavailable(
        'toolbox.crypto.public_share.file_unavailable',
      );
    }
    final actualLength = await File(outputPath).length();
    if (actualLength <= 0 || actualLength != sizeBytes) {
      throw const _ShareUnavailable('toolbox.crypto.public_share.file_changed');
    }
    return _FileCryptoPublicShareSource(
      fileName: fileName,
      sizeBytes: actualLength,
      path: outputPath,
    );
  }

  bool _isFileCryptoShareSourceCurrent(_FileCryptoPublicShareSource source) {
    if (source.path != null) {
      return fileCryptoOutputPath == source.path &&
          fileCryptoOutputLength == source.sizeBytes &&
          fileCryptoOutputName == source.fileName;
    }
    return identical(fileCryptoOutputBytes, source.bytes) &&
        fileCryptoOutputLength == source.sizeBytes &&
        fileCryptoOutputName == source.fileName;
  }

  Future<ToolboxPublicShareResult> _runFileCryptoPublicShareWorker({
    required _FileCryptoPublicShareSource source,
    required int operationEpoch,
    required ToolboxPublicShareProviderId provider,
    required ToolboxSecurityWorkCancellationToken admissionCancellation,
    required ToolboxPublicShareCancellationToken uploadCancellation,
  }) async {
    Uint8List? uploadBytes;
    try {
      _ensureFileCryptoShareCurrent(
        source,
        operationEpoch,
        admissionCancellation,
      );
      final sourcePath = source.path;
      final payload = sourcePath == null
          ? ToolboxPublicSharePayload.bytes(
              bytes: uploadBytes = Uint8List.fromList(source.bytes!),
              fileName: source.fileName,
              sizeBytes: source.sizeBytes,
              mediaType: 'application/octet-stream',
            )
          : ToolboxPublicSharePayload.stream(
              stream: () => File(sourcePath).openRead(),
              fileName: source.fileName,
              sizeBytes: source.sizeBytes,
              mediaType: 'application/octet-stream',
            );
      final fakeUpload = fileCryptoUploadForTesting;
      final result = fakeUpload == null
          ? await ToolboxPublicShareService.upload(
              provider: provider,
              payload: payload,
              cancellationToken: uploadCancellation,
            )
          : await fakeUpload(uploadCancellation);
      _ensureFileCryptoShareCurrent(
        source,
        operationEpoch,
        admissionCancellation,
      );
      uploadCancellation.throwIfCancelled();
      return result;
    } finally {
      fileCryptoWipeBytes(uploadBytes);
    }
  }

  void _ensureFileCryptoShareCurrent(
    _FileCryptoPublicShareSource source,
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    if (cancellation.isCancelled ||
        !fileCryptoIsOperationCurrent(operationEpoch) ||
        !_isFileCryptoShareSourceCurrent(source)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }
}

final class _ShareUnavailable implements Exception {
  const _ShareUnavailable(this.key);
  final String key;
}
