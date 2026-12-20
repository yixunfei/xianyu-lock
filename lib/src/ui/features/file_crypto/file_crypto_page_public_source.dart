import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_output_export.dart';
import 'file_crypto_public_source_adoption.dart';

mixin FileCryptoPagePublicSource<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  late final ToolboxPublicSpaceDownloadService _fileCryptoDownloadService =
      widget.publicDownloadServiceForTesting ??
      ToolboxPublicSpaceDownloadService(
        registry: ToolboxPublicShareService.registry,
        gateway: createToolboxPublicSpaceDownloadGateway(),
      );

  @override
  Future<void> fileCryptoLoadPublicSource() async {
    if (!mounted ||
        fileCryptoIsEncrypt ||
        fileCryptoBusy ||
        fileCryptoDownloadingSource) {
      return;
    }
    if (!_fileCryptoDownloadService.isSupported) {
      _setFileCryptoPublicSourceError(
        const ToolboxPublicSpaceDownloadException(
          'Public-space downloads are not supported on this platform.',
          kind: ToolboxPublicSpaceDownloadFailureKind.unsupportedPlatform,
        ),
      );
      return;
    }
    fileCryptoInvalidateFileCryptoOperation();
    final operationEpoch = fileCryptoOperationEpoch.begin();
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    final provider = _resolveFileCryptoPublicSourceProvider(operationEpoch);
    if (provider == null || !fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    if (!isOptionalSha256Valid(fileCryptoPublicSourceSha256Controller.text)) {
      fileCryptoSetPlainError('toolbox.crypto.public_space.sha256_invalid');
      return;
    }
    final url = fileCryptoPublicSourceUrlController.text;
    final expectedHash = fileCryptoPublicSourceSha256Controller.text;
    if (!await _confirmFileCryptoPublicSourceDownload(provider) ||
        !fileCryptoIsOperationCurrent(operationEpoch) ||
        url != fileCryptoPublicSourceUrlController.text ||
        expectedHash != fileCryptoPublicSourceSha256Controller.text) {
      return;
    }
    final token = ToolboxPublicShareCancellationToken();
    _beginFileCryptoPublicSourceLoad(token);
    await _runFileCryptoPublicSourceLoad(token, operationEpoch);
  }

  ToolboxPublicShareProviderInfo? _resolveFileCryptoPublicSourceProvider(
    int operationEpoch,
  ) {
    try {
      return _fileCryptoDownloadService.resolveProviderInfo(
        fileCryptoPublicSourceUrlController.text,
      );
    } on Object catch (error) {
      _setFileCryptoPublicSourceError(error, operationEpoch: operationEpoch);
      return null;
    }
  }

  void _beginFileCryptoPublicSourceLoad(
    ToolboxPublicShareCancellationToken token,
  ) {
    fileCryptoActivePublicSourceCancellation = token;
    setState(() {
      fileCryptoBusy = true;
      fileCryptoDownloadingSource = true;
      fileCryptoPublicSourceProgress = null;
      fileCryptoError = null;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.public_space.connecting',
      );
    });
  }

  Future<void> _runFileCryptoPublicSourceLoad(
    ToolboxPublicShareCancellationToken token,
    int operationEpoch,
  ) async {
    ToolboxPublicSpaceDownloadResult? download;
    FileCryptoAdoptedPublicSource? adopted;
    try {
      download = await _downloadFileCryptoPublicSource(token, operationEpoch);
      _ensureFileCryptoPublicSourceCurrent(operationEpoch, token);
      adopted = await adoptFileCryptoPublicDownload(
        download: download,
        cancellationToken: token,
      );
      _ensureFileCryptoPublicSourceCurrent(operationEpoch, token);
      await fileCryptoInspectSelectedFileCryptoKdf(
        sourcePath: adopted.path,
        sourceBytes: null,
      );
      _ensureFileCryptoPublicSourceCurrent(operationEpoch, token);
      final displayName = _fileCryptoPublicSourceDisplayName(download.fileName);
      await _discardFileCryptoPublicDownload(download);
      download = null;
      _ensureFileCryptoPublicSourceCurrent(operationEpoch, token);
      _adoptFileCryptoPublicSource(adopted, displayName);
      adopted = null;
    } on ToolboxPublicShareCancelledException {
      return;
    } on Object catch (error) {
      _setFileCryptoPublicSourceError(error, operationEpoch: operationEpoch);
    } finally {
      Object? cleanupError;
      try {
        await adopted?.dispose();
      } on Object catch (error) {
        cleanupError = error;
      }
      if (download != null) {
        try {
          await _discardFileCryptoPublicDownload(download);
        } on Object catch (error) {
          cleanupError ??= error;
        }
      }
      if (identical(fileCryptoActivePublicSourceCancellation, token)) {
        fileCryptoActivePublicSourceCancellation = null;
      }
      if (mounted && fileCryptoIsOperationCurrent(operationEpoch)) {
        setState(() {
          fileCryptoBusy = false;
          fileCryptoDownloadingSource = false;
          if (cleanupError != null && fileCryptoError == null) {
            fileCryptoError = publicSpaceDownloadFriendlyErrorText(
              context,
              _publicSourceCleanupFailure,
            );
            fileCryptoStatusMessage = null;
          }
        });
      }
    }
  }

  void _setFileCryptoPublicSourceError(Object error, {int? operationEpoch}) {
    if (!mounted ||
        (operationEpoch != null &&
            !fileCryptoIsOperationCurrent(operationEpoch))) {
      return;
    }
    final message = error is ToolboxPublicSpaceDownloadException
        ? publicSpaceDownloadFriendlyErrorText(context, error)
        : fileCryptoFriendlyCryptoError(error);
    setState(() {
      fileCryptoError = message;
      fileCryptoStatusMessage = null;
    });
  }

  Future<ToolboxPublicSpaceDownloadResult> _downloadFileCryptoPublicSource(
    ToolboxPublicShareCancellationToken token,
    int operationEpoch,
  ) {
    final expectedSha256 =
        fileCryptoPublicSourceSha256Controller.text.trim().isEmpty
        ? null
        : fileCryptoPublicSourceSha256Controller.text.trim();
    return _fileCryptoDownloadService.download(
      url: fileCryptoPublicSourceUrlController.text,
      expectedSha256: expectedSha256,
      maximumBytes: ToolboxCryptoService.maxEnvelopeBytes,
      cancellationToken: token,
      onProgress: (progress) => _updateFileCryptoPublicSourceProgress(
        operationEpoch,
        token,
        progress,
      ),
    );
  }

  Future<void> _discardFileCryptoPublicDownload(
    ToolboxPublicSpaceDownloadResult download,
  ) => _fileCryptoDownloadService.discard(download);

  void _adoptFileCryptoPublicSource(
    FileCryptoAdoptedPublicSource source,
    String displayName,
  ) {
    if (fileCryptoSourceOwnsTemporaryPath) {
      unawaited(deleteFileCryptoTemporaryOutput(fileCryptoSourcePath));
    }
    setState(() {
      fileCryptoWipeBytes(fileCryptoSourceBytes);
      fileCryptoSourceName = displayName;
      fileCryptoSourcePath = source.path;
      fileCryptoSourceOwnsTemporaryPath = true;
      fileCryptoSourceLength = source.length;
      fileCryptoSourceBytes = null;
      fileCryptoClearOutputOnly();
      fileCryptoPublicSourceUrlController.clear();
      fileCryptoPublicSourceSha256Controller.clear();
      fileCryptoPublicSourceProgress = null;
      fileCryptoError = null;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.public_source_ready',
        params: <String, Object?>{'name': displayName},
      );
    });
  }

  String _fileCryptoPublicSourceDisplayName(String rawName) {
    final safeName = sanitizeCryptoFallbackFileName(rawName);
    if (safeName.toLowerCase().endsWith('.vsc')) {
      return safeName;
    }
    return 'public-space-envelope.vsc';
  }

  void _updateFileCryptoPublicSourceProgress(
    int operationEpoch,
    ToolboxPublicShareCancellationToken token,
    ToolboxPublicSpaceDownloadProgress progress,
  ) {
    if (!token.isCancelled &&
        identical(fileCryptoActivePublicSourceCancellation, token) &&
        fileCryptoIsOperationCurrent(operationEpoch)) {
      setState(() => fileCryptoPublicSourceProgress = progress);
    }
  }

  Future<bool> _confirmFileCryptoPublicSourceDownload(
    ToolboxPublicShareProviderInfo provider,
  ) async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.public_space.download_confirm_title',
          ),
        ),
        content: SingleChildScrollView(
          child: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.file.public_source_confirm_body',
              params: <String, Object?>{
                'provider': cryptoToolText(dialogContext, provider.labelKey),
              },
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.public_space.cancel',
              ),
            ),
          ),
          FilledButton.icon(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            icon: const Icon(Icons.cloud_download_rounded),
            label: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.public_space.confirm_download',
              ),
            ),
          ),
        ],
      ),
    );
    return confirmed == true;
  }

  void _ensureFileCryptoPublicSourceCurrent(
    int operationEpoch,
    ToolboxPublicShareCancellationToken token,
  ) {
    token.throwIfCancelled();
    if (!identical(fileCryptoActivePublicSourceCancellation, token) ||
        !fileCryptoIsOperationCurrent(operationEpoch)) {
      throw const ToolboxPublicShareCancelledException();
    }
  }

  @override
  void fileCryptoCancelPublicSourceLoad({bool rebuild = false}) {
    final wasDownloading =
        fileCryptoDownloadingSource ||
        fileCryptoActivePublicSourceCancellation != null;
    fileCryptoActivePublicSourceCancellation?.cancel();
    fileCryptoActivePublicSourceCancellation = null;
    fileCryptoDownloadingSource = false;
    fileCryptoPublicSourceProgress = null;
    if (wasDownloading) {
      fileCryptoStatusMessage = null;
      fileCryptoOperationEpoch.invalidate();
      fileCryptoBusy = false;
    }
    if (rebuild && wasDownloading && mounted) {
      setState(() {});
    }
  }
}

const ToolboxPublicSpaceDownloadException _publicSourceCleanupFailure =
    ToolboxPublicSpaceDownloadException(
      'The temporary download could not be cleaned up safely.',
      kind: ToolboxPublicSpaceDownloadFailureKind.storage,
    );
