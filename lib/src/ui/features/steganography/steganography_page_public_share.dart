import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

final class _SteganographyPublicShareSource {
  const _SteganographyPublicShareSource({
    required this.fileMode,
    required this.fileName,
    required this.extension,
    required this.mediaType,
    required this.sizeBytes,
    this.bytes,
    this.path,
  });

  final bool fileMode;
  final String fileName;
  final String extension;
  final String mediaType;
  final int sizeBytes;
  final Uint8List? bytes;
  final String? path;

  bool get isFileBacked => path != null;
}

mixin SteganographyPagePublicShare<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyUploadStegoPngToUguu({required bool fileMode}) =>
      _uploadSteganographyOutput(
        fileMode: fileMode,
        provider: ToolboxPublicShareProviderId.uguu,
        requirePng: true,
      );

  @override
  Future<void> steganographyUploadOutput({required bool fileMode}) {
    return _uploadSteganographyOutput(
      fileMode: fileMode,
      provider: steganographyPublicShareProvider,
    );
  }

  Future<void> _uploadSteganographyOutput({
    required bool fileMode,
    required ToolboxPublicShareProviderId provider,
    bool requirePng = false,
  }) async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final memory = fileMode
        ? steganographyFileOutputBytes
        : steganographyOutputBytes;
    final result = fileMode
        ? steganographyFileEmbedResult
        : steganographyEmbedResult;
    final pathResult = steganographyFilePathEmbedResult;
    final path = steganographyFileOutputPath;
    bool current() =>
        steganographyIsOperationCurrent(operationEpoch) &&
        identical(
          memory,
          fileMode ? steganographyFileOutputBytes : steganographyOutputBytes,
        ) &&
        identical(
          result,
          fileMode ? steganographyFileEmbedResult : steganographyEmbedResult,
        ) &&
        (!fileMode ||
            (identical(pathResult, steganographyFilePathEmbedResult) &&
                path == steganographyFileOutputPath));
    late final _SteganographyPublicShareSource source;
    try {
      source = await _resolvePublicShareSource(fileMode: fileMode);
    } on _ShareSourceError catch (error) {
      if (current()) _setSteganographyShareError(error.key);
      return;
    } on Object {
      if (current()) {
        _setSteganographyShareError(
          'toolbox.crypto.public_share.file_unavailable',
        );
      }
      return;
    }
    if (!current() || !_isPublicShareSourceCurrent(source)) return;
    if (requirePng && source.extension != 'png') {
      _setSteganographyShareError(
        'toolbox.crypto.content_media.share_need_png',
      );
      return;
    }
    final providerInfo = ToolboxPublicShareService.providerInfo(provider);
    final confirmed = await _confirmPublicUpload(providerInfo);
    if (confirmed != true ||
        !current() ||
        !_isPublicShareSourceCurrent(source)) {
      return;
    }
    await _executeSteganographyPublicShare(
      source: source,
      operationEpoch: operationEpoch,
      provider: provider,
    );
  }

  Future<void> _executeSteganographyPublicShare({
    required _SteganographyPublicShareSource source,
    required int operationEpoch,
    required ToolboxPublicShareProviderId provider,
  }) async {
    final admissionCancellation = steganographyBeginStegoAdmission();
    final uploadCancellation = ToolboxPublicShareCancellationToken();
    steganographyActivePublicShareCancellation = uploadCancellation;
    try {
      final result = await _scheduleSteganographyPublicShare(
        source: source,
        operationEpoch: operationEpoch,
        provider: provider,
        admissionCancellation: admissionCancellation,
        uploadCancellation: uploadCancellation,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyStegoUploading = false;
        steganographyPublicShareResult = result;
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.public_share.success',
        );
      });
    } on ToolboxPublicShareCancelledException {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyStegoUploading = false);
      }
    } catch (error) {
      _handleSteganographyShareFailure(error, operationEpoch);
    } finally {
      steganographyFinishStegoAdmission(admissionCancellation);
      if (identical(
        steganographyActivePublicShareCancellation,
        uploadCancellation,
      )) {
        steganographyActivePublicShareCancellation = null;
      }
    }
  }

  Future<ToolboxPublicShareResult> _scheduleSteganographyPublicShare({
    required _SteganographyPublicShareSource source,
    required int operationEpoch,
    required ToolboxPublicShareProviderId provider,
    required ToolboxSecurityWorkCancellationToken admissionCancellation,
    required ToolboxPublicShareCancellationToken uploadCancellation,
  }) {
    final workSpec = buildStegoPublicShareWorkSpec(
      operationId: nextStegoAdmissionOperationId('public-share'),
      bytes: source.sizeBytes,
      residentCopyBytes: source.isFileBacked ? 0 : source.sizeBytes,
    );
    setState(() {
      steganographyStegoUploading = true;
      steganographyPublicShareResult = null;
      steganographyError = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.public_share.uploading',
      );
    });
    return steganographyAdmissionController.schedule<ToolboxPublicShareResult>(
      spec: workSpec,
      cancellationToken: admissionCancellation,
      body: () => _runPublicShareWorker(
        source: source,
        operationEpoch: operationEpoch,
        admissionCancellation: admissionCancellation,
        uploadCancellation: uploadCancellation,
        provider: provider,
      ),
    );
  }

  void _handleSteganographyShareFailure(Object error, int operationEpoch) {
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      steganographyStegoUploading = false;
      steganographyError = cryptoToolText(
        context,
        'toolbox.crypto.public_share.failed',
        params: <String, Object?>{
          'error': publicShareFriendlyErrorText(context, error),
        },
      );
      steganographyStatusMessage = null;
    });
  }

  Future<bool?> _confirmPublicUpload(ToolboxPublicShareProviderInfo provider) {
    return showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.public_share.warning_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.public_share.warning_body',
            params: <String, Object?>{'provider': provider.host},
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(dialogContext, 'toolbox.crypto.action.cancel'),
            ),
          ),
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.public_share.warning_confirm',
              ),
            ),
          ),
        ],
      ),
    );
  }

  @override
  Future<void> steganographyCopyStegoUploadLink() async {
    final operationEpoch = steganographyOperationEpoch.capture();
    final result = steganographyPublicShareResult;
    if (result == null) {
      return;
    }
    final copied = await steganographyClipboardClearer.copyWithConsent(
      context: context,
      text: result.url.toString(),
      contentClass: ToolboxClipboardContentClass.bearerLink,
      isCurrent: () => steganographyIsOperationCurrent(operationEpoch),
    );
    if (!copied) {
      return;
    }
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      steganographyError = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.share_link_copied',
      );
    });
  }

  @override
  Future<void> steganographyOpenStegoUploadLink() async {
    final operationEpoch = steganographyOperationEpoch.capture();
    final result = steganographyPublicShareResult;
    if (result == null) {
      return;
    }
    final ok = await runPurposeBoundExternalNavigation(
      coordinator: steganographyExternalNavigationCoordinator,
      purpose: 'open-share-link',
      launch: () => launchUrl(result.url, mode: LaunchMode.externalApplication),
    );
    if (!ok && steganographyIsOperationCurrent(operationEpoch)) {
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'toolbox.crypto.content_media.share_open_failed',
        );
        steganographyStatusMessage = null;
      });
    }
  }

  Future<_SteganographyPublicShareSource> _resolvePublicShareSource({
    required bool fileMode,
  }) async {
    if (fileMode) {
      final memoryEmbed = steganographyFileEmbedResult;
      final pathEmbed = steganographyFilePathEmbedResult;
      final extension =
          (memoryEmbed?.outputExtension ?? pathEmbed?.outputExtension)
              ?.trim()
              .toLowerCase();
      final expectedOutputBytes =
          memoryEmbed?.outputBytes ?? pathEmbed?.outputBytes;
      if (extension == null ||
          extension.isEmpty ||
          expectedOutputBytes == null) {
        throw const _ShareSourceError('toolbox.crypto.public_share.no_output');
      }
      final fileName = _replaceOutputExtension(
        steganographyStegoFileOutputName(),
        extension,
      );
      final bytes = steganographyFileOutputBytes;
      if (bytes != null) {
        return _SteganographyPublicShareSource(
          fileMode: true,
          fileName: fileName,
          extension: extension,
          mediaType: _steganographyMediaType(extension),
          sizeBytes: bytes.length,
          bytes: bytes,
        );
      }
      final outputPath = steganographyFileOutputPath;
      if (outputPath == null || outputPath.trim().isEmpty || kIsWeb) {
        throw const _ShareSourceError('toolbox.crypto.public_share.no_output');
      }
      final type = await FileSystemEntity.type(outputPath, followLinks: false);
      if (type != FileSystemEntityType.file) {
        throw const _ShareSourceError(
          'toolbox.crypto.public_share.file_unavailable',
        );
      }
      final sizeBytes = await File(outputPath).length();
      if (sizeBytes <= 0 || sizeBytes != expectedOutputBytes) {
        throw const _ShareSourceError(
          'toolbox.crypto.public_share.file_changed',
        );
      }
      return _SteganographyPublicShareSource(
        fileMode: true,
        fileName: fileName,
        extension: extension,
        mediaType: _steganographyMediaType(extension),
        sizeBytes: sizeBytes,
        path: outputPath,
      );
    }
    final embed = steganographyEmbedResult;
    final bytes = steganographyOutputBytes;
    final extension = embed?.outputExtension.trim().toLowerCase();
    if (embed == null ||
        bytes == null ||
        extension == null ||
        extension.isEmpty) {
      throw const _ShareSourceError('toolbox.crypto.public_share.no_output');
    }
    return _SteganographyPublicShareSource(
      fileMode: false,
      fileName: _replaceOutputExtension(
        steganographyStegoTextOutputName(),
        extension,
      ),
      extension: extension,
      mediaType: _steganographyMediaType(extension),
      sizeBytes: bytes.length,
      bytes: bytes,
    );
  }

  bool _isPublicShareSourceCurrent(_SteganographyPublicShareSource source) {
    if (source.fileMode) {
      if (source.path != null) {
        return steganographyFileOutputPath == source.path &&
            (steganographyFileEmbedResult?.outputBytes ??
                    steganographyFilePathEmbedResult?.outputBytes) ==
                source.sizeBytes;
      }
      return identical(steganographyFileOutputBytes, source.bytes);
    }
    return identical(steganographyOutputBytes, source.bytes);
  }

  Future<ToolboxPublicShareResult> _runPublicShareWorker({
    required _SteganographyPublicShareSource source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken admissionCancellation,
    required ToolboxPublicShareCancellationToken uploadCancellation,
    required ToolboxPublicShareProviderId provider,
  }) async {
    Uint8List? uploadBytes;
    try {
      _ensurePublicShareCurrent(source, operationEpoch, admissionCancellation);
      final sourcePath = source.path;
      final payload = sourcePath == null
          ? ToolboxPublicSharePayload.bytes(
              bytes: uploadBytes = Uint8List.fromList(source.bytes!),
              fileName: source.fileName,
              sizeBytes: source.sizeBytes,
              mediaType: source.mediaType,
            )
          : ToolboxPublicSharePayload.stream(
              stream: () => File(sourcePath).openRead(),
              fileName: source.fileName,
              sizeBytes: source.sizeBytes,
              mediaType: source.mediaType,
            );
      _ensurePublicShareCurrent(source, operationEpoch, admissionCancellation);
      final result = await ToolboxPublicShareService.upload(
        provider: provider,
        payload: payload,
        cancellationToken: uploadCancellation,
      );
      _ensurePublicShareCurrent(source, operationEpoch, admissionCancellation);
      uploadCancellation.throwIfCancelled();
      return result;
    } finally {
      steganographyWipeStegoBuffer(uploadBytes);
    }
  }

  void _ensurePublicShareCurrent(
    _SteganographyPublicShareSource source,
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    if (cancellation.isCancelled ||
        !steganographyIsOperationCurrent(operationEpoch) ||
        !_isPublicShareSourceCurrent(source)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  void _setSteganographyShareError(String key) {
    if (!mounted) return;
    setState(() {
      steganographyError = cryptoToolText(context, key);
      steganographyStatusMessage = null;
      steganographyStegoUploading = false;
    });
  }

  String _replaceOutputExtension(String fileName, String extension) {
    final normalizedExtension = extension.trim().toLowerCase();
    final lastSeparator = fileName.lastIndexOf('.');
    final base = lastSeparator > 0
        ? fileName.substring(0, lastSeparator)
        : fileName;
    return '$base.$normalizedExtension';
  }

  String _steganographyMediaType(String extension) {
    return switch (extension) {
      'png' => 'image/png',
      'jpg' || 'jpeg' => 'image/jpeg',
      'wav' => 'audio/wav',
      'mp4' => 'video/mp4',
      'webm' => 'video/webm',
      _ => 'application/octet-stream',
    };
  }
}

final class _ShareSourceError implements Exception {
  const _ShareSourceError(this.key);
  final String key;
}
