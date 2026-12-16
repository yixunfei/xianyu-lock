import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

final class _ContentMediaIngressResources {
  ToolboxSecurityWorkCancellationToken? cancellation;
  ContentMediaIoAbortHandle? ioAbort;
}

mixin ContentMediaPageIngress<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<({CryptoPickedFile file, int operationEpoch})?>
  contentMediaPickContentMediaFile({
    required bool encodedMedia,
    required int maxBytes,
  }) async {
    final resources = _ContentMediaIngressResources();
    try {
      final product =
          await runPurposeBoundCryptoOpenPicker<
            ContentMediaPickerMaterialization
          >(
            interactionCoordinator: contentMediaPickerCoordinator,
            purpose: encodedMedia
                ? 'content-media-encoded-source'
                : 'content-media-plain-source',
            picker: () => _pickContentMediaFiles(encodedMedia),
            pickerTimeout: widget.pickerTimeoutForTesting,
            adoptionTimeout: widget.pickerAdoptionTimeoutForTesting,
            disposeMaterialized: (value) => value.dispose(),
            materialize: (files, providerReadBudget) =>
                _materializeContentMediaFile(
                  files: files,
                  providerReadBudget: providerReadBudget,
                  encodedMedia: encodedMedia,
                  maxBytes: maxBytes,
                  resources: resources,
                ),
          );
      if (product == null) {
        return null;
      }
      if (!contentMediaIsOperationCurrent(product.operationEpoch)) {
        product.dispose();
        return null;
      }
      final materialized = product.result;
      final adoptionEpoch = contentMediaOperationEpoch.begin();
      return (
        file: CryptoPickedFile(
          name: materialized.name,
          bytes: materialized.bytes,
          path: materialized.path,
          extension: materialized.extension,
        ),
        operationEpoch: adoptionEpoch,
      );
    } finally {
      if (identical(
        contentMediaActiveContentAdmissionCancellation,
        resources.cancellation,
      )) {
        contentMediaActiveContentAdmissionCancellation = null;
      }
      if (identical(contentMediaActiveContentIoAbort, resources.ioAbort)) {
        contentMediaActiveContentIoAbort = null;
      }
    }
  }

  Future<List<PlatformFile>?> _pickContentMediaFiles(bool encodedMedia) async {
    final testingPicker = widget.filePickerForTesting;
    if (testingPicker != null) {
      return testingPicker(encodedMedia);
    }
    final picked = await FilePicker.pickFiles(
      lockParentWindow: true,
      allowMultiple: false,
      type: encodedMedia ? FileType.custom : FileType.any,
      allowedExtensions: encodedMedia
          ? const <String>['png', 'wav', 'wave']
          : null,
      withData: false,
      withReadStream: true,
    );
    return picked?.files;
  }

  Future<ContentMediaPickerMaterialization?> _materializeContentMediaFile({
    required List<PlatformFile> files,
    required CryptoProviderReadBudget providerReadBudget,
    required bool encodedMedia,
    required int maxBytes,
    required _ContentMediaIngressResources resources,
  }) async {
    if (files.isEmpty) {
      return null;
    }
    if (files.length != 1) {
      throw const ToolboxCryptoException(
        'File picker returned an invalid selection count.',
      );
    }
    providerReadBudget.throwIfCancelled();
    final materializationEpoch = contentMediaOperationEpoch.begin();
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final abortHandle = ContentMediaIoAbortHandle();
    resources
      ..cancellation = cancellation
      ..ioAbort = abortHandle;
    contentMediaCancelActiveContentAdmission();
    contentMediaActiveContentAdmissionCancellation = cancellation;
    contentMediaActiveContentIoAbort = abortHandle;
    final pickerCancelled = providerReadBudget.whenCancelled;
    if (pickerCancelled != null) {
      unawaited(
        pickerCancelled.then((_) {
          cancellation.cancel();
          abortHandle.cancel();
        }),
      );
    }
    final materialized = await contentMediaAdmissionController
        .schedule<ContentMediaPlatformReadResult>(
          spec: buildContentMediaIngressWorkSpec(
            operationId: nextContentMediaAdmissionOperationId(
              encodedMedia ? 'pick-media' : 'pick-plain',
            ),
            maximumBytes: maxBytes,
          ),
          cancellationToken: cancellation,
          body: () => _readSelectedContentMediaFile(
            selected: files.single,
            providerReadBudget: providerReadBudget,
            encodedMedia: encodedMedia,
            maxBytes: maxBytes,
            operationEpoch: materializationEpoch,
            cancellation: cancellation,
            abortHandle: abortHandle,
          ),
          disposeCancelledResult: (result) {
            wipeSensitiveBytes(result.bytes);
          },
        );
    providerReadBudget.throwIfCancelled();
    if (!contentMediaIsOperationCurrent(materializationEpoch)) {
      wipeSensitiveBytes(materialized.bytes);
      throw const ToolboxSecurityWorkCancelledException();
    }
    return ContentMediaPickerMaterialization(
      result: materialized,
      operationEpoch: materializationEpoch,
    );
  }

  Future<ContentMediaPlatformReadResult> _readSelectedContentMediaFile({
    required PlatformFile selected,
    required CryptoProviderReadBudget providerReadBudget,
    required bool encodedMedia,
    required int maxBytes,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required ContentMediaIoAbortHandle abortHandle,
  }) async {
    providerReadBudget.throwIfCancelled();
    contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
    final result = await readContentMediaPlatformFile(
      selected,
      maxBytes: maxBytes,
      abortHandle: abortHandle,
    );
    try {
      providerReadBudget.throwIfCancelled();
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      if (encodedMedia) {
        ToolboxContentMediaCodecService.estimateDecodeExtraction(
          mediaBytes: result.bytes,
          extension: result.extension,
        );
      }
      return result;
    } catch (_) {
      wipeSensitiveBytes(result.bytes);
      rethrow;
    }
  }

  @override
  Future<void> contentMediaLoadNetworkImage() async {
    final operationEpoch = contentMediaOperationEpoch.begin();
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    ContentMediaIoAbortHandle? ioAbort;
    final Uri uri;
    try {
      uri = _parseContentMediaNetworkUri();
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.content_media.network_image_failed',
        error,
        operationEpoch: operationEpoch,
      );
      return;
    }
    try {
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
        contentMediaShareResult = null;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.content_media.network_image_loading',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final abortHandle = ContentMediaIoAbortHandle();
      admissionCancellation = cancellation;
      ioAbort = abortHandle;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      contentMediaActiveContentIoAbort = abortHandle;
      final bytes = await contentMediaAdmissionController.schedule<Uint8List>(
        spec: buildContentMediaIngressWorkSpec(
          operationId: nextContentMediaAdmissionOperationId('network'),
          maximumBytes: ToolboxContentMediaCodecService.maxNetworkImageBytes,
        ),
        cancellationToken: cancellation,
        body: () async {
          contentMediaEnsureContentAdmissionCurrent(
            operationEpoch,
            cancellation,
          );
          final downloaded = await downloadContentMediaPng(uri, abortHandle);
          try {
            contentMediaEnsureContentAdmissionCurrent(
              operationEpoch,
              cancellation,
            );
            return downloaded;
          } catch (_) {
            wipeSensitiveBytes(downloaded);
            rethrow;
          }
        },
        disposeCancelledResult: wipeSensitiveBytes,
      );
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        contentMediaWipeBytes(bytes);
        return;
      }
      _adoptContentMediaNetworkImage(uri, bytes);
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.content_media.network_image_failed',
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
      if (identical(contentMediaActiveContentIoAbort, ioAbort)) {
        contentMediaActiveContentIoAbort = null;
      }
    }
  }

  Uri _parseContentMediaNetworkUri() {
    final boundedUrl = validateContentMediaNetworkUrlResource(
      contentMediaMediaUrlController.text,
    );
    return ToolboxContentMediaCodecService.normalizeNetworkImageUri(boundedUrl);
  }

  void _adoptContentMediaNetworkImage(Uri uri, Uint8List bytes) {
    final picked = CryptoPickedFile(
      name: ToolboxContentMediaCodecService.networkImageFileName(uri),
      bytes: bytes,
      extension: 'png',
    );
    setState(() {
      contentMediaWipeBytes(contentMediaMediaFile?.bytes);
      contentMediaMediaFile = picked;
      contentMediaClearResultOnly();
      contentMediaError = null;
      contentMediaBusy = false;
      contentMediaFailedAttempts = 0;
      contentMediaSuccessfulDecrypts = 0;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.content_media.network_image_loaded',
        params: <String, Object?>{
          'name': picked.name,
          'size': formatCryptoBytes(picked.bytes.length),
        },
      );
    });
  }
}
