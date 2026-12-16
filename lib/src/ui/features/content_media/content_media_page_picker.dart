import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPagePicker<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<void> contentMediaPickPlainFile() async {
    int? operationEpoch;
    CryptoPickedFile? pending;
    try {
      final selected = await contentMediaPickContentMediaFile(
        encodedMedia: false,
        maxBytes: ToolboxContentMediaCodecService.maxMediaEnvelopeBytes,
      );
      if (selected == null) {
        return;
      }
      pending = selected.file;
      operationEpoch = selected.operationEpoch;
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        contentMediaWipeBytes(pending.bytes);
        return;
      }
      final picked = pending;
      setState(() {
        contentMediaWipeBytes(contentMediaSourceFile?.bytes);
        contentMediaSourceFile = picked;
        contentMediaClearResultOnly();
        contentMediaError = null;
        contentMediaFailedAttempts = 0;
        contentMediaSuccessfulDecrypts = 0;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.source_ready',
          params: <String, Object?>{'name': picked.name},
        );
      });
      pending = null;
    } on ToolboxSecurityWorkCancelledException {
      contentMediaWipeBytes(pending?.bytes);
      return;
    } catch (error) {
      contentMediaWipeBytes(pending?.bytes);
      if (!await contentMediaOperationEpoch.waitUntilActive() || !mounted) {
        return;
      }
      operationEpoch ??= contentMediaOperationEpoch.begin();
      contentMediaSetError(
        'toolbox.crypto.file.pick_failed',
        error,
        operationEpoch: operationEpoch,
      );
    }
  }

  @override
  Future<void> contentMediaPickEncodedMedia() async {
    int? operationEpoch;
    CryptoPickedFile? pending;
    try {
      final selected = await contentMediaPickContentMediaFile(
        encodedMedia: true,
        maxBytes: ToolboxContentMediaCodecService.maxEncodedMediaBytes,
      );
      if (selected == null) {
        return;
      }
      pending = selected.file;
      operationEpoch = selected.operationEpoch;
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        contentMediaWipeBytes(pending.bytes);
        return;
      }
      final picked = pending;
      setState(() {
        contentMediaWipeBytes(contentMediaMediaFile?.bytes);
        contentMediaMediaFile = picked;
        contentMediaMediaUrlController.clear();
        contentMediaClearResultOnly();
        contentMediaError = null;
        contentMediaFailedAttempts = 0;
        contentMediaSuccessfulDecrypts = 0;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.source_ready',
          params: <String, Object?>{'name': picked.name},
        );
      });
      pending = null;
    } on ToolboxSecurityWorkCancelledException {
      contentMediaWipeBytes(pending?.bytes);
      return;
    } catch (error) {
      contentMediaWipeBytes(pending?.bytes);
      if (!await contentMediaOperationEpoch.waitUntilActive() || !mounted) {
        return;
      }
      operationEpoch ??= contentMediaOperationEpoch.begin();
      contentMediaSetError(
        'toolbox.crypto.file.pick_failed',
        error,
        operationEpoch: operationEpoch,
      );
    }
  }

  @override
  Future<void> contentMediaPickKeyFiles() async {
    List<ToolboxCryptoKeyFileInput> entries =
        const <ToolboxCryptoKeyFileInput>[];
    ToolboxSecurityWorkCancellationToken? combineCancellation;
    int? operationEpoch;
    try {
      final interaction = contentMediaPickerCoordinator.begin(
        purpose: 'content-media-key-files',
      );
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.text.key_files_loading',
        );
      });
      entries = await pickCryptoKeyFileInputs(
        interactionCoordinator: contentMediaPickerCoordinator,
        interaction: interaction,
      );
      if (!mounted) {
        wipeCryptoKeyFileInputs(entries);
        return;
      }
      operationEpoch = contentMediaOperationEpoch.begin();
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        wipeCryptoKeyFileInputs(entries);
        return;
      }
      if (entries.isEmpty) {
        setState(() => contentMediaBusy = false);
        return;
      }
      final cancellation = ToolboxSecurityWorkCancellationToken();
      combineCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      final combined = await contentMediaAdmissionController
          .schedule<ToolboxCryptoCombinedKeyFileResult>(
            spec: buildCryptoKeyFileCombineWorkSpec(
              operationId: nextContentMediaAdmissionOperationId(
                'keyfile-combine',
              ),
              entries: entries,
            ),
            cancellationToken: cancellation,
            body: () {
              contentMediaEnsureContentAdmissionCurrent(
                operationEpoch!,
                cancellation,
              );
              return compute(
                runCryptoKeyFileCombine,
                List<ToolboxCryptoKeyFileInput>.of(entries),
              );
            },
            disposeCancelledResult: (cancelled) {
              wipeCryptoBytes(cancelled.bytes);
            },
          );
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        wipeCryptoBytes(combined.bytes);
        return;
      }
      _adoptCombinedContentMediaKeyFiles(combined);
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (!mounted) {
        return;
      }
      contentMediaSetError(
        'toolbox.crypto.file.key_files_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(
        contentMediaActiveContentAdmissionCancellation,
        combineCancellation,
      )) {
        contentMediaActiveContentAdmissionCancellation = null;
      }
      wipeCryptoKeyFileInputs(entries);
    }
  }

  void _adoptCombinedContentMediaKeyFiles(
    ToolboxCryptoCombinedKeyFileResult combined,
  ) {
    setState(() {
      contentMediaWipeCombinedKeyFile();
      contentMediaCombinedKeyFile = combined;
      contentMediaBusy = false;
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.key_files_ready',
        params: <String, Object?>{'count': combined.entries.length},
      );
    });
  }
}
