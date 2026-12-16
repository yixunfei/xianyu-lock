import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';
import 'content_media_output_export.dart';

mixin ContentMediaPageSourceManagement<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  void contentMediaResetContentMediaSourceInteraction() {
    contentMediaPickerCoordinator.reset();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
  }

  @override
  void contentMediaClearPlainFile() {
    contentMediaPickerCoordinator.reset();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    setState(() {
      contentMediaWipeBytes(contentMediaSourceFile?.bytes);
      contentMediaSourceFile = null;
      contentMediaShareResult = null;
      contentMediaClearResultOnly();
      contentMediaError = null;
      contentMediaStatusMessage = null;
      contentMediaFailedAttempts = 0;
      contentMediaSuccessfulDecrypts = 0;
    });
  }

  @override
  void contentMediaClearEncodedMedia() {
    contentMediaPickerCoordinator.reset();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    setState(() {
      contentMediaStopAudioPreviewSilently();
      contentMediaWipeBytes(contentMediaMediaFile?.bytes);
      contentMediaMediaFile = null;
      contentMediaMediaUrlController.clear();
      contentMediaShareResult = null;
      contentMediaClearResultOnly();
      contentMediaError = null;
      contentMediaStatusMessage = null;
      contentMediaFailedAttempts = 0;
      contentMediaSuccessfulDecrypts = 0;
    });
  }

  @override
  void contentMediaClearKeyFiles() {
    contentMediaPickerCoordinator.reset();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    setState(() {
      contentMediaWipeCombinedKeyFile();
      contentMediaCombinedKeyFile = null;
      contentMediaError = null;
      contentMediaStatusMessage = null;
    });
  }

  @override
  void contentMediaClearAll() {
    contentMediaPickerCoordinator.reset();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    contentMediaCredentialInput.clear();
    contentMediaRecipientKeyCredentialInput.clear();
    contentMediaSigningKeyCredentialInput.clear();
    setState(() {
      contentMediaTextController.clear();
      contentMediaWipeBytes(contentMediaSourceFile?.bytes);
      contentMediaWipeBytes(contentMediaMediaFile?.bytes);
      contentMediaSourceFile = null;
      contentMediaMediaFile = null;
      contentMediaMediaUrlController.clear();
      contentMediaWipeCombinedKeyFile();
      contentMediaCombinedKeyFile = null;
      contentMediaCredentialMode = ContentMediaCredentialMode.passphrase;
      contentMediaRecipientKey = null;
      contentMediaSigningKey = null;
      contentMediaVerificationKey = null;
      contentMediaSignatureMode = ToolboxCryptoSignatureMode.none;
      contentMediaManagedKeyRevision += 1;
      contentMediaShareResult = null;
      contentMediaClearResultOnly();
      contentMediaError = null;
      contentMediaStatusMessage = null;
      contentMediaFailedAttempts = 0;
      contentMediaSuccessfulDecrypts = 0;
    });
  }

  @override
  Future<void> contentMediaTriggerThresholdClear(String messageKey) async {
    contentMediaPickerCoordinator.reset();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    contentMediaCredentialInput.clear();
    contentMediaRecipientKeyCredentialInput.clear();
    contentMediaSigningKeyCredentialInput.clear();
    if (!mounted) {
      return;
    }
    setState(() {
      contentMediaWipeAndClearSensitiveState();
      contentMediaBusy = false;
      contentMediaUploading = false;
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(context, messageKey);
    });
  }

  @override
  void contentMediaWipeAndClearSensitiveState() {
    contentMediaClipboardClearer.invalidatePendingFlows();
    contentMediaStopAudioPreviewSilently();
    final detachedBuffers = contentMediaDetachAllSensitiveBufferReferences();
    clearContentMediaDetachedBuffers(detachedBuffers);
  }

  @override
  List<Uint8List?> contentMediaDetachAllSensitiveBufferReferences() {
    final detachedBuffers = <Uint8List?>[
      contentMediaSourceFile?.bytes,
      contentMediaMediaFile?.bytes,
      contentMediaCombinedKeyFile?.bytes,
      ...contentMediaDetachResultBufferReferences(),
    ];
    contentMediaSourceFile = null;
    contentMediaMediaFile = null;
    contentMediaCombinedKeyFile = null;
    contentMediaTextController.clear();
    contentMediaMediaUrlController.clear();
    contentMediaCredentialMode = ContentMediaCredentialMode.passphrase;
    contentMediaRecipientKey = null;
    contentMediaSigningKey = null;
    contentMediaVerificationKey = null;
    contentMediaSignatureMode = ToolboxCryptoSignatureMode.none;
    contentMediaManagedKeyRevision += 1;
    contentMediaFailedAttempts = 0;
    contentMediaSuccessfulDecrypts = 0;
    return detachedBuffers;
  }

  @override
  Future<void> contentMediaShowGenerateKeyFileDialog() async {
    await showDialog<void>(
      context: context,
      builder: (dialogContext) {
        return AlertDialog(
          title: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.content_media.key_generate_title',
            ),
          ),
          content: TextField(
            key: const ValueKey<String>('content_media_key_length_field'),
            controller: contentMediaKeyFileLengthController,
            keyboardType: TextInputType.number,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                dialogContext,
                'toolbox.crypto.keyfile.length_label',
              ),
              helperText: cryptoToolText(
                dialogContext,
                'toolbox.crypto.keyfile.length_helper',
              ),
              border: const OutlineInputBorder(),
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(cryptoToolText(dialogContext, 'cancel')),
            ),
            FilledButton.icon(
              onPressed: () async {
                Navigator.of(dialogContext).pop();
                await contentMediaGenerateKeyFileForCurrentSelection();
              },
              icon: const Icon(Icons.casino_rounded),
              label: Text(
                cryptoToolText(
                  dialogContext,
                  'toolbox.crypto.keyfile.generate_random',
                ),
              ),
            ),
          ],
        );
      },
    );
  }

  @override
  Future<void> contentMediaGenerateKeyFileForCurrentSelection() async {
    final length = await _authorizeContentMediaKeyFileGeneration();
    if (length == null) {
      return;
    }
    final operationEpoch = contentMediaOperationEpoch.begin();
    ToolboxCryptoCombinedKeyFileResult? pendingCombined;
    ToolboxSecurityWorkCancellationToken? combineCancellation;
    try {
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.keyfile.generating',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      combineCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      pendingCombined = await contentMediaAdmissionController
          .schedule<ToolboxCryptoCombinedKeyFileResult>(
            spec: buildKeyFileGenerationWorkSpec(
              operationId: nextContentMediaAdmissionOperationId(
                'keyfile-generate-combine',
              ),
              length: length,
            ),
            cancellationToken: cancellation,
            body: () => _generateAndCombineContentMediaKeyFile(
              length: length,
              operationEpoch: operationEpoch,
              cancellation: cancellation,
            ),
            disposeCancelledResult: (cancelled) {
              wipeCryptoBytes(cancelled.bytes);
            },
          );
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        return;
      }
      final combined = pendingCombined;
      _adoptGeneratedContentMediaKeyFile(combined);
      pendingCombined = null;
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      contentMediaSetError(
        'toolbox.crypto.keyfile.generate_failed',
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
      wipeCryptoBytes(pendingCombined?.bytes);
    }
  }

  Future<int?> _authorizeContentMediaKeyFileGeneration() async {
    final int length;
    try {
      length = parseContentMediaAsciiDecimal(
        contentMediaKeyFileLengthController.text,
        minimum: 32,
        maximum: ToolboxCryptoService.maxKeyFileBytes,
        errorMessage: 'Content media key file length is invalid.',
      );
    } on ToolboxContentMediaException {
      contentMediaSetPlainError(
        'toolbox.crypto.content_media.key_length_invalid',
      );
      return null;
    }
    if (!mounted) {
      return null;
    }
    final riskEpoch = contentMediaOperationEpoch.capture();
    if (!await confirmKeyFileLengthRisk(context, length) ||
        !mounted ||
        !contentMediaOperationEpoch.accepts(riskEpoch)) {
      return null;
    }
    return length;
  }

  Future<ToolboxCryptoCombinedKeyFileResult>
  _generateAndCombineContentMediaKeyFile({
    required int length,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) async {
    ToolboxCryptoKeyFileResult? generated;
    ToolboxCryptoCombinedKeyFileResult? completed;
    var handedOff = false;
    List<ToolboxCryptoKeyFileInput> entries =
        const <ToolboxCryptoKeyFileInput>[];
    try {
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      final timestamp = DateTime.now().millisecondsSinceEpoch;
      generated = contentMediaCryptoService.generateKeyFile(
        length: length,
        fileName: 'cipher_vault_content_media_key_$timestamp.bin',
      );
      entries = <ToolboxCryptoKeyFileInput>[
        ToolboxCryptoKeyFileInput(
          name: generated.fileName,
          bytes: generated.bytes,
        ),
      ];
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      final combined = await compute(
        runCryptoKeyFileCombine,
        List<ToolboxCryptoKeyFileInput>.of(entries),
      );
      completed = combined;
      contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
      handedOff = true;
      return combined;
    } finally {
      wipeCryptoBytes(generated?.bytes);
      wipeCryptoKeyFileInputs(entries);
      if (!handedOff) {
        wipeCryptoBytes(completed?.bytes);
      }
    }
  }

  void _adoptGeneratedContentMediaKeyFile(
    ToolboxCryptoCombinedKeyFileResult combined,
  ) {
    setState(() {
      contentMediaBusy = false;
      contentMediaWipeCombinedKeyFile();
      contentMediaCombinedKeyFile = combined;
      contentMediaError = null;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.key_file_generated',
        params: <String, Object?>{'size': formatCryptoBytes(combined.length)},
      );
    });
  }

  @override
  Future<void> contentMediaExportCurrentKeyFile() async {
    final keyFile = contentMediaCombinedKeyFile;
    if (keyFile == null) {
      return;
    }
    final operationEpoch = contentMediaOperationEpoch.begin();
    final saveOperationEpoch = contentMediaBeginContentSaveOperation();
    final canOpenPicker = contentMediaPickerCoordinator
        .capturePendingAdmission();
    contentMediaExternalSaveInteraction =
        cryptoPickerSubmitsBytesDuringSelection;
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      final result = await scheduleContentMediaExport(
        controller: contentMediaAdmissionController,
        operationId: nextContentMediaAdmissionOperationId('keyfile-export'),
        sourceBytes: keyFile.bytes,
        cancellationToken: cancellation,
        ensureCurrent: () {
          contentMediaEnsureContentAdmissionCurrent(
            operationEpoch,
            cancellation,
          );
          if (!canOpenPicker() ||
              !identical(contentMediaCombinedKeyFile, keyFile)) {
            throw const ToolboxSecurityWorkCancelledException();
          }
        },
        exportOperation: (exportBytes) => writeContentMediaExportBytes(
          bytes: exportBytes,
          dialogTitle: cryptoToolText(
            context,
            'toolbox.crypto.keyfile.save_dialog',
          ),
          fileName: keyFile.fileName,
          extension: contentMediaExtensionForFileName(keyFile.fileName),
          fallbackSegments: const <String>[
            'cipher_vault',
            'content_media',
            'key_files',
          ],
          cancellationToken: cancellation,
          interactionCoordinator: contentMediaPickerCoordinator,
          purpose: 'content-media-key-file-export',
          isCurrent: () =>
              contentMediaIsContentSaveOperationCurrent(saveOperationEpoch),
        ),
      );
      if (result.cancelledByUser) {
        if (contentMediaIsOperationCurrent(operationEpoch)) {
          setState(() => contentMediaBusy = false);
        }
        return;
      }
      if (result.indeterminate) {
        contentMediaRecordContentSaveIndeterminate();
        return;
      }
      if (!contentMediaIsContentSaveOperationCurrent(saveOperationEpoch)) {
        return;
      }
      _presentContentMediaKeyFileExportSuccess(result.savedPath);
    } on ToolboxSecurityWorkCancelledException {
      if (contentMediaIsContentSaveOperationCurrent(saveOperationEpoch)) {
        setState(() => contentMediaBusy = false);
      }
    } catch (error) {
      if (contentMediaIsContentSaveOperationCurrent(saveOperationEpoch)) {
        contentMediaSetError('toolbox.crypto.keyfile.export_failed', error);
      }
    } finally {
      contentMediaExternalSaveInteraction = false;
      if (identical(
        contentMediaActiveContentAdmissionCancellation,
        admissionCancellation,
      )) {
        contentMediaActiveContentAdmissionCancellation = null;
      }
    }
  }

  void _presentContentMediaKeyFileExportSuccess(String? savedPath) {
    final displaySavedPath = contentMediaDisplayedSavePath(savedPath);
    setState(() {
      contentMediaError = null;
      contentMediaBusy = false;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.keyfile.export_success',
        params: <String, Object?>{
          'path':
              displaySavedPath ??
              cryptoToolText(context, 'toolbox.crypto.common.browser_download'),
        },
      );
    });
  }
}
