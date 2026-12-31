import '../../shared/crypto_picker/document_source_access.dart';
import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_output_export.dart';
import 'file_crypto_security_work.dart';
import 'file_crypto_source_io.dart';

mixin FileCryptoPagePickerIo<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<void> fileCryptoPickSource() async {
    final startingEpoch = fileCryptoOperationEpoch.capture();
    try {
      final picked = await pickWithDocumentAccessRetry(
        context,
        coordinator: fileCryptoPickerCoordinator,
        isCurrent: () => fileCryptoIsOperationCurrent(startingEpoch),
        pick: _pickFileCryptoSource,
      );
      if (picked == null) return;
      if (!fileCryptoIsOperationCurrent(startingEpoch)) {
        await picked.dispose();
        return;
      }
      fileCryptoOperationEpoch.begin();
      if (fileCryptoSourceOwnsTemporaryPath) {
        unawaited(deleteFileCryptoTemporaryOutput(fileCryptoSourcePath));
      }
      setState(() {
        fileCryptoWipeBytes(fileCryptoSourceBytes);
        fileCryptoSourceName = picked.name;
        fileCryptoSourcePath = picked.path;
        fileCryptoSourceOwnsTemporaryPath = picked.ownedTemporaryPath;
        fileCryptoSourceLength = picked.length;
        fileCryptoSourceBytes = picked.bytes;
        fileCryptoClearOutputOnly();
        fileCryptoError = null;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.source_ready',
          params: <String, Object?>{'name': picked.name},
        );
      });
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (fileCryptoIsOperationCurrent(startingEpoch)) {
        fileCryptoSetError('toolbox.crypto.file.pick_failed', error);
      }
    }
  }

  Future<FileCryptoPickedSource?> _pickFileCryptoSource() async {
    late final ToolboxPickerInteraction interaction;
    try {
      interaction = fileCryptoPickerCoordinator.begin(
        purpose: 'file-crypto-source',
      );
    } on StateError {
      return null;
    }
    try {
      final descriptor = await pickFileCryptoSourceDescriptor(
        maxBytes: fileCryptoIsEncrypt
            ? ToolboxCryptoService.maxPlainBytes
            : ToolboxCryptoService.maxEnvelopeBytes,
        allowedExtensions: fileCryptoIsEncrypt ? null : const <String>['vsc'],
        interactionCoordinator: fileCryptoPickerCoordinator,
        interaction: interaction,
        sourcePickerForTesting: widget.sourcePicker,
        pickerTimeout: widget.sourcePickerTimeout,
        adoptionTimeout: widget.sourceAdoptionTimeout,
      );
      if (descriptor == null) return null;
      final picked = descriptor.requiresAdmittedRead
          ? await fileCryptoReadAdmittedWebSource(descriptor, interaction)
          : descriptor.toPickedSource();
      if (!fileCryptoPickerCoordinator.isCurrentMaterialization(interaction) ||
          !fileCryptoPickerCoordinator.complete(interaction)) {
        await picked.dispose();
        await descriptor.dispose();
        return null;
      }
      return picked;
    } finally {
      fileCryptoPickerCoordinator.cancel(interaction);
    }
  }

  @override
  Future<FileCryptoPickedSource> fileCryptoReadAdmittedWebSource(
    FileCryptoSourceDescriptor descriptor,
    ToolboxPickerInteraction interaction,
  ) async {
    fileCryptoCancelActiveFileAdmission();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    fileCryptoActiveFileAdmissionCancellation = cancellationToken;
    FileCryptoWebSourceReader? registeredReader;
    unawaited(
      interaction.whenCancelled.then((_) {
        cancellationToken.cancel();
        registeredReader?.requestCancellation();
      }),
    );
    try {
      return await readAdmittedFileCryptoWebSource(
        controller: fileCryptoAdmissionController,
        descriptor: descriptor,
        encrypting: fileCryptoIsEncrypt,
        selectedEncryptStrength: fileCryptoStrength,
        residentOutputBytes: fileCryptoOutputBytes?.length ?? 0,
        keyFileBytes: fileCryptoCombinedKeyFile?.bytes.length ?? 0,
        cancellationToken: cancellationToken,
        hooks: widget.admissionHooksForTesting,
        onReaderChanged: (reader) {
          if (reader != null) {
            registeredReader = reader;
            fileCryptoActiveWebSourceReader = reader;
          } else if (identical(
            fileCryptoActiveWebSourceReader,
            registeredReader,
          )) {
            fileCryptoActiveWebSourceReader = null;
          }
        },
      );
    } finally {
      if (identical(
        fileCryptoActiveFileAdmissionCancellation,
        cancellationToken,
      )) {
        fileCryptoActiveFileAdmissionCancellation = null;
      }
      if (identical(fileCryptoActiveWebSourceReader, registeredReader)) {
        fileCryptoActiveWebSourceReader = null;
      }
    }
  }

  @override
  Future<ToolboxCryptoCombinedKeyFileResult> fileCryptoCombineKeyFilesAdmitted({
    required List<ToolboxCryptoKeyFileInput> entries,
    required int operationEpoch,
    required String action,
  }) async {
    fileCryptoCancelActiveFileAdmission();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    fileCryptoActiveFileAdmissionCancellation = cancellationToken;
    try {
      return await scheduleFileCryptoKeyFileCombine(
        controller: fileCryptoAdmissionController,
        operationId: nextFileCryptoAdmissionOperationId(
          '$action-$operationEpoch',
        ),
        entries: entries,
        cancellationToken: cancellationToken,
        hooks: widget.admissionHooksForTesting,
      );
    } finally {
      if (identical(
        fileCryptoActiveFileAdmissionCancellation,
        cancellationToken,
      )) {
        fileCryptoActiveFileAdmissionCancellation = null;
      }
    }
  }

  @override
  Future<String> fileCryptoExportTemporaryOutputAdmitted({
    required String sourcePath,
    required String targetPath,
    bool allowReplacement = true,
    required String expectedSha256,
    required bool normalizePrivateTimestamps,
  }) async {
    fileCryptoCancelActiveFileAdmission();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    fileCryptoActiveFileAdmissionCancellation = cancellationToken;
    try {
      final result = await scheduleFileCryptoExportCopy(
        controller: fileCryptoAdmissionController,
        sourcePath: sourcePath,
        targetPath: targetPath,
        allowReplacement: allowReplacement,
        expectedSha256: expectedSha256,
        normalizePrivateTimestamps: normalizePrivateTimestamps,
        cancellationToken: cancellationToken,
        hooks: widget.exportHooksForTesting,
      );
      return result.targetPath;
    } finally {
      if (identical(
        fileCryptoActiveFileAdmissionCancellation,
        cancellationToken,
      )) {
        fileCryptoActiveFileAdmissionCancellation = null;
      }
    }
  }

  @override
  Future<void> fileCryptoPickKeyFiles() async {
    List<ToolboxCryptoKeyFileInput>? entries;
    ToolboxCryptoCombinedKeyFileResult? pendingCombined;
    var acceptedCombined = false;
    try {
      final interaction = fileCryptoPickerCoordinator.begin(
        purpose: 'file-crypto-key-files',
      );
      entries = await pickCryptoKeyFileInputs(
        interactionCoordinator: fileCryptoPickerCoordinator,
        interaction: interaction,
        pickerForTesting: widget.keyFilePicker,
      );
      if (!mounted) {
        return;
      }
      final operationEpoch = fileCryptoOperationEpoch.begin();
      if (!fileCryptoIsOperationCurrent(operationEpoch)) {
        wipeCryptoKeyFileInputs(entries);
        return;
      }
      if (entries.isEmpty) {
        return;
      }
      setState(() {
        fileCryptoBusy = true;
        fileCryptoError = null;
      });
      pendingCombined = await fileCryptoCombineKeyFilesAdmitted(
        entries: entries,
        operationEpoch: operationEpoch,
        action: 'picked-keyfile-combine',
      );
      if (!fileCryptoIsOperationCurrent(operationEpoch)) {
        return;
      }
      final combined = pendingCombined;
      setState(() {
        fileCryptoBusy = false;
        fileCryptoWipeCombinedKeyFile();
        fileCryptoCombinedKeyFile = combined;
        fileCryptoError = null;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.key_files_ready',
          params: <String, Object?>{
            'count': combined.entries.length,
            // [L-10] Hash removed from status message.
          },
        );
      });
      acceptedCombined = true;
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (!await fileCryptoOperationEpoch.waitUntilActive() || !mounted) {
        return;
      }
      final operationEpoch = fileCryptoOperationEpoch.begin();
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError('toolbox.crypto.file.key_files_failed', error);
      }
    } finally {
      if (!acceptedCombined) {
        fileCryptoWipeBytes(pendingCombined?.bytes);
      }
      final loaded = entries;
      if (loaded != null) {
        wipeCryptoKeyFileInputs(loaded);
      }
      if (mounted &&
          fileCryptoBusy &&
          fileCryptoActiveFileAdmissionCancellation == null) {
        setState(() {
          fileCryptoBusy = false;
        });
      }
    }
  }

  @override
  Future<void> fileCryptoGenerateKeyFileForCurrentSelection() async {
    const length = cryptoKeyFileRecommendedBytes;
    final operationEpoch = fileCryptoOperationEpoch.begin();
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    ToolboxCryptoCombinedKeyFileResult? pendingCombined;
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    var acceptedCombined = false;
    try {
      setState(() {
        fileCryptoBusy = true;
        fileCryptoError = null;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.keyfile.generating',
        );
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      fileCryptoCancelActiveFileAdmission();
      fileCryptoActiveFileAdmissionCancellation = cancellation;
      pendingCombined = await scheduleGeneratedFileCryptoKeyFile(
        controller: fileCryptoAdmissionController,
        operationId: nextFileCryptoAdmissionOperationId(
          'generated-keyfile-combine',
        ),
        length: length,
        cancellationToken: cancellation,
        ensureCurrent: () {
          if (!fileCryptoIsOperationCurrent(operationEpoch)) {
            throw const ToolboxSecurityWorkCancelledException();
          }
        },
        generator: () {
          final timestamp = DateTime.now().millisecondsSinceEpoch;
          return fileCryptoService.generateKeyFile(
            length: length,
            fileName: 'cipher_vault_file_crypto_key_$timestamp.bin',
          );
        },
        hooks: widget.admissionHooksForTesting,
      );
      if (!fileCryptoIsOperationCurrent(operationEpoch)) {
        return;
      }
      final combined = pendingCombined;
      setState(() {
        fileCryptoBusy = false;
        fileCryptoWipeCombinedKeyFile();
        fileCryptoCombinedKeyFile = combined;
        fileCryptoError = null;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.file.key_file_generated',
          params: <String, Object?>{
            'size': formatCryptoBytes(combined.length),
            // [L-10] Hash removed from display.
          },
        );
      });
      acceptedCombined = true;
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError('toolbox.crypto.keyfile.generate_failed', error);
      }
    } finally {
      if (identical(
        fileCryptoActiveFileAdmissionCancellation,
        admissionCancellation,
      )) {
        fileCryptoActiveFileAdmissionCancellation = null;
      }
      if (!acceptedCombined) {
        fileCryptoWipeBytes(pendingCombined?.bytes);
      }
      if (mounted &&
          fileCryptoBusy &&
          fileCryptoActiveFileAdmissionCancellation == null) {
        setState(() {
          fileCryptoBusy = false;
        });
      }
    }
  }

  @override
  Future<void> fileCryptoExportCurrentKeyFile() async {
    final operationEpoch = fileCryptoOperationEpoch.begin();
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return;
    }
    final keyFile = fileCryptoCombinedKeyFile;
    if (keyFile == null) {
      return;
    }
    final exportBytes = Uint8List.fromList(keyFile.bytes);
    final saveOperationEpoch = fileCryptoBeginFileSaveOperation();
    fileCryptoExternalSaveInteraction =
        widget.platformWritesSaveBytes ??
        cryptoPickerSubmitsBytesDuringSelection;
    try {
      final fileName = sanitizeCryptoFallbackFileName(keyFile.fileName);
      final saveResult = await saveCryptoBytesPurposeBound(
        interactionCoordinator: fileCryptoPickerCoordinator,
        useAndroidDocumentSave: true,
        purpose: 'file-crypto-key-file-export',
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.keyfile.save_dialog',
        ),
        fileName: fileName,
        extension: fileCryptoExtensionForFileName(fileName),
        bytes: exportBytes,
        fallbackSegments: const <String>['cipher_vault', 'key_files'],
        fallbackFileName: fileName,
        isCurrent: () =>
            fileCryptoIsFileSaveOperationCurrent(saveOperationEpoch),
        pickerForTesting: widget.byteSavePicker,
        localSaveForTesting: widget.localSave,
        platformWritesBytesForTesting: widget.platformWritesSaveBytes,
        webDownloadForTesting: widget.webDownload,
        pickerTimeout: widget.savePickerTimeout,
        adoptionTimeout: widget.saveAdoptionTimeout,
      );
      if (saveResult.outcome ==
          ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (saveResult.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        fileCryptoRecordFileSaveIndeterminate();
        return;
      }
      if (!fileCryptoIsFileSaveOperationCurrent(saveOperationEpoch)) {
        return;
      }
      setState(() {
        fileCryptoError = null;
        final displayedPath = saveResult.displayedName;
        fileCryptoStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.keyfile.export_success',
          params: <String, Object?>{
            'path':
                displayedPath ??
                cryptoToolText(
                  context,
                  'toolbox.crypto.common.browser_download',
                ),
          },
        );
      });
    } catch (error) {
      if (fileCryptoIsFileSaveOperationCurrent(saveOperationEpoch)) {
        fileCryptoSetError('toolbox.crypto.keyfile.export_failed', error);
      }
    } finally {
      fileCryptoExternalSaveInteraction = false;
      fileCryptoWipeBytes(exportBytes);
    }
  }
}
