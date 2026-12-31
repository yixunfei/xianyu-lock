import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_output_export.dart';

final class _FileCryptoOutputSnapshot {
  const _FileCryptoOutputSnapshot({
    required this.bytes,
    required this.path,
    required this.sha256,
    required this.fileName,
    required this.privateExport,
  });

  final Uint8List? bytes;
  final String? path;
  final String sha256;
  final String fileName;
  final bool privateExport;
}

final class _FileCryptoExportOutcome {
  const _FileCryptoExportOutcome({
    required this.operationEpoch,
    this.byteSaveOperationEpoch,
    this.savedPath,
    this.byteSaveResult,
  });

  final int operationEpoch;
  final int? byteSaveOperationEpoch;
  final String? savedPath;
  final ToolboxPickerSaveResult? byteSaveResult;
}

mixin FileCryptoPageOutputExport<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<void> fileCryptoExportOutput() async {
    if (fileCryptoBusy || fileCryptoUploading || fileCryptoExporting) return;
    final initialOperationEpoch = fileCryptoOperationEpoch.begin();
    if (!fileCryptoIsOperationCurrent(initialOperationEpoch)) {
      return;
    }
    final snapshot = _snapshotFileCryptoOutput();
    if (snapshot == null) {
      return;
    }
    final exportBytes = snapshot.bytes == null
        ? null
        : Uint8List.fromList(snapshot.bytes!);
    setState(() {
      fileCryptoExporting = true;
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
    var operationEpoch = initialOperationEpoch;
    try {
      final safeFileName = sanitizeCryptoFallbackFileName(snapshot.fileName);
      final extension = fileCryptoExtensionForFileName(safeFileName);
      final outcome = snapshot.path != null && !kIsWeb
          ? await _exportFileCryptoTemporaryPath(
              snapshot: snapshot,
              safeFileName: safeFileName,
              extension: extension,
              operationEpoch: operationEpoch,
            )
          : await _exportFileCryptoMemoryBytes(
              snapshot: snapshot,
              exportBytes: exportBytes,
              safeFileName: safeFileName,
              extension: extension,
              operationEpoch: operationEpoch,
            );
      if (outcome == null) {
        return;
      }
      operationEpoch = outcome.operationEpoch;
      _presentFileCryptoExportSuccess(outcome);
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (fileCryptoIsOperationCurrent(operationEpoch)) {
        fileCryptoSetError('toolbox.crypto.file.export_failed', error);
      }
    } finally {
      if (mounted) setState(() => fileCryptoExporting = false);
      fileCryptoExternalSaveInteraction = false;
      fileCryptoWipeBytes(exportBytes);
    }
  }

  _FileCryptoOutputSnapshot? _snapshotFileCryptoOutput() {
    final bytes = fileCryptoOutputBytes;
    final outputPath = fileCryptoOutputPath;
    final outputSha256 = fileCryptoOutputSha256;
    final fileName = fileCryptoOutputName;
    if ((bytes == null && outputPath == null) ||
        fileName == null ||
        outputSha256 == null) {
      return null;
    }
    return _FileCryptoOutputSnapshot(
      bytes: bytes,
      path: outputPath,
      sha256: outputSha256,
      fileName: fileName,
      privateExport: fileCryptoOutputUsesPrivacyExport,
    );
  }

  Future<_FileCryptoExportOutcome?> _exportFileCryptoTemporaryPath({
    required _FileCryptoOutputSnapshot snapshot,
    required String safeFileName,
    required String extension,
    required int operationEpoch,
  }) async {
    final outputPath = snapshot.path!;
    final targetResult = await resolveFileCryptoTemporaryExportTarget(
      dialogTitle: cryptoToolText(
        context,
        fileCryptoOutputKind?.saveKey ?? 'toolbox.crypto.file.save_dialog',
      ),
      fileName: safeFileName,
      extension: extension,
      interactionCoordinator: fileCryptoPickerCoordinator,
      isCurrent: () =>
          fileCryptoIsOperationCurrent(operationEpoch) &&
          identical(fileCryptoOutputPath, outputPath) &&
          fileCryptoOutputSha256 == snapshot.sha256,
      savePicker: widget.savePicker,
      fallbackExportDirectoryForTesting: widget.fallbackExportDirectory,
      pickerTimeout: widget.savePickerTimeout,
      adoptionTimeout: widget.saveAdoptionTimeout,
    );
    if (targetResult.outcome ==
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit) {
      return null;
    }
    if (targetResult.outcome != ToolboxPickerSavePathOutcome.selected) {
      throw StateError('Unexpected File Crypto export target outcome');
    }
    if (!fileCryptoIsOperationCurrent(operationEpoch)) {
      return null;
    }
    var target = targetResult.path!;
    late final String savedPath;
    for (var attempt = 0; ; attempt++) {
      if (!fileCryptoIsOperationCurrent(operationEpoch)) return null;
      try {
        savedPath = await fileCryptoExportTemporaryOutputAdmitted(
          sourcePath: outputPath,
          targetPath: target,
          allowReplacement: !targetResult.automatic,
          expectedSha256: snapshot.sha256,
          normalizePrivateTimestamps: snapshot.privateExport,
        );
        break;
      } on PathExistsException {
        if (!targetResult.automatic || attempt >= 7) rethrow;
        target = (await unusedCryptoExportTarget(
          File(target).parent,
          safeFileName,
        )).path;
      }
    }
    return _FileCryptoExportOutcome(
      operationEpoch: operationEpoch,
      savedPath: savedPath,
    );
  }

  Future<_FileCryptoExportOutcome?> _exportFileCryptoMemoryBytes({
    required _FileCryptoOutputSnapshot snapshot,
    required Uint8List? exportBytes,
    required String safeFileName,
    required String extension,
    required int operationEpoch,
  }) async {
    if (exportBytes == null) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    final saveOperationEpoch = fileCryptoBeginFileSaveOperation();
    fileCryptoExternalSaveInteraction =
        widget.platformWritesSaveBytes ??
        cryptoPickerSubmitsBytesDuringSelection;
    final result = await saveCryptoBytesPurposeBound(
      interactionCoordinator: fileCryptoPickerCoordinator,
      useAndroidDocumentSave: true,
      purpose: 'file-crypto-memory-output-export',
      dialogTitle: cryptoToolText(
        context,
        fileCryptoOutputKind?.saveKey ?? 'toolbox.crypto.file.save_dialog',
      ),
      fileName: safeFileName,
      extension: extension,
      bytes: exportBytes,
      fallbackSegments: const <String>['cipher_vault', 'files'],
      fallbackFileName: safeFileName,
      isCurrent: () => fileCryptoIsFileSaveOperationCurrent(saveOperationEpoch),
      pickerForTesting: widget.byteSavePicker,
      localSaveForTesting: widget.localSave,
      platformWritesBytesForTesting: widget.platformWritesSaveBytes,
      webDownloadForTesting: widget.webDownload,
      pickerTimeout: widget.savePickerTimeout,
      adoptionTimeout: widget.saveAdoptionTimeout,
    );
    if (result.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
      return null;
    }
    if (result.outcome == ToolboxPickerSaveOutcome.indeterminate) {
      fileCryptoRecordFileSaveIndeterminate();
      return null;
    }
    return _FileCryptoExportOutcome(
      operationEpoch: operationEpoch,
      byteSaveOperationEpoch: saveOperationEpoch,
      savedPath: result.displayedName,
      byteSaveResult: result,
    );
  }

  void _presentFileCryptoExportSuccess(_FileCryptoExportOutcome outcome) {
    final canPresent = outcome.byteSaveOperationEpoch == null
        ? fileCryptoIsOperationCurrent(outcome.operationEpoch)
        : fileCryptoIsFileSaveOperationCurrent(outcome.byteSaveOperationEpoch!);
    if (!canPresent) {
      return;
    }
    setState(() {
      final displayedPath =
          outcome.byteSaveResult?.displayedName ??
          fileCryptoDisplayedSavePath(outcome.savedPath);
      fileCryptoError = null;
      fileCryptoSavedPath = displayedPath;
      fileCryptoStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.export_success',
        params: <String, Object?>{
          'path':
              displayedPath ??
              cryptoToolText(context, 'toolbox.crypto.common.browser_download'),
        },
      );
      if (!kIsWeb &&
          (Platform.isAndroid || Platform.isIOS) &&
          outcome.byteSaveResult?.platformCopyIrrevocable != true) {
        final guide = cryptoToolText(context, 'toolbox.crypto.outputs.locate');
        fileCryptoStatusMessage = '$fileCryptoStatusMessage\n$guide';
      }
    });
  }
}
