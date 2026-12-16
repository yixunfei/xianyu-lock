import 'dart:math' as math;

import '../../../core/security/sensitive_bytes.dart';

import 'package:path/path.dart' as path;

import '../../../services/toolbox_crypto_file_store.dart';
import 'veracrypt_output_export.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';

String veraCryptExportErrorKey(Object error) {
  if (error is ToolboxVeraCryptFat32Exception) return error.noteKey;
  if (error is VeraCryptExportConflict ||
      error is PathExistsException ||
      error is ToolboxCryptoFileWriteException &&
          error.code == ToolboxCryptoFileWriteError.targetAlreadyExists) {
    return 'toolbox.crypto.veracrypt.fs.export_conflict';
  }
  if (error is ToolboxCryptoFileWriteException &&
      error.code == ToolboxCryptoFileWriteError.commitIndeterminate) {
    return 'toolbox.crypto.common.export_indeterminate';
  }
  if (error is CryptoNativeException) {
    return switch (error.code) {
      13 => 'toolbox.crypto.veracrypt.fs.export_conflict',
      20 => 'toolbox.crypto.veracrypt.fs.export_space',
      12 => 'toolbox.crypto.veracrypt.fs.export_access',
      17 => 'toolbox.crypto.common.export_indeterminate',
      _ => 'toolbox.crypto.veracrypt.fs.export_failed',
    };
  }
  if (error is FileSystemException) {
    final code = error.osError?.errorCode;
    if (Platform.isWindows
        ? code == 112 || code == 39
        : code == 28 || code == 122) {
      return 'toolbox.crypto.veracrypt.fs.export_space';
    }
    if (Platform.isWindows
        ? code == 5 || code == 32
        : code == 13 || code == 30) {
      return 'toolbox.crypto.veracrypt.fs.export_access';
    }
  }
  return 'toolbox.crypto.veracrypt.fs.export_failed';
}

final class _VeraCryptExportProgress {
  _VeraCryptExportProgress(this.partial);
  final bool partial;
  int? saveOperationEpoch;
  bool committed = false;
  String? savedPath;
}

mixin VeraCryptPageExport<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  Future<void> veraCryptExportSelected() async {
    final entry = veraCryptFsSelectedEntry;
    final volume = veraCryptFsVolume;
    final previewSha = veraCryptFsSelectedFileSha;
    if (veraCryptFsExportBusy ||
        entry == null ||
        volume == null ||
        !veraCryptFsSelectedFileReady ||
        previewSha == null) {
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    final fileName = veraCryptFsSelectedTruncated
        ? '${entry.safeExportName}.partial'
        : entry.safeExportName;
    final progress = _VeraCryptExportProgress(veraCryptFsSelectedTruncated);
    final owner = Object();
    veraCryptExportOwner = owner;
    setState(() {
      veraCryptFsExportBusy = true;
      veraCryptFsStatus = null;
    });
    try {
      final extension = veraCryptExtensionOf(fileName);
      final exportDialogTitle = cryptoToolText(
        context,
        progress.partial
            ? 'toolbox.crypto.veracrypt.fs.partial_button'
            : 'toolbox.crypto.veracrypt.fs.export_button',
      );

      final completed = veraCryptProviderWritesSaveBytes
          ? await _veraCryptExportViaProvider(
              entry: entry,
              volume: volume,
              previewSha: previewSha,
              operationEpoch: operationEpoch,
              fileName: fileName,
              extension: extension,
              dialogTitle: exportDialogTitle,
              progress: progress,
            )
          : await _veraCryptExportViaNativeFile(
              entry: entry,
              volume: volume,
              previewSha: previewSha,
              operationEpoch: operationEpoch,
              fileName: fileName,
              extension: extension,
              dialogTitle: exportDialogTitle,
              progress: progress,
            );
      if (!completed) {
        return;
      }
      _veraCryptPresentExportResult(progress, fileName);
    } on ToolboxSecurityWorkCancelledException {
      _veraCryptHandleCancelledExport(operationEpoch, progress, fileName);
    } on Object catch (error) {
      _veraCryptHandleExportFailure(operationEpoch, error);
    } finally {
      if (identical(veraCryptExportOwner, owner)) {
        veraCryptExportOwner = null;
        if (mounted) setState(() => veraCryptFsExportBusy = false);
      }
    }
  }

  Future<bool> _veraCryptExportViaProvider({
    required ToolboxVeraCryptFat32Entry entry,
    required ToolboxVeraCryptFat32Volume volume,
    required String previewSha,
    required int operationEpoch,
    required String fileName,
    required String? extension,
    required String dialogTitle,
    required _VeraCryptExportProgress progress,
  }) async {
    Uint8List? materializedBytes;
    try {
      materializedBytes = await _veraCryptMaterializeProviderExport(
        entry: entry,
        volume: volume,
        previewSha: previewSha,
      );
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return false;
      }
      final saveOperationEpoch = veraCryptBeginSaveOperation();
      progress.saveOperationEpoch = saveOperationEpoch;
      veraCryptPendingSaveIndeterminate = false;
      final ownedBytes = materializedBytes;
      materializedBytes = null;
      final saveResult = await saveOwnedVeraCryptBytesPurposeBound(
        interactionCoordinator: veraCryptSavePickerCoordinator,
        purpose: 'veracrypt-fat-provider-export',
        dialogTitle: dialogTitle,
        fileName: fileName,
        extension: extension ?? 'bin',
        ownedBytes: ownedBytes,
        fallbackSegments: const <String>['crypto_security', 'veracrypt_export'],
        fallbackFileName: fileName,
        isCurrent: () => veraCryptIsSaveOperationCurrent(saveOperationEpoch),
        pickerForTesting: widget.savePickerForTesting,
        localSaveForTesting: widget.localSaveForTesting,
        platformWritesBytesForTesting: widget.platformWritesSaveBytesForTesting,
        webDownloadForTesting: widget.webDownloadForTesting,
        pickerTimeout: widget.savePickerTimeoutForTesting,
        adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
      );
      if (saveResult.outcome ==
          ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        if (veraCryptIsSaveOperationCurrent(saveOperationEpoch)) {
          setState(() => veraCryptFsExportBusy = false);
        }
        return false;
      }
      if (saveResult.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        if (mounted) {
          veraCryptRecordSaveIndeterminate();
        }
        return false;
      }
      progress
        ..committed = true
        ..savedPath = saveResult.displayedName ?? fileName;
      return true;
    } finally {
      wipeSensitiveListBestEffort(materializedBytes);
    }
  }

  Future<Uint8List> _veraCryptMaterializeProviderExport({
    required ToolboxVeraCryptFat32Entry entry,
    required ToolboxVeraCryptFat32Volume volume,
    required String previewSha,
  }) {
    final readLength = math.min(
      entry.size,
      ToolboxVeraCryptService.maxFat32ReadBytes,
    );
    return veraCryptRunAdmittedVeraCryptFatIo<Uint8List>(
      spec: buildVeraCryptFatWebWorkSpec(
        operationId: nextVeraCryptAdmissionOperationId('fat-export-provider'),
        readLength: readLength,
      ),
      body: (fatCancellation) => materializeVeraCryptProviderFatExport(
        volume: volume,
        entry: entry,
        expectedSha256: previewSha,
        cancellationToken: fatCancellation,
      ),
      disposeCancelledResult: (bytes) {
        wipeSensitiveListBestEffort(bytes);
      },
    );
  }

  Future<bool> _veraCryptExportViaNativeFile({
    required ToolboxVeraCryptFat32Entry entry,
    required ToolboxVeraCryptFat32Volume volume,
    required String previewSha,
    required int operationEpoch,
    required String fileName,
    required String? extension,
    required String dialogTitle,
    required _VeraCryptExportProgress progress,
  }) async {
    final saveOperationEpoch = veraCryptBeginSaveOperation();
    progress.saveOperationEpoch = saveOperationEpoch;
    final destination = await resolveVeraCryptNativeFatExportDestination(
      interactionCoordinator: veraCryptSavePickerCoordinator,
      purpose: 'veracrypt-fat-native-export',
      dialogTitle: dialogTitle,
      fileName: fileName,
      extension: extension ?? 'bin',
      isCurrent: () =>
          veraCryptIsOperationCurrent(operationEpoch) &&
          veraCryptIsSaveOperationCurrent(saveOperationEpoch),
      pickerForTesting: widget.savePathPickerForTesting,
      fallbackDirectoryForTesting: widget.fallbackExportDirectoryForTesting,
      pickerTimeout: widget.savePickerTimeoutForTesting,
      adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
    );
    if (destination == null) {
      if (veraCryptIsOperationCurrent(operationEpoch) &&
          veraCryptIsSaveOperationCurrent(saveOperationEpoch)) {
        setState(() => veraCryptFsExportBusy = false);
      }
      return false;
    }
    if (!veraCryptIsOperationCurrent(operationEpoch) ||
        !veraCryptIsSaveOperationCurrent(saveOperationEpoch)) {
      return false;
    }
    final sourcePath = veraCryptSelectedFilePath;
    if (sourcePath != null &&
        sameVeraCryptExportPath(sourcePath, destination.path)) {
      throw VeraCryptExportConflict();
    }
    final completed = await veraCryptRunAdmittedVeraCryptFatIo(
      spec: buildVeraCryptFatStreamWorkSpec(
        operationId: nextVeraCryptAdmissionOperationId('fat-export-native'),
      ),
      body: (fatCancellation) => runVeraCryptNativeFatExport(
        volume: volume,
        entry: entry,
        destination: destination,
        expectedSha256: previewSha,
        cancellationToken: fatCancellation,
      ),
      disposeCancelledResult: (result) {
        if (result.committed) {
          progress
            ..committed = true
            ..savedPath = destination.path;
        }
      },
    );
    progress
      ..committed = completed.committed
      ..savedPath = destination.path;
    return true;
  }

  void _veraCryptPresentExportResult(
    _VeraCryptExportProgress progress,
    String fileName,
  ) {
    final saveOperationEpoch = progress.saveOperationEpoch;
    if (saveOperationEpoch == null ||
        !veraCryptIsSaveOperationCurrent(saveOperationEpoch)) {
      if (progress.committed &&
          mounted &&
          !veraCryptSavePickerCoordinator.hostReady) {
        veraCryptRecordSaveIndeterminate();
      }
      return;
    }
    setState(() {
      veraCryptClearSelectedFilePreview();
      veraCryptFsExportBusy = false;
      veraCryptFsStatus = _veraCryptExportSuccessText(progress, fileName);
    });
  }

  void _veraCryptHandleCancelledExport(
    int operationEpoch,
    _VeraCryptExportProgress progress,
    String fileName,
  ) {
    if (!veraCryptIsOperationCurrent(operationEpoch)) {
      if (progress.committed &&
          mounted &&
          !veraCryptSavePickerCoordinator.hostReady) {
        veraCryptRecordSaveIndeterminate();
      }
      return;
    }
    setState(() {
      veraCryptClearSelectedFilePreview();
      veraCryptFsExportBusy = false;
      veraCryptFsStatus = progress.committed
          ? _veraCryptExportSuccessText(progress, fileName)
          : null;
    });
  }

  void _veraCryptHandleExportFailure(int operationEpoch, Object error) {
    if (!veraCryptIsOperationCurrent(operationEpoch)) {
      return;
    }
    final key = veraCryptExportErrorKey(error);
    setState(() {
      if (error is ToolboxVeraCryptFat32Exception ||
          key == 'toolbox.crypto.common.export_indeterminate') {
        veraCryptClearSelectedFilePreview();
      }
      veraCryptFsExportBusy = false;
      veraCryptFsStatus = cryptoToolText(context, key);
    });
  }

  String _veraCryptExportSuccessText(
    _VeraCryptExportProgress progress,
    String fileName,
  ) {
    final savedPath = progress.savedPath;
    return cryptoToolText(
      context,
      progress.partial
          ? 'toolbox.crypto.veracrypt.fs.partial_success'
          : 'toolbox.crypto.veracrypt.fs.export_success',
      params: <String, Object?>{
        'path': savedPath == null ? fileName : path.basename(savedPath),
      },
    );
  }
}
