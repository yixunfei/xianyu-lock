import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageExport<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Future<void> keyFilesExportCurrent() async {
    final bytes = keyFilesKeyBytes;
    final fileName = keyFilesFileName;
    if (bytes == null || fileName == null) {
      return;
    }
    final exportBytes = Uint8List.fromList(bytes);
    final operationEpoch = keyFilesOperationEpoch.begin();
    keyFilesPendingExportIndeterminate = false;
    try {
      final result = await saveCryptoBytesPurposeBound(
        interactionCoordinator: keyFilesKeyFilePickerCoordinator,
        useAndroidDocumentSave: true,
        purpose: 'key-file-manager-export',
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.keyfile.save_dialog',
        ),
        fileName: fileName,
        extension: 'bin',
        bytes: exportBytes,
        fallbackSegments: const <String>['cipher_vault', 'key_files'],
        fallbackFileName: fileName,
        isCurrent: () =>
            mounted &&
            (cryptoPickerSubmitsBytesDuringSelection ||
                keyFilesOperationEpoch.accepts(operationEpoch) &&
                    identical(keyFilesKeyBytes, bytes)),
      );
      if (result.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (result.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        keyFilesPendingExportIndeterminate = true;
        keyFilesPresentPendingExportIndeterminateIfReady();
        return;
      }
      if (!keyFilesIsOperationCurrent(operationEpoch) ||
          !identical(keyFilesKeyBytes, bytes)) {
        return;
      }
      final displayName = result.displayedName;
      setState(() {
        // Avoid placing account names and directory structure into the
        // screenshot/semantics surface after the save has completed.
        keyFilesError = null;
        keyFilesSavedPath = displayName;
        keyFilesStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.keyfile.export_success',
          params: <String, Object?>{
            'path':
                displayName ??
                cryptoToolText(
                  context,
                  'toolbox.crypto.common.browser_download',
                ),
          },
        );
      });
    } catch (error) {
      keyFilesSetError(
        'toolbox.crypto.keyfile.export_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      keyFilesWipeBytes(exportBytes);
    }
  }

  @override
  void keyFilesPresentPendingExportIndeterminateIfReady() {
    if (!keyFilesPendingExportIndeterminate ||
        !mounted ||
        !keyFilesOperationEpoch.isActive) {
      return;
    }
    keyFilesPendingExportIndeterminate = false;
    setState(() {
      keyFilesStatusMessage = null;
      keyFilesError = cryptoToolText(
        context,
        'toolbox.crypto.common.export_indeterminate',
      );
      keyFilesBusy = false;
    });
  }
}
