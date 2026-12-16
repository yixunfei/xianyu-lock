import 'dart:async';
import 'dart:typed_data';

import 'package:path/path.dart' as path;

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageOutputPersistence<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographySaveFileOutput() async {
    final filePath = steganographyFileOutputPath;
    if (filePath != null) {
      await _saveFileBackedOutput(filePath);
      return;
    }
    final result = steganographyFileOutputBytes;
    if (result == null) {
      return;
    }
    final saveLease = steganographyBeginStegoSaveLease();
    steganographyBorrowStegoBuffer(result);
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
    });
    try {
      final saved = await _saveCurrentFileOutput(result, saveLease: saveLease);
      final saveResult = saved.result;
      if (saveResult.outcome ==
          ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (saveResult.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        steganographyRecordSaveIndeterminate();
        return;
      }
      await _adoptFileOutputSave(
        saveResult: saveResult,
        baseName: saved.baseName,
        result: result,
        saveLease: saveLease,
      );
    } catch (error) {
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !identical(steganographyFileOutputBytes, result)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.save_failed.733e2f2246',
          params: <String, Object?>{
            'error': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      steganographyReleaseStegoBuffer(result);
      steganographyFinishStegoSaveLease(saveLease);
    }
  }

  Future<void> _saveFileBackedOutput(String sourcePath) async {
    final embed = steganographyFilePathEmbedResult;
    if (embed == null) return;
    final saveLease = steganographyBeginStegoSaveLease();
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
    });
    try {
      final sourceName = steganographySourceName ?? 'media';
      final baseName = path.basenameWithoutExtension(sourceName);
      final extension = embed.outputExtension;
      final suffix = steganographyWorkspace == SteganographyWorkspace.file
          ? 'file_stego'
          : 'stego';
      final fileName = '${baseName}_$suffix.$extension';
      final selected = await _pickFileBackedOutputPath(
        sourcePath: sourcePath,
        saveLease: saveLease,
        fileName: fileName,
        extension: extension,
      );
      if (selected.outcome ==
          ToolboxPickerSavePathOutcome.cancelledBeforeCommit) {
        return;
      }
      final savedPath = await persistCryptoFileAfterTypedSaveSelection(
        pickedPath: selected.path,
        fallbackRequired:
            selected.outcome == ToolboxPickerSavePathOutcome.fallbackRequired,
        sourcePath: sourcePath,
        fallbackSegments: <String>['cipher_vault', 'steganography'],
        fallbackFileName:
            '${baseName}_${DateTime.now().millisecondsSinceEpoch}.$extension',
        maximumBytes: ToolboxSteganographyService.maxMediaFileCarrierBytes,
        cancellationCheckpoint: () {
          if (!steganographyOwnsStegoSaveLease(saveLease) ||
              steganographyFileOutputPath != sourcePath) {
            throw const ToolboxSecurityWorkCancelledException();
          }
        },
      );
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          steganographyFileOutputPath != sourcePath) {
        return;
      }
      setState(() {
        steganographySavedPath = savedPath;
      });
      if (steganographyLocalStegoVaultEnabled) {
        await steganographyRecordLocalStegoCarrier(
          fingerprint: embed.fingerprint,
          saveLease: saveLease,
          sourceIsCurrent: () => steganographyFileOutputPath == sourcePath,
        );
      }
      if (steganographyExportFingerprintFile &&
          steganographyCanAdoptStegoSaveResult(saveLease)) {
        await steganographySaveFingerprintAfterCarrier(
          embed.fingerprint,
          baseName: '${baseName}_$suffix',
          saveLease: saveLease,
        );
      }
    } catch (error) {
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          steganographyFileOutputPath != sourcePath) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.save_failed.733e2f2246',
          params: <String, Object?>{
            'error': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      steganographyFinishStegoSaveLease(saveLease);
      if (mounted) setState(() => steganographyBusy = false);
    }
  }

  Future<ToolboxPickerSavePathResult> _pickFileBackedOutputPath({
    required String sourcePath,
    required int saveLease,
    required String fileName,
    required String extension,
  }) {
    final pickerForTesting = widget.savePickerForTesting;
    return pickCryptoSavePathPurposeBound(
      interactionCoordinator: steganographySavePickerCoordinator,
      purpose: 'steganography-file-carrier-export-path',
      dialogTitle: cryptoToolText(
        context,
        'cipher_vault.ui.save_file_result.93309a5473ff',
      ),
      fileName: fileName,
      extension: extension,
      isCurrent: () =>
          steganographyOwnsStegoSaveLease(saveLease) &&
          steganographyFileOutputPath == sourcePath,
      pickerForTesting: pickerForTesting == null
          ? null
          : ({
              required String dialogTitle,
              required String fileName,
              required String extension,
            }) => pickerForTesting(
              dialogTitle: dialogTitle,
              fileName: fileName,
              extension: extension,
              bytes: null,
            ),
      pickerTimeout: widget.savePickerTimeoutForTesting,
      adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
    );
  }

  Future<({ToolboxPickerSaveResult result, String baseName})>
  _saveCurrentFileOutput(Uint8List bytes, {required int saveLease}) async {
    final encrypting = steganographyFileMode == SteganographyFileMode.encrypt;
    final sourceName = encrypting
        ? (steganographySourceName ?? 'media')
        : (steganographyFileRevealResult?.fileName ??
              steganographyFileName ??
              'revealed_file.bin');
    final baseName = path.basenameWithoutExtension(sourceName);
    final extension = encrypting
        ? (steganographyFileEmbedResult?.outputExtension ??
              ToolboxSteganographyService.cleanExtension(
                steganographySourceExtension,
              ) ??
              (steganographyMediaKind == ToolboxSteganographyMediaKind.image
                  ? 'png'
                  : steganographyMediaKind ==
                        ToolboxSteganographyMediaKind.audio
                  ? 'wav'
                  : 'mp4'))
        : (ToolboxSteganographyService.cleanExtension(
                path.extension(sourceName),
              ) ??
              'bin');
    final fileName = encrypting
        ? '${baseName}_file_stego.$extension'
        : '${baseName}_revealed.$extension';
    final timestamp = DateTime.now().millisecondsSinceEpoch;
    final result = await steganographySaveStegoBytesPurposeBound(
      saveLease: saveLease,
      purpose: encrypting
          ? 'steganography-file-carrier-export'
          : 'steganography-revealed-file-export',
      dialogTitle: cryptoToolText(
        context,
        'cipher_vault.ui.save_file_result.93309a5473ff',
      ),
      fileName: fileName,
      extension: extension,
      bytes: bytes,
      fallbackSegments: <String>['cipher_vault', 'steganography'],
      fallbackFileName: '${baseName}_$timestamp.$extension',
    );
    return (result: result, baseName: baseName);
  }

  Future<void> _adoptFileOutputSave({
    required ToolboxPickerSaveResult saveResult,
    required String baseName,
    required Uint8List result,
    required int saveLease,
  }) async {
    bool isCurrent() =>
        steganographyCanAdoptStegoSaveResult(saveLease) &&
        identical(steganographyFileOutputBytes, result);
    if (!isCurrent()) return;
    final displayedName = saveResult.displayedName;
    final embed = steganographyFileEmbedResult;
    final encrypting = steganographyFileMode == SteganographyFileMode.encrypt;
    if (displayedName == null) {
      if (encrypting && embed != null && steganographyExportFingerprintFile) {
        await steganographySaveFingerprintAfterCarrier(
          embed.fingerprint,
          baseName: '${baseName}_file_stego',
          saveLease: saveLease,
        );
        return;
      }
      if (!isCurrent()) return;
      setState(() {
        steganographyStatusMessage = cryptoToolText(
          context,
          'cipher_vault.ui.browser_download_started_check_your.b28d392515b4',
        );
      });
      return;
    }
    setState(() {
      steganographySavedPath = displayedName;
      if (!encrypting) {
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.stego.revealed_file_export_complete',
        );
      }
    });
    if (!encrypting || embed == null) return;
    if (steganographyLocalStegoVaultEnabled) {
      await steganographyRecordLocalStegoCarrier(
        fingerprint: embed.fingerprint,
        saveLease: saveLease,
        sourceIsCurrent: () => identical(steganographyFileOutputBytes, result),
      );
    }
    if (steganographyExportFingerprintFile && isCurrent()) {
      await steganographySaveFingerprintAfterCarrier(
        embed.fingerprint,
        baseName: '${baseName}_file_stego',
        saveLease: saveLease,
      );
    }
  }

  @override
  Future<void> steganographySaveFingerprintAfterCarrier(
    ToolboxSteganographyCarrierFingerprint fingerprint, {
    required String baseName,
    required int saveLease,
  }) async {
    final key = await stegoFingerprintAfterCarrier(
      () async => (await steganographyWriteFingerprintFile(
        fingerprint,
        baseName: baseName,
        saveLease: saveLease,
      )).outcome,
    );
    if (!steganographyCanAdoptStegoSaveResult(saveLease)) return;
    // A sidecar-only uncertainty is handled here, not by the deferred
    // whole-export warning that also discards the saved carrier name.
    if (key == 'toolbox.crypto.stego.sidecar_unknown') {
      steganographyPendingSaveIndeterminate = false;
    }
    setState(() {
      steganographyError = null;
      steganographyStatusMessage = cryptoToolText(context, key);
    });
  }

  @override
  Future<void> steganographyCopyFingerprint(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) async {
    final operationEpoch = steganographyOperationEpoch.capture();
    final copied = await steganographyClipboardClearer.copyWithConsent(
      context: context,
      text: fingerprint.toCopyText(),
      contentClass: ToolboxClipboardContentClass.integrityMetadata,
      isCurrent: () => steganographyIsOperationCurrent(operationEpoch),
    );
    if (!copied) {
      return;
    }
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.fingerprint_copied',
      );
    });
  }

  @override
  Future<void> steganographySaveFingerprintFile(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) async {
    final saveLease = steganographyBeginStegoSaveLease();
    setState(() {
      steganographyBusy = true;
      steganographyError = null;
    });
    try {
      final saved = await steganographyWriteFingerprintFile(
        fingerprint,
        baseName: steganographyFingerprintBaseName(),
        saveLease: saveLease,
      );
      if (saved.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (saved.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        return;
      }
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !steganographyIsCurrentStegoFingerprint(fingerprint)) {
        return;
      }
      setState(() {
        steganographySavedPath = saved.displayedName;
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.stego.fingerprint_saved',
        );
      });
    } catch (error) {
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !steganographyIsCurrentStegoFingerprint(fingerprint)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'toolbox.crypto.stego.fingerprint_save_failed',
          params: <String, Object?>{
            'error': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      steganographyFinishStegoSaveLease(saveLease);
    }
  }

  @override
  Future<ToolboxPickerSaveResult> steganographyWriteFingerprintFile(
    ToolboxSteganographyCarrierFingerprint fingerprint, {
    required String baseName,
    required int saveLease,
  }) async {
    final fileName = '${baseName}_fingerprint.cvtfp';
    final bytes = fingerprint.toFileBytes();
    try {
      final result = await steganographySaveStegoBytesPurposeBound(
        saveLease: saveLease,
        purpose: 'steganography-fingerprint-export',
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.stego.fingerprint_export',
        ),
        fileName: fileName,
        extension: 'cvtfp',
        bytes: bytes,
        fallbackSegments: <String>[
          'cipher_vault',
          'steganography',
          'fingerprints',
        ],
        fallbackFileName: fileName,
      );
      if (result.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        steganographyRecordSaveIndeterminate();
      }
      return result;
    } finally {
      // Fingerprint files are newly materialized operation-local buffers, not
      // retained page state. Wipe them on every provider, cancellation, and
      // exception path.
      wipeCryptoBytes(bytes);
    }
  }
}

/// Failure in this optional step must never relabel an already saved carrier.
Future<String> stegoFingerprintAfterCarrier(
  Future<ToolboxPickerSaveOutcome> Function() save,
) async {
  try {
    return switch (await save()) {
      ToolboxPickerSaveOutcome.committed => 'toolbox.crypto.stego.both_saved',
      ToolboxPickerSaveOutcome.cancelledBeforeCommit =>
        'toolbox.crypto.stego.sidecar_cancelled',
      ToolboxPickerSaveOutcome.indeterminate =>
        'toolbox.crypto.stego.sidecar_unknown',
    };
  } on Object {
    return 'toolbox.crypto.stego.sidecar_failed';
  }
}
