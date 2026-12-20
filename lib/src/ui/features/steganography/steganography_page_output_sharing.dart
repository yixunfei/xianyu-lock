import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageOutputSharing<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographySaveOutput() async {
    if (steganographyFileOutputPath != null) {
      await steganographySaveFileOutput();
      return;
    }
    final result = steganographyOutputBytes;
    final embed = steganographyEmbedResult;
    if (result == null || embed == null) {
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
      final saved = await _saveTextCarrierOutput(
        result: result,
        embed: embed,
        saveLease: saveLease,
      );
      final saveResult = saved.result;
      final exportName = saved.exportName;
      if (saveResult.outcome ==
          ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (saveResult.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        steganographyRecordSaveIndeterminate();
        return;
      }
      await _adoptTextCarrierSave(
        saveResult: saveResult,
        exportName: exportName,
        result: result,
        embed: embed,
        saveLease: saveLease,
      );
    } catch (error) {
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !identical(steganographyOutputBytes, result) ||
          !identical(steganographyEmbedResult, embed)) {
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

  Future<({ToolboxPickerSaveResult result, SteganographyExportName exportName})>
  _saveTextCarrierOutput({
    required Uint8List result,
    required ToolboxSteganographyEmbedResult embed,
    required int saveLease,
  }) async {
    final exportName = SteganographyExportName(
      steganographySourceName ?? 'media',
      suffix: '_stego',
    );
    final saved = await steganographySaveStegoBytesPurposeBound(
      saveLease: saveLease,
      purpose: 'steganography-text-carrier-export',
      dialogTitle: cryptoToolText(
        context,
        'cipher_vault.ui.save_stego_media.f5e69b4bf942',
      ),
      fileName: exportName.suggested(embed.outputExtension),
      extension: embed.outputExtension,
      bytes: result,
      fallbackSegments: <String>['cipher_vault', 'steganography'],
      fallbackFileName: exportName.timestampedFallback(embed.outputExtension),
    );
    return (result: saved, exportName: exportName);
  }

  Future<void> _adoptTextCarrierSave({
    required ToolboxPickerSaveResult saveResult,
    required SteganographyExportName exportName,
    required Uint8List result,
    required ToolboxSteganographyEmbedResult embed,
    required int saveLease,
  }) async {
    bool isCurrent() =>
        steganographyCanAdoptStegoSaveResult(saveLease) &&
        identical(steganographyOutputBytes, result) &&
        identical(steganographyEmbedResult, embed);
    if (!isCurrent()) return;
    final displayedName = saveResult.displayedName;
    if (displayedName == null) {
      if (steganographyExportFingerprintFile) {
        await steganographySaveFingerprintAfterCarrier(
          embed.fingerprint,
          exportName: exportName,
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
    setState(() => steganographySavedPath = displayedName);
    if (steganographyLocalStegoVaultEnabled) {
      await steganographyRecordLocalStegoCarrier(
        fingerprint: embed.fingerprint,
        saveLease: saveLease,
        sourceIsCurrent: () =>
            identical(steganographyOutputBytes, result) &&
            identical(steganographyEmbedResult, embed),
      );
    }
    if (steganographyExportFingerprintFile && isCurrent()) {
      await steganographySaveFingerprintAfterCarrier(
        embed.fingerprint,
        exportName: exportName,
        saveLease: saveLease,
      );
    }
  }

  @override
  Future<bool> steganographyConfirmCarrierSourceAction({
    required String titleKey,
    required String bodyKey,
    required String actionKey,
    required Key dialogKey,
  }) async {
    return await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => PopScope(
            canPop: false,
            child: AlertDialog(
              key: dialogKey,
              title: Text(cryptoToolText(dialogContext, titleKey)),
              content: Text(cryptoToolText(dialogContext, bodyKey)),
              actions: <Widget>[
                TextButton(
                  onPressed: () => Navigator.of(dialogContext).pop(false),
                  child: Text(cryptoToolText(dialogContext, 'cancel')),
                ),
                FilledButton(
                  onPressed: () => Navigator.of(dialogContext).pop(true),
                  child: Text(cryptoToolText(dialogContext, actionKey)),
                ),
              ],
            ),
          ),
        ) ??
        false;
  }
}
