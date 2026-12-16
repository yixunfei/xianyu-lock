import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageCarrierManagement<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyExportRevealedCarrierCopy() async {
    final source = steganographySourceBytes;
    final fingerprint = steganographySourceFingerprint;
    if (source == null ||
        fingerprint == null ||
        (steganographyRevealResult == null &&
            steganographyFileRevealResult == null)) {
      return;
    }
    final confirmed = await steganographyConfirmCarrierSourceAction(
      titleKey: 'toolbox.crypto.stego.export_carrier_risk_title',
      bodyKey: 'toolbox.crypto.stego.export_carrier_risk_body',
      actionKey: 'toolbox.crypto.stego.export_carrier_confirm',
      dialogKey: const ValueKey<String>('life_stego_export_carrier_dialog'),
    );
    if (!confirmed ||
        !mounted ||
        !identical(steganographySourceBytes, source) ||
        !identical(steganographySourceFingerprint, fingerprint)) {
      return;
    }

    final saveLease = steganographyBeginStegoSaveLease();
    steganographyBorrowStegoBuffer(source);
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
    });
    try {
      final sourceName = steganographySourceName ?? 'stego_media';
      final baseName = path.basenameWithoutExtension(sourceName).trim();
      final extension =
          ToolboxSteganographyService.cleanExtension(
            steganographySourceExtension,
          ) ??
          (steganographyMediaKind == ToolboxSteganographyMediaKind.image
              ? 'png'
              : steganographyMediaKind == ToolboxSteganographyMediaKind.audio
              ? 'wav'
              : 'mp4');
      final safeBaseName = baseName.isEmpty ? 'stego_media' : baseName;
      final result = await steganographySaveStegoBytesPurposeBound(
        saveLease: saveLease,
        purpose: 'steganography-authenticated-carrier-copy-export',
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.stego.export_carrier_copy',
        ),
        fileName: '${safeBaseName}_carrier_copy.$extension',
        extension: extension,
        bytes: source,
        fallbackSegments: const <String>[
          'cipher_vault',
          'steganography',
          'carrier_copies',
        ],
        fallbackFileName:
            '${safeBaseName}_carrier_copy_${DateTime.now().millisecondsSinceEpoch}.$extension',
      );
      if (result.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (result.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        steganographyRecordSaveIndeterminate();
        return;
      }
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !identical(steganographySourceBytes, source) ||
          !identical(steganographySourceFingerprint, fingerprint)) {
        return;
      }
      setState(() {
        steganographySavedPath = result.displayedName;
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.stego.export_carrier_complete',
        );
      });
    } catch (error) {
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !identical(steganographySourceBytes, source)) {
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
      steganographyReleaseStegoBuffer(source);
      steganographyFinishStegoSaveLease(saveLease);
    }
  }

  @override
  Future<void> steganographyDeleteOriginalCarrier() async {
    final source = steganographySourceBytes;
    final sourcePath = steganographySourcePath;
    final fingerprint = steganographySourceFingerprint;
    if (!steganographyCanDeleteOriginalCarrier ||
        source == null ||
        sourcePath == null ||
        fingerprint == null) {
      return;
    }
    final confirmed = await steganographyConfirmCarrierSourceAction(
      titleKey: 'toolbox.crypto.stego.delete_source_title',
      bodyKey: 'toolbox.crypto.stego.delete_source_body',
      actionKey: 'toolbox.crypto.stego.delete_source_confirm',
      dialogKey: const ValueKey<String>('life_stego_delete_source_dialog'),
    );
    if (!confirmed ||
        !mounted ||
        !identical(steganographySourceBytes, source) ||
        steganographySourcePath != sourcePath ||
        !identical(steganographySourceFingerprint, fingerprint)) {
      return;
    }

    steganographyInvalidateStegoSaveLease();
    steganographySavePickerCoordinator.reset();
    final operationEpoch = steganographyOperationEpoch.begin();
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
    });
    final provider =
        widget.secureFileHandleProviderForTesting ??
        const ToolboxPlatformSecureFileHandleProvider();
    ToolboxSecureFileCapture? capture;
    try {
      if (await provider.support() !=
          ToolboxSecureFileHandleSupport.supported) {
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.unavailable,
          'Secure source deletion is unavailable.',
        );
      }
      capture = await provider.captureExisting(
        absolutePath: sourcePath,
        expectedLength: fingerprint.byteLength,
        expectedSha256Hex: fingerprint.sha256Hex,
      );
      if (!steganographyIsOperationCurrent(operationEpoch) ||
          !identical(steganographySourceBytes, source) ||
          steganographySourcePath != sourcePath ||
          !identical(steganographySourceFingerprint, fingerprint)) {
        return;
      }
      final outcome = await provider.unlinkCaptured(capture: capture);
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      ui.Image? oldSource;
      setState(() {
        oldSource = steganographyDetachCarrierState();
        if (outcome == ToolboxSecureFileUnlinkOutcome.unlinkedDurable) {
          steganographyStatusMessage = cryptoToolText(
            context,
            'toolbox.crypto.stego.delete_source_complete',
          );
        } else {
          steganographyError = cryptoToolText(
            context,
            'toolbox.crypto.stego.delete_source_indeterminate',
          );
        }
      });
      oldSource?.dispose();
    } catch (_) {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'toolbox.crypto.stego.delete_source_failed',
        );
      });
    } finally {
      await _releaseCarrierCapture(provider, capture);
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }

  Future<void> _releaseCarrierCapture(
    ToolboxSecureFileHandleProvider provider,
    ToolboxSecureFileCapture? capture,
  ) async {
    if (capture == null || capture.isClosed) return;
    try {
      await provider.releaseCaptured(capture);
    } on Object {
      // The source mutation result remains authoritative.
    }
  }
}
