import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPagePickerIo<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyPickCryptoFile() async {
    await steganographyPickAnyFile(
      purpose: 'steganography-secret-file',
      maxBytes: ToolboxSteganographyService.maxSecretFileBytes,
      onPicked: (file, bytes) {
        steganographyWipeStegoBuffer(steganographyFileBytes);
        steganographyFileName = file.name;
        steganographyFileExtension = file.extension;
        steganographyFileBytes = bytes;
        steganographyClearFileResults();
      },
      errorZh: '选择文件失败',
      errorEn: 'Failed to pick file',
    );
  }

  @override
  Future<void> steganographyPickCoverCryptoFile() async {
    await steganographyPickAnyFile(
      purpose: 'steganography-cover-file',
      maxBytes: ToolboxSteganographyService.maxSecretFileBytes,
      onPicked: (file, bytes) {
        steganographyWipeStegoBuffer(steganographyCoverFileBytes);
        steganographyCoverFileName = file.name;
        steganographyCoverFileExtension = file.extension;
        steganographyCoverFileBytes = bytes;
        steganographyClearFileResults();
      },
      errorZh: '选择表层文件失败',
      errorEn: 'Failed to pick cover file',
    );
  }

  @override
  Future<void> steganographyPickHashFile() async {
    await steganographyPickAnyFile(
      purpose: 'steganography-hash-file',
      maxBytes: ToolboxCryptoService.maxPlainBytes,
      onPicked: (file, bytes) {
        steganographyWipeStegoBuffer(steganographyFileBytes);
        steganographyFileName = file.name;
        steganographyFileExtension = file.extension;
        steganographyFileBytes = bytes;
        steganographyHashResult = null;
        steganographySavedPath = null;
        steganographyStatusMessage = null;
        steganographyError = null;
      },
      errorZh: '选择文件失败',
      errorEn: 'Failed to pick file',
    );
  }

  @override
  Future<void> steganographyPickAnyFile({
    required String purpose,
    required int maxBytes,
    required void Function(CryptoPickedFile file, Uint8List bytes) onPicked,
    required String errorZh,
    required String errorEn,
  }) async {
    CryptoPickedFile? pendingFile;
    try {
      final picked = await steganographyPickStegoFilePurposeBound(
        purpose: purpose,
        maxBytes: maxBytes,
      );
      if (picked == null) {
        return;
      }
      final file = picked.file;
      final operationEpoch = picked.operationEpoch;
      pendingFile = file;
      final bytes = file.bytes;
      if (bytes.isEmpty) {
        return;
      }
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        wipeCryptoBytes(bytes);
        return;
      }
      setState(() {
        onPicked(file, bytes);
      });
      pendingFile = null;
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      if (!mounted || !steganographyOperationEpoch.isActive) {
        return;
      }
      final operationEpoch = steganographyOperationEpoch.begin();
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.text.9286016a39',
          params: <String, Object?>{
            'errorZh': errorZh,
            'p1': steganographyFriendlyError(context, error),
            'errorEn': errorEn,
          },
        );
      });
    } finally {
      wipeCryptoBytes(pendingFile?.bytes);
    }
  }

  @override
  int steganographyMaxMediaPickBytes(ToolboxSteganographyMediaKind kind) {
    return switch (kind) {
      ToolboxSteganographyMediaKind.image =>
        ToolboxSteganographyService.maxImageCarrierBytes,
      ToolboxSteganographyMediaKind.audio ||
      ToolboxSteganographyMediaKind.video =>
        ToolboxSteganographyService.maxTailCarrierBytes,
    };
  }

  @override
  Future<ToolboxPickerSaveResult> steganographySaveStegoBytesPurposeBound({
    required int saveLease,
    required String purpose,
    required String dialogTitle,
    required String fileName,
    required String extension,
    required Uint8List bytes,
    required List<String> fallbackSegments,
    required String fallbackFileName,
  }) {
    return saveCryptoBytesPurposeBound(
      interactionCoordinator: steganographySavePickerCoordinator,
      useAndroidDocumentSave: true,
      purpose: purpose,
      dialogTitle: dialogTitle,
      fileName: fileName,
      extension: extension,
      bytes: bytes,
      fallbackSegments: fallbackSegments,
      fallbackFileName: fallbackFileName,
      // A save lease survives only the controlled picker soft boundary. New
      // saves, reset, hard lifecycle boundaries, and dispose revoke it.
      isCurrent: () => steganographyOwnsStegoSaveLease(saveLease),
      pickerForTesting: widget.savePickerForTesting,
      localSaveForTesting: widget.localSaveForTesting,
      platformWritesBytesForTesting: widget.platformWritesSaveBytesForTesting,
      webDownloadForTesting: widget.webDownloadForTesting,
      pickerTimeout: widget.savePickerTimeoutForTesting,
      adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
    );
  }

  @override
  void steganographyRecordSaveIndeterminate() {
    steganographyPendingSaveIndeterminate = true;
    steganographyPresentPendingSaveIndeterminateIfReady();
  }

  @override
  void steganographyPresentPendingSaveIndeterminateIfReady() {
    if (!steganographyPendingSaveIndeterminate ||
        !mounted ||
        !steganographyOperationEpoch.isActive ||
        steganographyActiveStegoSaveLease != null) {
      return;
    }
    steganographyPendingSaveIndeterminate = false;
    setState(() {
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = cryptoToolText(
        context,
        'toolbox.crypto.common.export_indeterminate',
      );
      steganographyBusy = false;
    });
  }

  @override
  Future<bool> steganographyConfirmCarrierOverwriteOnce() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) {
        final colorScheme = Theme.of(dialogContext).colorScheme;
        return AlertDialog(
          key: const ValueKey<String>('life_stego_overwrite_confirm_dialog'),
          title: Row(
            children: <Widget>[
              Icon(Icons.warning_amber_rounded, color: colorScheme.error),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.stego.overwrite_confirm_title',
                  ),
                ),
              ),
            ],
          ),
          content: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.stego.overwrite_confirm_body',
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(cryptoToolText(dialogContext, 'cancel')),
            ),
            FilledButton(
              key: const ValueKey<String>(
                'life_stego_overwrite_confirm_action',
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(
                cryptoToolText(
                  dialogContext,
                  'toolbox.crypto.stego.overwrite_confirm_action',
                ),
              ),
            ),
          ],
        );
      },
    );
    return confirmed ?? false;
  }

  @override
  Future<bool> steganographyConfirmCapacityMode(
    ToolboxSteganographyCapacityCheck capacity, {
    required int operationEpoch,
  }) async {
    if (!capacity.requiresCapacityModeConfirmation) {
      return true;
    }
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return false;
    }
    final estimated = capacity.estimatedOutputBytes;
    final outputSize = estimated == null
        ? '—'
        : steganographyFormatBytes(estimated);
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) {
        final colorScheme = Theme.of(dialogContext).colorScheme;
        return AlertDialog(
          key: const ValueKey<String>('life_stego_capacity_mode_dialog'),
          title: Row(
            children: <Widget>[
              Icon(Icons.visibility_outlined, color: colorScheme.error),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.stego.capacity_mode_confirm_title',
                  ),
                ),
              ),
            ],
          ),
          content: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.stego.capacity_mode_confirm_body',
              params: <String, Object?>{'outputSize': outputSize},
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(cryptoToolText(dialogContext, 'cancel')),
            ),
            FilledButton(
              key: const ValueKey<String>(
                'life_stego_capacity_mode_confirm_action',
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(
                cryptoToolText(
                  dialogContext,
                  'toolbox.crypto.stego.capacity_mode_confirm_action',
                ),
              ),
            ),
          ],
        );
      },
    );
    return confirmed == true && steganographyIsOperationCurrent(operationEpoch);
  }

  @override
  Future<bool> steganographyConfirmHighCostRevealLocator(
    ToolboxSteganographyLocatorReadPlan plan, {
    required int operationEpoch,
  }) async {
    if (plan.locatorStrength == ToolboxSteganographyLocatorStrength.standard) {
      return true;
    }
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return false;
    }
    final memory =
        (plan.locatorStrength.cryptoStrength.argon2WorkingMemoryBytes /
                (1024 * 1024))
            .toStringAsFixed(0);
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) {
        final colorScheme = Theme.of(dialogContext).colorScheme;
        return AlertDialog(
          key: const ValueKey<String>('life_stego_locator_cost_confirm_dialog'),
          title: Row(
            children: <Widget>[
              Icon(Icons.memory_rounded, color: colorScheme.error),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.stego.locator_cost_confirm_title',
                  ),
                ),
              ),
            ],
          ),
          content: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.stego.locator_cost_confirm_body',
              params: <String, Object?>{
                'memory': memory,
                'strength': plan.locatorStrength.id,
                'layer': steganographyRevealHiddenLayer
                    ? 'hidden'
                    : 'cover/single',
              },
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(cryptoToolText(dialogContext, 'cancel')),
            ),
            FilledButton(
              key: const ValueKey<String>(
                'life_stego_locator_cost_confirm_action',
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(
                cryptoToolText(
                  dialogContext,
                  'toolbox.crypto.stego.locator_cost_confirm_action',
                ),
              ),
            ),
          ],
        );
      },
    );
    return confirmed == true && steganographyIsOperationCurrent(operationEpoch);
  }

  @override
  Future<bool> steganographyConfirmHighCostPayloadKdf(
    ToolboxCryptoKdfResourceEstimate kdf, {
    required int operationEpoch,
  }) async {
    if (!kdf.requiresExplicitResourceConfirmation) {
      return true;
    }
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return false;
    }
    final memory = (kdf.estimatedMemoryBytes / (1024 * 1024)).toStringAsFixed(
      0,
    );
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) {
        final colorScheme = Theme.of(dialogContext).colorScheme;
        return AlertDialog(
          key: const ValueKey<String>('life_stego_payload_cost_confirm_dialog'),
          title: Row(
            children: <Widget>[
              Icon(Icons.memory_rounded, color: colorScheme.error),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.stego.payload_cost_confirm_title',
                  ),
                ),
              ),
            ],
          ),
          content: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.stego.payload_cost_confirm_body',
              params: <String, Object?>{
                'memory': memory,
                'memoryKib': kdf.memoryKib,
                'iterations': kdf.iterations,
                'parallelism': kdf.parallelism,
              },
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(cryptoToolText(dialogContext, 'cancel')),
            ),
            FilledButton(
              key: const ValueKey<String>(
                'life_stego_payload_cost_confirm_action',
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(cryptoToolText(dialogContext, 'continue')),
            ),
          ],
        );
      },
    );
    return confirmed == true && steganographyIsOperationCurrent(operationEpoch);
  }
}
