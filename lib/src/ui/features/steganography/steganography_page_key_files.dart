import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageKeyFiles<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyPickKeyFile() async {
    final pendingEntries = <SteganographyKeyFileEntry>[];
    var materializedInputs = const <ToolboxCryptoKeyFileInput>[];
    try {
      final interaction = steganographyOpenPickerCoordinator.begin(
        purpose: 'steganography-key-files',
      );
      materializedInputs = await pickCryptoKeyFileInputs(
        interactionCoordinator: steganographyOpenPickerCoordinator,
        interaction: interaction,
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeoutForTesting,
        adoptionTimeout: widget.openPickerAdoptionTimeoutForTesting,
      );
      if (materializedInputs.isEmpty) {
        return;
      }
      if (!await steganographyOperationEpoch.waitUntilActive() || !mounted) {
        wipeCryptoKeyFileInputs(materializedInputs);
        materializedInputs = const <ToolboxCryptoKeyFileInput>[];
        return;
      }
      final operationEpoch = steganographyOperationEpoch.begin();
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        wipeCryptoKeyFileInputs(materializedInputs);
        materializedInputs = const <ToolboxCryptoKeyFileInput>[];
        return;
      }
      final entries = pendingEntries;
      for (final input in materializedInputs) {
        entries.add(SteganographyKeyFileEntry.adopt(input));
      }
      if (entries.isEmpty) {
        return;
      }
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        for (final entry in entries) {
          wipeStegoKeyFileEntry(entry);
        }
        return;
      }
      final prepared = await steganographyPrepareKeyFileEntries(
        entries,
        operationEpoch: operationEpoch,
      );
      setState(() {
        steganographyAdoptPreparedKeyFileEntries(entries, prepared);
        steganographyUseKeyFiles = true;
        steganographySavedPath = null;
        steganographyStatusMessage = null;
        steganographyError = null;
      });
    } on ToolboxSecurityWorkCancelledException {
      wipeCryptoKeyFileInputs(materializedInputs);
      return;
    } catch (error) {
      wipeCryptoKeyFileInputs(materializedInputs);
      for (final entry in pendingEntries) {
        wipeStegoKeyFileEntry(entry);
      }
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
          'cipher_vault.ui.failed_to_pick_key_file.bfbd8e09ee',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      wipeCryptoKeyFileInputs(materializedInputs);
    }
  }

  @override
  Future<void> steganographyShowKeyFileDialog() async {
    await showDialog<void>(
      context: context,
      builder: (dialogContext) {
        return AlertDialog(
          title: Text(
            cryptoToolText(
              context,
              'cipher_vault.ui.generate_key_file.06f29dbbe70e',
            ),
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              TextField(
                key: const ValueKey<String>('life_crypto_key_file_length'),
                controller: steganographyKeyFileLengthController,
                keyboardType: TextInputType.number,
                decoration: InputDecoration(
                  border: const OutlineInputBorder(),
                  labelText: cryptoToolText(
                    context,
                    'cipher_vault.ui.bytes.ac32cd01a7f2',
                  ),
                  helperText: cryptoToolText(
                    context,
                    'cipher_vault.ui.recommended_at_least_256_bytes_range.d52faaf90aec',
                  ),
                ),
              ),
            ],
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(cryptoToolText(context, 'cancel')),
            ),
            FilledButton.icon(
              onPressed: () async {
                Navigator.of(dialogContext).pop();
                await steganographyGenerateKeyFile();
              },
              icon: const Icon(Icons.casino_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'cipher_vault.ui.generate.5b935d8599b2',
                ),
              ),
            ),
          ],
        );
      },
    );
  }

  @override
  Future<void> steganographyGenerateKeyFile() async {
    if (!steganographyOperationEpoch.isActive) {
      return;
    }
    final operationEpoch = steganographyOperationEpoch.capture();
    final length = int.tryParse(
      steganographyKeyFileLengthController.text.trim(),
    );
    if (length == null) {
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.key_file_length_must_be_a_number.d99d926bec5a',
        );
      });
      return;
    }
    if (length < ToolboxCryptoService.minKeyFileBytes ||
        length > ToolboxCryptoService.maxKeyFileBytes) {
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.key_file_generation_failed.0330236fb2',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(
              context,
              const ToolboxCryptoException(
                'Key file length must be between 32 bytes and 1 MB.',
              ),
            ),
          },
        );
      });
      return;
    }
    if (!await confirmKeyFileLengthRisk(context, length) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    ToolboxCryptoKeyFileResult? generated;
    SteganographyKeyFileEntry? pendingEntry;
    try {
      final generatedResult = await _generateKeyFileBytes(
        length: length,
        operationEpoch: operationEpoch,
      );
      generated = generatedResult;
      final entry = SteganographyKeyFileEntry(
        name: generatedResult.fileName,
        bytes: generatedResult.bytes,
      );
      pendingEntry = entry;
      final entries = <SteganographyKeyFileEntry>[entry];
      final prepared = await steganographyPrepareKeyFileEntries(
        entries,
        operationEpoch: operationEpoch,
      );
      setState(() {
        steganographyAdoptPreparedKeyFileEntries(entries, prepared);
        pendingEntry = null;
        steganographyUseKeyFiles = true;
        steganographySavedPath = null;
        steganographyStatusMessage = null;
        steganographyError = null;
      });
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.key_file_generation_failed.0330236fb2',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      final unadopted = pendingEntry;
      if (unadopted != null) {
        wipeStegoKeyFileEntry(unadopted);
      }
      wipeCryptoBytes(generated?.bytes);
    }
  }

  Future<ToolboxCryptoKeyFileResult> _generateKeyFileBytes({
    required int length,
    required int operationEpoch,
  }) async {
    final timestamp = DateTime.now().millisecondsSinceEpoch;
    final cancellation = steganographyBeginStegoAdmission();
    try {
      final spec = buildKeyFileGenerationWorkSpec(
        operationId: nextStegoAdmissionOperationId('keyfile-generate'),
        length: length,
      );
      validateStegoPermanentFit(
        steganographyAdmissionController,
        <ToolboxSecurityWorkSpec>[spec],
      );
      return await steganographyScheduleStegoStage<ToolboxCryptoKeyFileResult>(
        spec: spec,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        body: () => compute(
          runGenerateRandomKeyFile,
          CryptoRandomKeyFileRequest(
            length: length,
            fileName: 'cipher_vault_key_${length}b_$timestamp.bin',
          ),
        ),
        disposeCancelledResult: (result) => wipeCryptoBytes(result.bytes),
      );
    } finally {
      steganographyFinishStegoAdmission(cancellation);
    }
  }

  @override
  Future<void> steganographySaveKeyFile() async {
    final bytes = steganographyKeyFileBytes;
    if (bytes == null) {
      return;
    }
    final saveLease = steganographyBeginStegoSaveLease();
    // Key files are capped at 1 MiB, so use a short-lived export copy. This
    // lets the page retain its canonical key while every save-owned byte is
    // deterministically wiped in finally without creating a large carrier
    // duplicate on low-memory devices.
    final exportBytes = Uint8List.fromList(bytes);
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
    });
    try {
      final fileName = steganographyKeyFileName ?? 'cipher_vault_keyfile.bin';
      final result = await steganographySaveStegoBytesPurposeBound(
        saveLease: saveLease,
        purpose: 'steganography-key-file-export',
        dialogTitle: cryptoToolText(
          context,
          'cipher_vault.ui.save_key_file.b4a521515a1f',
        ),
        fileName: fileName,
        extension: 'bin',
        bytes: exportBytes,
        fallbackSegments: <String>['cipher_vault', 'keys'],
        fallbackFileName: fileName,
      );
      if (result.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        return;
      }
      if (result.outcome == ToolboxPickerSaveOutcome.indeterminate) {
        steganographyRecordSaveIndeterminate();
        return;
      }
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !identical(steganographyKeyFileBytes, bytes)) {
        return;
      }
      final displayedName = result.displayedName;
      if (displayedName == null) {
        setState(() {
          steganographyStatusMessage = cryptoToolText(
            context,
            'cipher_vault.ui.browser_download_started_check_your.b28d392515b4',
          );
        });
        return;
      }
      setState(() => steganographySavedPath = displayedName);
    } catch (error) {
      if (!steganographyCanAdoptStegoSaveResult(saveLease) ||
          !identical(steganographyKeyFileBytes, bytes)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.save_key_file_failed.011bfe5571',
          params: <String, Object?>{
            'error': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      wipeCryptoBytes(exportBytes);
      steganographyFinishStegoSaveLease(saveLease);
    }
  }
}
