import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageLocalManagement<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyPickFingerprintFile() async {
    CryptoPickedFile? pendingFile;
    try {
      final picked = await steganographyPickStegoFilePurposeBound(
        purpose: 'steganography-fingerprint-import',
        maxBytes: 64 * 1024,
        allowedExtensions: const <String>['cvtfp'],
      );
      if (picked == null) {
        return;
      }
      final file = picked.file;
      final operationEpoch = picked.operationEpoch;
      pendingFile = file;
      final bytes = file.bytes;
      final fingerprint = ToolboxSteganographyService.parseFingerprintBytes(
        bytes,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyExpectedFingerprint = fingerprint;
        steganographyExpectedFingerprintName = file.name;
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.stego.fingerprint_loaded',
        );
        steganographyError = null;
      });
      final source = steganographySourceBytes;
      if (source != null) {
        await steganographyVerifyExpectedFingerprint(
          source,
          operationEpoch: operationEpoch,
        );
      } else if (steganographySourceFilePath != null) {
        await steganographyVerifyExpectedFileFingerprint(
          operationEpoch: operationEpoch,
        );
      }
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
          'toolbox.crypto.stego.fingerprint_load_failed',
          params: <String, Object?>{
            'error': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      wipeCryptoBytes(pendingFile?.bytes);
    }
  }

  @override
  Future<bool> steganographyVerifyExpectedFingerprint(
    Uint8List source, {
    required int operationEpoch,
  }) async {
    final expected = steganographyExpectedFingerprint;
    if (expected == null) {
      return true;
    }
    var actual = identical(source, steganographySourceBytes)
        ? steganographySourceFingerprint
        : null;
    if (actual == null) {
      actual = await steganographyComputeAdmittedCarrierFingerprint(
        source,
        operationEpoch: operationEpoch,
      );
      final completedActual = actual;
      if (steganographyIsOperationCurrent(operationEpoch) &&
          identical(source, steganographySourceBytes)) {
        steganographySourceFingerprint = completedActual;
        steganographySourceFailureKey = steganographyFailureKeyForFingerprint(
          completedActual,
        );
      }
    }
    final completedActual = actual;
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return false;
    }
    final matched =
        expected.byteLength == completedActual.byteLength &&
        expected.sha256Hex == completedActual.sha256Hex;
    if (matched) {
      return true;
    }
    setState(() {
      steganographyError = cryptoToolText(
        context,
        'toolbox.crypto.stego.fingerprint_mismatch',
      );
    });
    return false;
  }

  @override
  Future<bool> steganographyVerifyExpectedFileFingerprint({
    required int operationEpoch,
  }) async {
    final path = steganographySourceFilePath;
    if (path == null) return false;
    final expected = steganographyExpectedFingerprint;
    if (expected == null) return true;
    final actual = await ToolboxSteganographyService().fingerprintIsoBmffFile(
      sourcePath: path,
      mediaKind: steganographyMediaKind,
    );
    if (!steganographyIsOperationCurrent(operationEpoch)) return false;
    steganographySourceFingerprint = actual;
    steganographySourceFailureKey = steganographyFailureKeyForFingerprint(
      actual,
    );
    final matched =
        expected.byteLength == actual.byteLength &&
        expected.sha256Hex == actual.sha256Hex;
    if (!matched) {
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'toolbox.crypto.stego.fingerprint_mismatch',
        );
      });
    }
    return matched;
  }

  @override
  String steganographyFingerprintBaseName() {
    final name =
        steganographySourceName ?? steganographyFileName ?? 'stego_media';
    final baseName = path.basenameWithoutExtension(name).trim();
    return baseName.isEmpty ? 'stego_media' : baseName;
  }

  @override
  bool steganographyIsCurrentStegoFingerprint(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) {
    return identical(steganographyEmbedResult?.fingerprint, fingerprint) ||
        identical(steganographyFileEmbedResult?.fingerprint, fingerprint) ||
        identical(steganographyFilePathEmbedResult?.fingerprint, fingerprint);
  }

  @override
  Future<void> steganographyRecordLocalStegoCarrier({
    required ToolboxSteganographyCarrierFingerprint fingerprint,
    required int saveLease,
    required bool Function() sourceIsCurrent,
  }) async {
    if (!steganographyLocalStegoVaultAvailable) {
      return;
    }
    try {
      await steganographyLocalStegoIndex.recordCarrier(
        sha256Hex: fingerprint.sha256Hex,
        byteLength: fingerprint.byteLength,
      );
    } on Object {
      // Local recognition is advisory; export must not fail because of it.
      if (steganographyCanAdoptStegoSaveResult(saveLease) &&
          sourceIsCurrent()) {
        setState(() {
          steganographyError = cryptoToolText(
            context,
            'toolbox.crypto.stego.local_vault_record_failed',
          );
        });
      }
    }
  }

  @override
  Future<void> steganographyClearLocalStegoVault() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    if (!steganographyLocalStegoVaultAvailable) {
      setState(() {
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.stego.local_vault_clear_empty',
        );
      });
      return;
    }
    setState(() {
      steganographyBusy = true;
      steganographyError = null;
    });
    try {
      final removed = await steganographyLocalStegoIndex.clear();
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyLocalStegoVaultEnabled = false;
        steganographyStatusMessage = cryptoToolText(
          context,
          removed
              ? 'toolbox.crypto.stego.local_vault_cleared'
              : 'toolbox.crypto.stego.local_vault_clear_empty',
        );
      });
    } on Object {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'toolbox.crypto.stego.local_vault_clear_failed',
        );
      });
    } finally {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }

  @override
  Future<bool> steganographyLookupLocalStegoCarrier(
    ToolboxSteganographyCarrierFingerprint fingerprint, {
    required int operationEpoch,
  }) async {
    if (!steganographyLocalStegoVaultAvailable) {
      return false;
    }
    try {
      return await steganographyLocalStegoIndex.recognizesCarrier(
        sha256Hex: fingerprint.sha256Hex,
        byteLength: fingerprint.byteLength,
      );
    } on Object {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() {
          steganographyError = cryptoToolText(
            context,
            'toolbox.crypto.stego.local_vault_lookup_failed',
          );
        });
      }
      return false;
    }
  }

  @override
  Future<void> steganographyShowRevealedTextDialog(
    String text, {
    required int operationEpoch,
  }) async {
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    steganographyRevealedTextDialogOpen = true;
    try {
      await showDialog<void>(
        context: context,
        builder: (dialogContext) {
          final size = MediaQuery.sizeOf(dialogContext);
          return AlertDialog(
            title: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.stego.reveal_text_dialog_title',
              ),
            ),
            content: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: 560,
                maxHeight: math.max(180.0, size.height * 0.55),
              ),
              child: SingleChildScrollView(
                child: CipherVaultSensitiveText(
                  text,
                  key: const ValueKey<String>(
                    'life_stego_revealed_text_dialog',
                  ),
                ),
              ),
            ),
            actions: <Widget>[
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(),
                child: Text(cryptoToolText(dialogContext, 'close')),
              ),
              FilledButton.icon(
                onPressed: () async {
                  final copied = await steganographyClipboardClearer
                      .copyWithConsent(
                        context: dialogContext,
                        text: text,
                        contentClass:
                            ToolboxClipboardContentClass.recoveredPlaintext,
                        isCurrent: () =>
                            steganographyIsOperationCurrent(operationEpoch) &&
                            dialogContext.mounted,
                      );
                  if (!copied || !dialogContext.mounted) {
                    return;
                  }
                  ScaffoldMessenger.of(dialogContext).showSnackBar(
                    SnackBar(
                      content: Text(
                        cryptoToolText(
                          dialogContext,
                          'toolbox.crypto.stego.reveal_text_copied',
                        ),
                      ),
                    ),
                  );
                },
                icon: const Icon(Icons.copy_rounded),
                label: Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.stego.reveal_text_copy',
                  ),
                ),
              ),
            ],
          );
        },
      );
    } finally {
      steganographyRevealedTextDialogOpen = false;
    }
  }
}
