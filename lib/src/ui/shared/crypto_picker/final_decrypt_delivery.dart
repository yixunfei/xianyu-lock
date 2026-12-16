import 'dart:io';

import 'package:flutter/material.dart';

import '../../../services/toolbox_crypto_file_store.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../crypto_tool_widgets.dart';
import 'crypto_save_support.dart';

bool reachesDecryptionLimit(int maximum, int completed) =>
    maximum > 0 && completed + 1 >= maximum;

/// A destination is chosen before running the last permitted decryption.
/// Mobile path-only pickers cannot submit plaintext before authentication.
Future<String?> chooseFinalDecryptTarget({
  required BuildContext context,
  required ToolboxPickerInteractionCoordinator coordinator,
  required bool Function() isCurrent,
  required String fileName,
  required String extension,
  Future<String?> Function()? picker,
}) async {
  if (!isCurrent()) return null;
  final selection = await pickCryptoSavePathPurposeBound(
    interactionCoordinator: coordinator,
    purpose: 'last-decrypt-destination',
    dialogTitle: cryptoToolText(
      context,
      'toolbox.crypto.file.last_delivery_title',
    ),
    fileName: fileName,
    extension: extension,
    isCurrent: isCurrent,
    pickerForTesting: picker == null
        ? null
        : ({required dialogTitle, required fileName, required extension}) =>
              picker(),
  );
  if (!context.mounted ||
      !isCurrent() ||
      selection.outcome == ToolboxPickerSavePathOutcome.cancelledBeforeCommit) {
    return null;
  }
  if (selection.outcome == ToolboxPickerSavePathOutcome.selected) {
    final selected = selection.path!;
    if (!File(selected).isAbsolute ||
        await FileSystemEntity.type(selected, followLinks: false) !=
            FileSystemEntityType.notFound) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.targetAlreadyExists,
        'Select a new output file.',
      );
    }
    return isCurrent() ? selected : null;
  }
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(
        cryptoToolText(context, 'toolbox.crypto.file.last_delivery_title'),
      ),
      content: Text(
        cryptoToolText(context, 'toolbox.crypto.file.last_delivery_local'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: Text(cryptoToolText(context, 'toolbox.crypto.action.cancel')),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context, true),
          child: Text(
            cryptoToolText(context, 'toolbox.crypto.file.export_button'),
          ),
        ),
      ],
    ),
  );
  if (confirmed != true || !isCurrent()) return null;
  return uniqueCryptoFallbackPath(
    segments: const ['cipher_vault', 'files'],
    fileName: fileName,
    cancellationCheckpoint: () {
      if (!isCurrent()) throw const ToolboxSecurityWorkCancelledException();
    },
  );
}

/// Cleanup follows the write even when it fails, unless a hard boundary has
/// already revoked this operation and cleared the page itself.
Future<void> deliverFinalDecryption({
  required bool Function() isCurrent,
  required Future<void> Function() commit,
  required Future<void> Function(String messageKey) clear,
}) async {
  var key = 'toolbox.crypto.file.last_delivery_failed';
  try {
    if (!isCurrent()) return;
    await commit();
    key = 'toolbox.crypto.file.last_delivery_saved';
  } on ToolboxCryptoFileWriteException catch (error) {
    if (error.code == ToolboxCryptoFileWriteError.commitIndeterminate) {
      key = 'toolbox.crypto.common.export_indeterminate';
    }
  } on Object {
    // Export failures do not count as failed authentication attempts.
  } finally {
    if (isCurrent()) await clear(key);
  }
}
