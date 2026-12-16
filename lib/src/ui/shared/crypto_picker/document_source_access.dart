import 'package:flutter/material.dart';

import '../../../core/io/document_source_failure.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../crypto_tool_widgets.dart';

Future<T?> pickWithDocumentAccessRetry<T>(
  BuildContext context, {
  required ToolboxPickerInteractionCoordinator coordinator,
  required bool Function() isCurrent,
  required Future<T?> Function() pick,
}) async {
  try {
    return await pick();
  } on DocumentSourceFailure catch (error) {
    if (error != DocumentSourceFailure.documentAccessDenied) rethrow;
    final canRetry = coordinator.capturePendingAdmission();
    bool canUsePicker() =>
        context.mounted &&
        canRetry() &&
        coordinator.active == null &&
        isCurrent() &&
        ModalRoute.of(context)?.isCurrent != false;

    if (!canUsePicker()) return null;
    final retry = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.file.document_access_retry_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.file.document_access_retry_body',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(dialogContext, 'toolbox.crypto.common.cancel'),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(dialogContext, 'toolbox.crypto.common.continue'),
            ),
          ),
        ],
      ),
    );
    if (!canUsePicker()) return null;
    if (retry != true) rethrow;
    return pick();
  }
}

String documentSourceFailureTextKey(
  DocumentSourceFailure error,
) => switch (error) {
  DocumentSourceFailure.documentAccessDenied =>
    'toolbox.crypto.file.error.document_access_denied',
  DocumentSourceFailure.pickerUnavailable =>
    'toolbox.crypto.file.error.source_picker_unavailable',
  DocumentSourceFailure.pickerBusy =>
    'toolbox.crypto.file.error.source_picker_busy',
  DocumentSourceFailure.pickerTimedOut =>
    'toolbox.crypto.file.error.source_picker_timeout',
  DocumentSourceFailure.invalidSelection ||
  DocumentSourceFailure.wrongType => 'toolbox.crypto.file.error.source_invalid',
  DocumentSourceFailure.readFailed =>
    'toolbox.crypto.file.error.source_read_failed',
  DocumentSourceFailure.readTimedOut =>
    'toolbox.crypto.file.error.source_read_timeout',
  DocumentSourceFailure.cacheUnavailable =>
    'toolbox.crypto.file.error.source_cache_unavailable',
  DocumentSourceFailure.empty => 'toolbox.crypto.file.error.source_empty',
  DocumentSourceFailure.tooLarge =>
    'toolbox.crypto.file.error.source_too_large',
  DocumentSourceFailure.changed => 'toolbox.crypto.file.error.source_changed',
};
