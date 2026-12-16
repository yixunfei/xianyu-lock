import '../../../i18n/app_i18n.dart';

import 'dart:convert';

import 'package:flutter/material.dart';

import '../../../services/toolbox_secure_clipboard.dart';
import '../../../features/secure_communication/communication_artifacts.dart';

/// Transfers only the public envelope, never a native secret or exchange key.
final class SecureCommunicationExportControls extends StatelessWidget {
  const SecureCommunicationExportControls({
    required this.artifact,
    required this.enabled,
    required this.run,
    required this.isCurrent,
    this.save,
    this.clipboard,
    this.openSteganography,
    this.onCompleted,
    super.key,
  });

  final SecureCommunicationArtifact artifact;
  final bool enabled;
  final Future<void> Function(Future<void> Function()) run;
  final bool Function() isCurrent;
  final Future<void> Function()? save;
  final ToolboxSecureClipboardClient? clipboard;
  final Future<void> Function()? openSteganography;
  final ValueChanged<CommunicationOperationCompletion>? onCompleted;

  @override
  Widget build(BuildContext context) => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      if (save case final saveAction?)
        OutlinedButton.icon(
          key: const ValueKey('secure_durable_export'),
          onPressed: enabled ? () => run(saveAction) : null,
          icon: const Icon(Icons.download_outlined),
          label: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.export_controls.export_communication_file',
            ),
          ),
        ),
      IconButton.outlined(
        key: const ValueKey('secure_durable_copy'),
        onPressed: enabled ? () => run(() => _copy(context)) : null,
        tooltip: AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.export_controls.copy_communication_ciphertext',
        ),
        icon: const Icon(Icons.copy_outlined),
      ),
      if (openSteganography != null)
        OutlinedButton.icon(
          key: const ValueKey('secure_durable_export_steganography'),
          onPressed: enabled ? () => run(openSteganography!) : null,
          icon: const Icon(Icons.image_outlined),
          label: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.export_controls.open_image_steganography',
            ),
          ),
        ),
    ],
  );

  Future<void> _copy(BuildContext context) async {
    final client = clipboard ?? toolboxSecureClipboardClient;
    try {
      final text = utf8.decode(artifact.encode());
      final capabilities = await client.probeCapabilities();
      if (!context.mounted || !isCurrent()) {
        throw CommunicationOperationIssue.cancelled;
      }
      const ttl = Duration(seconds: 30);
      final requestId = client.createRequestId();
      // This envelope is already encrypted and explicitly exported by the user.
      final result = capabilities.platformHintsAvailable
          ? await client.writeWithPlatformHints(
              text: text,
              ttl: ttl,
              requestId: requestId,
              capabilities: capabilities,
            )
          : await client.writeOrdinaryOwned(
              text: text,
              ttl: ttl,
              requestId: requestId,
              capabilities: capabilities,
            );
      if (!context.mounted || !isCurrent()) {
        if (result.ownership case final ownership?) {
          await client.clearOwned(ownership);
        }
        throw CommunicationOperationIssue.cancelled;
      }
      final message = switch (result.status) {
        ToolboxClipboardWriteStatus.writtenWithPlatformHints ||
        ToolboxClipboardWriteStatus.writtenOrdinary =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.export_controls.communication_ciphertext_copied_clears_after_30_seconds',
          ),
        ToolboxClipboardWriteStatus.knownNotWritten =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.export_controls.copy_failed_retry_or_export_the_communication',
          ),
        ToolboxClipboardWriteStatus.indeterminate =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.export_controls.copy_outcome_unknown_check_the_clipboard_or',
          ),
      };
      _show(context, message);
      switch (result.status) {
        case ToolboxClipboardWriteStatus.knownNotWritten:
          throw CommunicationOperationIssue.copyFailed;
        case ToolboxClipboardWriteStatus.indeterminate:
          throw CommunicationOperationIssue.copyIndeterminate;
        case ToolboxClipboardWriteStatus.writtenWithPlatformHints:
        case ToolboxClipboardWriteStatus.writtenOrdinary:
          onCompleted?.call(CommunicationOperationCompletion.copied);
      }
    } on CommunicationOperationIssue {
      rethrow;
    } on ToolboxSecureClipboardException catch (error) {
      if (!context.mounted || !isCurrent()) {
        throw CommunicationOperationIssue.cancelled;
      }
      _show(
        context,
        error.code == ToolboxSecureClipboardErrorCode.textTooLarge
            ? AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.status.clipboard_capacity',
              )
            : AppI18n(Localizations.localeOf(context).languageCode)
                  .t('toolbox.crypto.secure_communication.status.copy_failed'),
      );
      throw error.code == ToolboxSecureClipboardErrorCode.textTooLarge
          ? CommunicationOperationIssue.clipboardCapacity
          : CommunicationOperationIssue.copyFailed;
    } on Object {
      if (context.mounted && isCurrent()) {
        _show(
          context,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.export_controls.copy_failed_retry',
          ),
        );
      }
      throw CommunicationOperationIssue.copyFailed;
    }
  }

  void _show(BuildContext context, String message) {
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }
}
