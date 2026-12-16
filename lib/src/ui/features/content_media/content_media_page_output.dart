import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';
import 'content_media_output_export.dart';

mixin ContentMediaPageOutput<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<void> contentMediaShowRestoredTextDialog(String restoredText) async {
    await showDialog<void>(
      context: context,
      builder: (dialogContext) {
        final theme = Theme.of(dialogContext);
        return AlertDialog(
          title: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.content_media.text_restored_title',
            ),
          ),
          content: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 560, maxHeight: 360),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.content_media.text_restored_subtitle',
                  ),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
                const SizedBox(height: 12),
                Flexible(
                  child: Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: theme.colorScheme.surfaceContainerHighest
                          .withValues(alpha: 0.55),
                      borderRadius: BorderRadius.circular(16),
                      border: Border.all(
                        color: theme.colorScheme.outlineVariant,
                      ),
                    ),
                    child: SingleChildScrollView(
                      child: CipherVaultSensitiveText(
                        restoredText,
                        style: theme.textTheme.bodyMedium?.copyWith(
                          height: 1.35,
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(cryptoToolText(dialogContext, 'close')),
            ),
            FilledButton.icon(
              onPressed: () async {
                await contentMediaCopyRestoredText(restoredText);
                if (dialogContext.mounted) {
                  Navigator.of(dialogContext).pop();
                }
              },
              icon: const Icon(Icons.copy_rounded),
              label: Text(
                cryptoToolText(
                  dialogContext,
                  'toolbox.crypto.content_media.copy_text',
                ),
              ),
            ),
          ],
        );
      },
    );
  }

  @override
  Future<void> contentMediaCopyRestoredText(String restoredText) async {
    final operationEpoch = contentMediaOperationEpoch.begin();
    try {
      final copied = await contentMediaClipboardClearer.copyWithConsent(
        context: context,
        text: restoredText,
        contentClass: ToolboxClipboardContentClass.recoveredPlaintext,
        isCurrent: () => contentMediaIsOperationCurrent(operationEpoch),
      );
      if (!copied) {
        return;
      }
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        contentMediaClipboardClearer.clear();
        return;
      }
      setState(() {
        contentMediaError = null;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.content_media.text_copied',
        );
      });
    } catch (error) {
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        contentMediaError = cryptoToolText(
          context,
          'toolbox.crypto.content_media.text_copy_failed',
          params: <String, Object?>{
            'error': contentMediaFriendlyMediaError(error),
          },
        );
        contentMediaStatusMessage = null;
      });
    }
  }

  @override
  Future<void> contentMediaExportOutput() async {
    final bytes = contentMediaOutputBytes;
    final fileName = contentMediaOutputName;
    if (bytes == null || fileName == null) {
      return;
    }
    await _saveOutput(bytes, fileName, damage: false);
  }

  @override
  Future<void> contentMediaSaveDamageCopy(Uint8List bytes, String fileName) =>
      _saveOutput(bytes, fileName, damage: true);

  Future<void> _saveOutput(
    Uint8List bytes,
    String fileName, {
    required bool damage,
  }) async {
    final original = contentMediaOutputBytes;
    final originalName = contentMediaOutputName;
    final operationEpoch = contentMediaOperationEpoch.begin();
    final saveOperationEpoch = contentMediaBeginContentSaveOperation();
    final canOpenPicker = contentMediaPickerCoordinator
        .capturePendingAdmission();
    contentMediaExternalSaveInteraction =
        cryptoPickerSubmitsBytesDuringSelection;
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    try {
      final extension = contentMediaExtensionForFileName(fileName);
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      final result = await scheduleContentMediaExport(
        controller: contentMediaAdmissionController,
        operationId: nextContentMediaAdmissionOperationId('output-export'),
        sourceBytes: bytes,
        cancellationToken: cancellation,
        ensureCurrent: () {
          contentMediaEnsureContentAdmissionCurrent(
            operationEpoch,
            cancellation,
          );
          if (!canOpenPicker() ||
              !identical(contentMediaOutputBytes, original) ||
              contentMediaOutputName != originalName) {
            throw const ToolboxSecurityWorkCancelledException();
          }
        },
        exportOperation: (exportBytes) => writeContentMediaExportBytes(
          bytes: exportBytes,
          dialogTitle: cryptoToolText(
            context,
            damage
                ? 'toolbox.crypto.content_media.damage_button'
                : contentMediaOutputKind?.saveKey ??
                      'toolbox.crypto.file.save_dialog',
          ),
          fileName: fileName,
          extension: extension,
          fallbackSegments: const <String>['cipher_vault', 'content_media'],
          cancellationToken: cancellation,
          interactionCoordinator: contentMediaPickerCoordinator,
          purpose: 'content-media-output-export',
          isCurrent: () =>
              contentMediaIsContentSaveOperationCurrent(saveOperationEpoch),
        ),
      );
      if (result.cancelledByUser) {
        if (contentMediaIsOperationCurrent(operationEpoch)) {
          setState(() {
            contentMediaBusy = false;
            if (damage) contentMediaStatusMessage = null;
          });
        }
        return;
      }
      if (result.indeterminate) {
        contentMediaRecordContentSaveIndeterminate();
        return;
      }
      if (!contentMediaIsContentSaveOperationCurrent(saveOperationEpoch)) {
        return;
      }
      _presentSavedOutput(result.savedPath, damage: damage);
    } on ToolboxSecurityWorkCancelledException {
      if (contentMediaIsContentSaveOperationCurrent(saveOperationEpoch)) {
        setState(() {
          contentMediaBusy = false;
          if (damage) contentMediaStatusMessage = null;
        });
      }
    } catch (error) {
      if (contentMediaIsContentSaveOperationCurrent(saveOperationEpoch)) {
        contentMediaSetError('toolbox.crypto.file.export_failed', error);
      }
    } finally {
      contentMediaExternalSaveInteraction = false;
      if (identical(
        contentMediaActiveContentAdmissionCancellation,
        admissionCancellation,
      )) {
        contentMediaActiveContentAdmissionCancellation = null;
      }
    }
  }

  void _presentSavedOutput(String? savedPath, {required bool damage}) {
    if (damage) {
      setState(() {
        contentMediaBusy = false;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.content_media.damage_success',
        );
      });
      return;
    }
    final displaySavedPath = contentMediaDisplayedSavePath(savedPath);
    setState(() {
      contentMediaSavedPath = displaySavedPath;
      contentMediaBusy = false;
      contentMediaStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.file.export_success',
        params: <String, Object?>{
          'path':
              displaySavedPath ??
              cryptoToolText(context, 'toolbox.crypto.common.browser_download'),
        },
      );
    });
  }
}
