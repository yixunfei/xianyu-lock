import 'package:flutter/material.dart';

import '../../app/cipher_vault_settings_controller.dart';
import '../../core/crypto/crypto_types.dart';
import '../../i18n/app_i18n.dart';

/// Presents the shared cost/security notice immediately before a complex
/// cascade operation starts.
final class ComplexCascadeNoticeCoordinator {
  const ComplexCascadeNoticeCoordinator._();

  static Future<bool> confirmForAlgorithm(
    BuildContext context, {
    required ToolboxCryptoAlgorithm algorithm,
    List<ToolboxCryptoCascadeCipher>? customCascade,
  }) {
    final stageCount = algorithm == ToolboxCryptoAlgorithm.customCascade
        ? customCascade?.length ?? 0
        : algorithm.predefinedStages.length;
    return confirmForStageCount(context, stageCount: stageCount);
  }

  static Future<bool> confirmForStageCount(
    BuildContext context, {
    required int stageCount,
  }) async {
    if (stageCount < 2) {
      return true;
    }
    final settings = CipherVaultSettingsScope.maybeOf(context);
    if (settings?.suppressComplexCascadeNotice ?? false) {
      return true;
    }
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    var doNotShowAgain = false;
    final accepted =
        await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => StatefulBuilder(
            builder: (context, setDialogState) => AlertDialog(
              title: Text(i18n.t('toolbox.crypto.cascade.notice.title')),
              content: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(i18n.t('toolbox.crypto.cascade.notice.body')),
                  const SizedBox(height: 12),
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    value: doNotShowAgain,
                    title: Text(
                      i18n.t('toolbox.crypto.cascade.notice.do_not_show'),
                    ),
                    onChanged: (value) {
                      setDialogState(() => doNotShowAgain = value ?? false);
                    },
                  ),
                ],
              ),
              actions: <Widget>[
                TextButton(
                  onPressed: () => Navigator.of(dialogContext).pop(false),
                  child: Text(i18n.t('toolbox.crypto.cascade.notice.cancel')),
                ),
                FilledButton(
                  onPressed: () => Navigator.of(dialogContext).pop(true),
                  child: Text(i18n.t('toolbox.crypto.cascade.notice.continue')),
                ),
              ],
            ),
          ),
        ) ??
        false;
    if (accepted && doNotShowAgain && settings != null) {
      await settings.setSuppressComplexCascadeNotice(true);
    }
    return accepted;
  }
}
