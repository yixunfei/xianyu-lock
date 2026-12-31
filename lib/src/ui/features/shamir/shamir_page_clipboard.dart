import '../../../core/security/sensitive_bytes.dart';

import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageClipboard<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  void shamirWipeResultBuffers() {
    final split = shamirSplitResult;
    if (split != null) {
      for (final share in split.shares) {
        wipeSensitiveListBestEffort(share.bytes);
      }
      split.shares.clear();
    }
    final recovered = shamirRecoverResult?.secretBytes;
    wipeSensitiveListBestEffort(recovered);
    shamirRecoverDisplay = null;
    shamirShowRecoveredSecret = false;
  }

  @override
  Future<void> shamirCopyAllShares(
    ToolboxCryptoShamirSplitResult result,
  ) async {
    if (!await shamirConfirmShamirClipboardRisk(
      actionKey: 'toolbox.crypto.shamir.copy_all',
      combinesShares: true,
    )) {
      return;
    }
    final combined = result.shares.map((share) => share.text).join('\n');
    await shamirCopyTextAfterConfirmation(combined);
  }

  @override
  Future<void> shamirCopyText(String text, {required String actionKey}) async {
    if (!await shamirConfirmShamirClipboardRisk(actionKey: actionKey)) {
      return;
    }
    await shamirCopyTextAfterConfirmation(text);
  }

  @override
  Future<bool> shamirConfirmShamirClipboardRisk({
    required String actionKey,
    bool combinesShares = false,
  }) async {
    final operationToken = shamirOperationToken;
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => PopScope(
        canPop: false,
        child: AlertDialog(
          key: const ValueKey<String>('crypto_shamir_clipboard_risk_dialog'),
          title: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.password_vault.copy_password_risk_title',
            ),
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.password_vault.copy_password_risk_body',
                    params: <String, Object?>{
                      'seconds': shamirClipboardClearer.effectiveTtl.inSeconds
                          .toString(),
                    },
                  ),
                ),
                if (combinesShares) ...<Widget>[
                  const SizedBox(height: 12),
                  Text(
                    cryptoToolText(
                      dialogContext,
                      'toolbox.crypto.shamir.subtitle',
                    ),
                  ),
                ],
                const SizedBox(height: 16),
                SizedBox(
                  height: 48,
                  child: OutlinedButton(
                    key: const ValueKey<String>(
                      'crypto_shamir_clipboard_cancel',
                    ),
                    onPressed: () => Navigator.of(dialogContext).pop(false),
                    child: Text(
                      cryptoToolText(
                        dialogContext,
                        'toolbox.crypto.action.cancel',
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 8),
                SizedBox(
                  height: 48,
                  child: FilledButton(
                    key: const ValueKey<String>(
                      'crypto_shamir_clipboard_continue',
                    ),
                    onPressed: () => Navigator.of(dialogContext).pop(true),
                    child: Text(cryptoToolText(dialogContext, actionKey)),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
    return confirmed == true &&
        mounted &&
        operationToken == shamirOperationToken;
  }

  @override
  Future<void> shamirCopyTextAfterConfirmation(String text) async {
    final operationToken = shamirOperationToken;
    final copied = await shamirClipboardClearer.copyAfterRiskConfirmation(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.shamirMaterial,
      isCurrent: () => mounted && operationToken == shamirOperationToken,
    );
    if (!copied || !mounted || operationToken != shamirOperationToken) {
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.common.sensitive_clipboard_copied',
            params: <String, Object?>{
              'seconds': shamirClipboardClearer.lastCopySeconds.toString(),
            },
          ),
        ),
      ),
    );
  }
}
