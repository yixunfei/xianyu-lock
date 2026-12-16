import '../../../core/security/sensitive_bytes.dart';

import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageRisks<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  Future<bool> shamirConfirmShamirRisks({
    required bool weakSecret,
    required int threshold,
    required int shareCount,
  }) async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => PopScope(
        canPop: false,
        child: AlertDialog(
          key: const ValueKey<String>('crypto_shamir_risk_dialog'),
          title: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.veracrypt.create.risk_title',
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
                    'toolbox.crypto.file.risk_intro',
                  ),
                ),
                const SizedBox(height: 12),
                CryptoMetricRow(
                  label: cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.shamir.threshold_label',
                  ),
                  value: threshold.toString(),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.shamir.share_count_label',
                  ),
                  value: shareCount.toString(),
                ),
                if (weakSecret) ...<Widget>[
                  const SizedBox(height: 12),
                  Text(
                    cryptoToolText(
                      dialogContext,
                      'toolbox.crypto.file.risk_weak_passphrase',
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.shamir.subtitle',
                  ),
                ),
                const SizedBox(height: 16),
                SizedBox(
                  height: 48,
                  child: OutlinedButton(
                    key: const ValueKey<String>('crypto_shamir_risk_edit'),
                    onPressed: () => Navigator.of(dialogContext).pop(false),
                    child: Text(
                      cryptoToolText(
                        dialogContext,
                        'toolbox.crypto.file.risk_edit',
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 8),
                SizedBox(
                  height: 48,
                  child: FilledButton(
                    key: const ValueKey<String>('crypto_shamir_risk_continue'),
                    onPressed: () => Navigator.of(dialogContext).pop(true),
                    child: Text(
                      cryptoToolText(
                        dialogContext,
                        'toolbox.crypto.file.risk_continue',
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
    return confirmed == true;
  }

  @override
  void shamirValidateSplitWorkerResult(ShamirSplitWorkerResult workerResult) {
    final result = workerResult.result;
    if (result.threshold < ToolboxCryptoExtraService.minShamirThreshold ||
        result.threshold > ToolboxCryptoExtraService.maxShamirThreshold ||
        result.secretBytes <= 0 ||
        result.secretBytes > ToolboxCryptoExtraService.maxShamirSecretBytes ||
        result.shareCount != result.shares.length ||
        result.shareCount < result.threshold ||
        result.shareCount > ToolboxCryptoExtraService.maxShamirShareCount) {
      throw const ToolboxCryptoExtraException('Share metadata is invalid.');
    }
    final service = ToolboxCryptoExtraService();
    final indexes = <int>{};
    for (final share in result.shares) {
      service.validateShamirShareTextResource(share.text);
      if (share.threshold != result.threshold ||
          share.setId != result.setId ||
          share.index < 1 ||
          share.index > ToolboxCryptoExtraService.maxShamirShareCount ||
          !indexes.add(share.index) ||
          share.bytes.isNotEmpty) {
        throw const ToolboxCryptoExtraException('Share metadata is invalid.');
      }
    }
  }

  @override
  void shamirWipeSplitWorkerResult(ShamirSplitWorkerResult workerResult) {
    for (final share in workerResult.result.shares) {
      wipeSensitiveListBestEffort(share.bytes);
    }
    workerResult.result.shares.clear();
  }
}
