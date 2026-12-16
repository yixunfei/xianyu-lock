import 'dart:ui' as ui;

import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageResults<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  Widget shamirBuildResultPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.shamir.result_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.shamir.result_subtitle',
      ),
      children: <Widget>[
        if (shamirSplitResult == null && shamirRecoverResult == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.shamir.no_result'),
            ),
          )
        else if (shamirSplitResult != null)
          shamirBuildSplitResult(context, shamirSplitResult!)
        else
          shamirBuildRecoverResult(context, shamirRecoverResult!),
      ],
    );
  }

  @override
  Widget shamirBuildSplitResult(
    BuildContext context,
    ToolboxCryptoShamirSplitResult result,
  ) {
    final definitionFingerprint = shamirSaltedDefinitionFingerprint;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolPreviewFrame(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.threshold_label',
                ),
                value: result.threshold.toString(),
              ),
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.share_count_label',
                ),
                value: result.shareCount.toString(),
              ),
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.set_id_label',
                ),
                value: result.setId,
              ),
              if (definitionFingerprint != null) ...<Widget>[
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.shamir.secret_source_label',
                  ),
                  value: cryptoToolText(
                    context,
                    'toolbox.crypto.shamir.salted_definition_value',
                  ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.shamir.definition_fingerprint_label',
                  ),
                  value: definitionFingerprint,
                ),
              ],
              const SizedBox(height: 8),
              ...result.shares.map(
                (share) => shamirBuildShareItem(context, share),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            key: const ValueKey<String>('crypto_shamir_copy_all'),
            onPressed: () => shamirCopyAllShares(result),
            icon: const Icon(Icons.copy_rounded),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.shamir.copy_all'),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget shamirBuildShareItem(
    BuildContext context,
    ToolboxCryptoShamirShare share,
  ) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.shamir.share_item_label',
                    params: <String, Object?>{'index': share.index.toString()},
                  ),
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                    color: shamirAccent,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0,
                  ),
                ),
              ),
              IconButton.filledTonal(
                tooltip: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.copy_share',
                ),
                onPressed: () => shamirCopyText(
                  share.text,
                  actionKey: 'toolbox.crypto.shamir.copy_share',
                ),
                icon: const Icon(Icons.copy_rounded),
              ),
            ],
          ),
          const SizedBox(height: 6),
          CipherVaultSensitiveText(
            share.fingerprint,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
              fontFeatures: const <ui.FontFeature>[
                ui.FontFeature.tabularFigures(),
              ],
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget shamirBuildRecoverResult(
    BuildContext context,
    ToolboxCryptoShamirRecoverResult result,
  ) {
    final display = shamirRecoverDisplay ?? result.utf8Text ?? result.base64;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolPreviewFrame(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.used_shares_label',
                ),
                value: result.usedShares.toString(),
              ),
              CryptoMetricRow(
                label: cryptoToolText(context, 'toolbox.crypto.common.size'),
                value: formatCryptoBytes(result.secretBytes.length),
              ),
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.set_id_label',
                ),
                value: result.setId,
              ),
              const SizedBox(height: 8),
              if (shamirShowRecoveredSecret)
                CipherVaultSensitiveText(display)
              else
                Text(
                  '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022',
                  style: Theme.of(context).textTheme.titleLarge,
                ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          height: 48,
          child: OutlinedButton.icon(
            key: const ValueKey<String>('crypto_shamir_recover_reveal'),
            onPressed: () => setState(
              () => shamirShowRecoveredSecret = !shamirShowRecoveredSecret,
            ),
            icon: Icon(
              shamirShowRecoveredSecret
                  ? Icons.visibility_off_rounded
                  : Icons.visibility_rounded,
            ),
            label: Text(
              cryptoToolText(
                context,
                shamirShowRecoveredSecret
                    ? 'toolbox.crypto.password_vault.hide_password'
                    : 'toolbox.crypto.password_vault.reveal_password',
              ),
            ),
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: () => shamirCopyText(
              display,
              actionKey: 'toolbox.crypto.shamir.copy_recovered',
            ),
            icon: const Icon(Icons.copy_rounded),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.shamir.copy_recovered'),
            ),
          ),
        ),
      ],
    );
  }
}
