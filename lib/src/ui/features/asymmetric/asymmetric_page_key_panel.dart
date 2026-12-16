import '../../shared/content_paste_boundary.dart';
import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageKeyPanel<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Widget asymmetricBuildKeyTextPanel(BuildContext context) {
    final keyPair = asymmetricKeyPair;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.asymmetric.key_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.key_subtitle',
      ),
      children: <Widget>[
        if (keyPair == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.asymmetric.no_keypair'),
            ),
          )
        else ...<Widget>[
          CryptoToolPreviewFrame(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.asymmetric.algorithm_label',
                  ),
                  value: cryptoToolText(
                    context,
                    cryptoAsymmetricAlgorithmKey(keyPair.algorithm),
                  ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.asymmetric.fingerprint_label',
                  ),
                  value: keyPair.publicKeyFingerprint,
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          asymmetricBuildKeyOutputBlock(
            context,
            labelKey: 'toolbox.crypto.asymmetric.public_key_label',
            text: keyPair.publicKeyText,
          ),
          const SizedBox(height: 12),
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.asymmetric.private_key_hidden_note',
              ),
            ),
          ),
        ],
      ],
    );
  }

  @override
  Widget asymmetricBuildKeyOutputBlock(
    BuildContext context, {
    required String labelKey,
    required String text,
    bool sensitive = false,
  }) {
    final theme = Theme.of(context);
    if (sensitive && !asymmetricPrivateKeyVisible) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(context, labelKey),
            style: theme.textTheme.labelLarge,
          ),
          const SizedBox(height: 8),
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.asymmetric.private_key_hidden_note',
              ),
            ),
          ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerRight,
            child: OutlinedButton.icon(
              onPressed: asymmetricBusy
                  ? null
                  : () => setState(() => asymmetricPrivateKeyVisible = true),
              icon: const Icon(Icons.visibility_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.show_private_key',
                ),
              ),
            ),
          ),
        ],
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, labelKey),
          style: theme.textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        CryptoToolPreviewFrame(
          child: sensitive
              ? CipherVaultSensitiveText(text)
              : SelectableText(text),
        ),
        const SizedBox(height: 8),
        Align(
          alignment: Alignment.centerRight,
          child: Wrap(
            spacing: 8,
            runSpacing: 8,
            alignment: WrapAlignment.end,
            children: <Widget>[
              if (sensitive)
                OutlinedButton.icon(
                  onPressed: asymmetricBusy
                      ? null
                      : () =>
                            setState(() => asymmetricPrivateKeyVisible = false),
                  icon: const Icon(Icons.visibility_off_rounded),
                  label: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.asymmetric.hide_private_key',
                    ),
                  ),
                ),
              OutlinedButton.icon(
                onPressed: asymmetricBusy
                    ? null
                    : () => asymmetricCopyText(text, sensitive: sensitive),
                icon: const Icon(Icons.copy_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    sensitive
                        ? 'toolbox.crypto.asymmetric.copy_private_key'
                        : 'toolbox.crypto.asymmetric.copy_button',
                  ),
                ),
              ),
            ],
          ),
        ),
        if (sensitive) ...<Widget>[
          const SizedBox(height: 8),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.asymmetric.private_key_clipboard_note',
            ),
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
              height: 1.35,
            ),
          ),
        ],
      ],
    );
  }

  @override
  Widget asymmetricBuildLargeTextField(
    BuildContext context, {
    required TextEditingController controller,
    required String labelKey,
    required String fieldKey,
    bool sensitiveInput = false,
    bool integritySensitiveInput = false,
    bool writingContent = false,
  }) {
    final secureTextEntry = sensitiveInput || integritySensitiveInput;
    final field = TextField(
      key: ValueKey<String>(fieldKey),
      controller: controller,
      enabled: !asymmetricBusy,
      onChanged: controller == asymmetricImportKeyController
          ? null
          : (_) {
              asymmetricOperationEpoch.invalidate();
              setState(clearAsymmetricResult);
            },
      minLines: 3,
      maxLines: 7,
      enableIMEPersonalizedLearning: !secureTextEntry,
      selectionControls: writingContent
          ? ContentPasteBoundary.controlsOf(context)
          : null,
      contextMenuBuilder: writingContent
          ? ContentPasteBoundary.menu
          : sensitiveInput
          ? sensitiveTextFieldContextMenuBuilder
          : null,
      autocorrect: !secureTextEntry,
      enableSuggestions: !secureTextEntry,
      smartDashesType: secureTextEntry
          ? SmartDashesType.disabled
          : SmartDashesType.enabled,
      smartQuotesType: secureTextEntry
          ? SmartQuotesType.disabled
          : SmartQuotesType.enabled,
      decoration: InputDecoration(labelText: cryptoToolText(context, labelKey)),
    );
    return writingContent ? ContentPasteBoundary(child: field) : field;
  }
}
