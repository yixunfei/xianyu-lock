import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPagePresentationEncryption<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Widget fileCryptoBuildEncryptionPanel(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: colorScheme.outlineVariant),
        boxShadow: <BoxShadow>[
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.05),
            blurRadius: 18,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          CryptoToolCollapsibleHeader(
            key: const ValueKey<String>('file_crypto_config_toggle'),
            title: cryptoToolText(
              context,
              'toolbox.crypto.file.config_section',
            ),
            subtitle: cryptoToolText(
              context,
              'toolbox.crypto.file.config_subtitle',
            ),
            icon: Icons.tune_rounded,
            accent: const Color(0xFF286F7D),
            expanded: fileCryptoConfigExpanded,
            onTap: fileCryptoBusy
                ? null
                : () => setState(
                    () => fileCryptoConfigExpanded = !fileCryptoConfigExpanded,
                  ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  fileCryptoAlgorithmKey(fileCryptoAlgorithm),
                ),
                accent: const Color(0xFF286F7D),
                backgroundColor: const Color(0xFF286F7D)
                    .withValues(alpha: 0.08),
              ),
              if (fileCryptoAlgorithm == ToolboxCryptoAlgorithm.customCascade)
                ToolboxInfoPill(
                  text: fileCryptoCascade
                      .map(
                        (cipher) =>
                            cryptoToolText(context, cryptoCascadeKey(cipher)),
                      )
                      .join(' → '),
                  accent: const Color(0xFF286F7D),
                  backgroundColor: const Color(0xFF286F7D)
                      .withValues(alpha: 0.08),
                ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  fileCryptoStrengthKey(fileCryptoStrength),
                ),
                accent: const Color(0xFF286F7D),
                backgroundColor: const Color(0xFF286F7D)
                    .withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: _fileCryptoDerivedKeyMaterialSummary(context),
                accent: const Color(0xFF286F7D),
                backgroundColor: const Color(0xFF286F7D)
                    .withValues(alpha: 0.08),
              ),
            ],
          ),
          const SizedBox(height: 10),
          AnimatedSwitcher(
            duration: const Duration(milliseconds: 220),
            switchInCurve: Curves.easeOutCubic,
            switchOutCurve: Curves.easeInOutCubic,
            child: fileCryptoBuildConfigHint(context),
          ),
          AnimatedCrossFade(
            firstChild: const SizedBox(width: double.infinity),
            secondChild: Padding(
              padding: const EdgeInsets.only(top: 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: fileCryptoBuildEncryptionControls(context),
              ),
            ),
            crossFadeState: fileCryptoConfigExpanded
                ? CrossFadeState.showSecond
                : CrossFadeState.showFirst,
            duration: const Duration(milliseconds: 240),
            firstCurve: Curves.easeInOutCubic,
            secondCurve: Curves.easeInOutCubic,
            sizeCurve: Curves.easeInOutCubic,
          ),
        ],
      ),
    );
  }

  String _fileCryptoDerivedKeyMaterialSummary(BuildContext context) {
    final bits =
        fileCryptoDerivedKeyMaterialChoice.presetBits ??
        fileCryptoDerivedKeyMaterialController.text.trim();
    return cryptoToolText(
      context,
      'toolbox.crypto.file.derived_key_material_summary',
      params: <String, Object?>{'bits': bits},
    );
  }
}
