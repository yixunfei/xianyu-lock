import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageStage<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Widget asymmetricBuildStageCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    const accent = Color(0xFF6D5E9C);
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      color: colorScheme.surfaceContainerLowest,
      borderColor: accent.withValues(alpha: 0.22),
      shadowColor: accent,
      shadowOpacity: 0.06,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SecureMemoryDegradedBanner(
            controller: asymmetricMemoryConsent,
            onRevoke: () {
              asymmetricMemoryConsent.revoke();
              if (mounted) {
                setState(() {});
              }
            },
          ),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Container(
                width: 48,
                height: 48,
                decoration: BoxDecoration(
                  color: accent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: accent.withValues(alpha: 0.22)),
                ),
                child: const Icon(Icons.key_rounded, color: accent),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.asymmetric.stage_title',
                      ),
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      asymmetricKeyPair == null
                          ? cryptoToolText(
                              context,
                              'toolbox.crypto.asymmetric.stage_empty',
                            )
                          : cryptoToolText(
                              context,
                              'toolbox.crypto.asymmetric.stage_ready',
                              params: <String, Object?>{
                                'fingerprint':
                                    asymmetricKeyPair!.publicKeyFingerprint,
                              },
                            ),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colorScheme.onSurfaceVariant,
                        height: 1.35,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  cryptoAsymmetricAlgorithmKey(asymmetricAlgorithm),
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.chip_local_keys',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              if (asymmetricAlgorithm ==
                  ToolboxCryptoAsymmetricAlgorithm.ecP256)
                ToolboxInfoPill(
                  text: cryptoToolText(
                    context,
                    'toolbox.crypto.asymmetric.chip_ecc_sign_only',
                  ),
                  accent: accent,
                  backgroundColor: accent.withValues(alpha: 0.08),
                ),
              if (asymmetricAlgorithm ==
                  ToolboxCryptoAsymmetricAlgorithm.sm2P256v1)
                ToolboxInfoPill(
                  text: cryptoToolText(
                    context,
                    'toolbox.crypto.asymmetric.chip_sm2_sm3',
                  ),
                  accent: accent,
                  backgroundColor: accent.withValues(alpha: 0.08),
                ),
            ],
          ),
          if (asymmetricStatusMessage != null ||
              asymmetricError != null) ...<Widget>[
            const SizedBox(height: 12),
            asymmetricBuildStatusBlock(context, accent),
          ],
        ],
      ),
    );
  }

  @override
  Widget asymmetricBuildStatusBlock(BuildContext context, Color accent) {
    final theme = Theme.of(context);
    final isError = asymmetricError != null;
    final color = isError ? theme.colorScheme.error : accent;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Text(
        asymmetricError ?? asymmetricStatusMessage ?? '',
        style: theme.textTheme.bodySmall?.copyWith(
          color: isError
              ? theme.colorScheme.error
              : theme.colorScheme.onSurface,
          height: 1.35,
        ),
      ),
    );
  }

  @override
  Widget asymmetricBuildModePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.asymmetric.mode_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.mode_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<AsymmetricToolMode>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.asymmetric.mode_label',
          ),
          value: asymmetricMode,
          options: const <CryptoToolOption<AsymmetricToolMode>>[
            CryptoToolOption<AsymmetricToolMode>(
              value: AsymmetricToolMode.generate,
              labelKey: 'toolbox.crypto.asymmetric.mode_generate',
            ),
            CryptoToolOption<AsymmetricToolMode>(
              value: AsymmetricToolMode.signVerify,
              labelKey: 'toolbox.crypto.asymmetric.mode_sign_verify',
            ),
            CryptoToolOption<AsymmetricToolMode>(
              value: AsymmetricToolMode.recipientEncrypt,
              labelKey: 'toolbox.crypto.asymmetric.mode_public_encrypt',
            ),
          ],
          onChanged: asymmetricBusy
              ? (_) {}
              : (value) {
                  setState(() {
                    asymmetricMode = value;
                    asymmetricStatusMessage = null;
                    asymmetricError = null;
                    asymmetricVerifyStatusKey = null;
                    asymmetricPlainOutput = null;
                  });
                },
        ),
      ],
    );
  }
}
