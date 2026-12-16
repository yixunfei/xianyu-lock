import '../../shared/secure_memory_consent_coordinator.dart';
import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageStage<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Widget keyFilesBuildStageCard(BuildContext context) {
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
            controller: keyFilesCredential.memoryConsent,
            onRevoke: () {
              keyFilesCredential.memoryConsent.revoke();
              keyFilesClearSensitiveStateForBoundary();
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
                child: const Icon(Icons.vpn_key_rounded, color: accent),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.keyfile.stage_title',
                      ),
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      keyFilesKeyBytes == null
                          ? cryptoToolText(
                              context,
                              'toolbox.crypto.keyfile.stage_empty',
                            )
                          : cryptoToolText(
                              context,
                              'toolbox.crypto.keyfile.stage_ready',
                              params: <String, Object?>{
                                'size': formatCryptoBytes(
                                  keyFilesKeyBytes!.length,
                                ),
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
                  'toolbox.crypto.keyfile.chip_random',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.keyfile.chip_orderless',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.keyfile.chip_export',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
            ],
          ),
          if (keyFilesStatusMessage != null ||
              keyFilesError != null) ...<Widget>[
            const SizedBox(height: 12),
            keyFilesBuildStatusBlock(context),
          ],
        ],
      ),
    );
  }

  @override
  Widget keyFilesBuildStatusBlock(BuildContext context) {
    final theme = Theme.of(context);
    final isError = keyFilesError != null;
    final color = isError ? theme.colorScheme.error : const Color(0xFF6D5E9C);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Text(
        keyFilesError ?? keyFilesStatusMessage ?? '',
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
  Widget keyFilesBuildModePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.mode_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.keyfile.mode_subtitle'),
      children: <Widget>[
        CryptoToolSegmentedField<KeyFileMode>(
          label: cryptoToolText(context, 'toolbox.crypto.keyfile.mode_label'),
          value: keyFilesMode,
          options: const <CryptoToolOption<KeyFileMode>>[
            CryptoToolOption<KeyFileMode>(
              value: KeyFileMode.random,
              labelKey: 'toolbox.crypto.keyfile.mode_random',
            ),
            CryptoToolOption<KeyFileMode>(
              value: KeyFileMode.passphrase,
              labelKey: 'toolbox.crypto.keyfile.mode_passphrase',
            ),
            CryptoToolOption<KeyFileMode>(
              value: KeyFileMode.combine,
              labelKey: 'toolbox.crypto.keyfile.mode_combine',
            ),
          ],
          onChanged: keyFilesBusy
              ? (_) {}
              : (value) {
                  if (keyFilesMode == value) return;
                  keyFilesDropDerivedResultForInputChange();
                  keyFilesCredentialInput.clear();
                  setState(() => keyFilesMode = value);
                },
        ),
      ],
    );
  }

  @override
  Widget keyFilesBuildModeBody(BuildContext context) {
    return switch (keyFilesMode) {
      KeyFileMode.random => keyFilesBuildRandomPanel(context),
      KeyFileMode.passphrase => keyFilesBuildPassphrasePanel(context),
      KeyFileMode.combine => keyFilesBuildCombinePanel(context),
    };
  }
}
