import '../../shared/secure_memory_consent_coordinator.dart';
import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageStage<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  Widget shamirBuildStageCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      color: colorScheme.surfaceContainerLowest,
      borderColor: shamirAccent.withValues(alpha: 0.22),
      shadowColor: shamirAccent,
      shadowOpacity: 0.06,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SecureMemoryDegradedBanner(
            controller: shamirCredential.memoryConsent,
            onRevoke: () {
              shamirCredential.memoryConsent.revoke();
              shamirClearSensitiveStateForBoundary();
            },
          ),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Container(
                width: 48,
                height: 48,
                decoration: BoxDecoration(
                  color: shamirAccent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(
                    color: shamirAccent.withValues(alpha: 0.22),
                  ),
                ),
                child: const Icon(
                  Icons.call_split_rounded,
                  color: shamirAccent,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.shamir.stage_title',
                      ),
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      shamirStageSubtitle(context),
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
                  shamirMode == ShamirMode.split
                      ? 'toolbox.crypto.shamir.mode_split'
                      : 'toolbox.crypto.shamir.mode_recover',
                ),
                accent: shamirAccent,
                backgroundColor: shamirAccent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.chip_threshold',
                ),
                accent: shamirAccent,
                backgroundColor: shamirAccent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.shamir.chip_local',
                ),
                accent: shamirAccent,
                backgroundColor: shamirAccent.withValues(alpha: 0.08),
              ),
            ],
          ),
          if (shamirStatusMessage != null || shamirError != null) ...<Widget>[
            const SizedBox(height: 12),
            CryptoStatusBlock(
              message: shamirError ?? shamirStatusMessage ?? '',
              accent: shamirAccent,
              isError: shamirError != null,
            ),
          ],
        ],
      ),
    );
  }

  @override
  String shamirStageSubtitle(BuildContext context) {
    if (shamirSplitResult != null) {
      return cryptoToolText(
        context,
        'toolbox.crypto.shamir.stage_split_ready',
        params: <String, Object?>{
          'threshold': shamirSplitResult!.threshold.toString(),
          'shares': shamirSplitResult!.shareCount.toString(),
        },
      );
    }
    if (shamirRecoverResult != null) {
      return cryptoToolText(
        context,
        'toolbox.crypto.shamir.stage_recover_ready',
        params: <String, Object?>{
          'size': formatCryptoBytes(shamirRecoverResult!.secretBytes.length),
        },
      );
    }
    return cryptoToolText(context, 'toolbox.crypto.shamir.stage_empty');
  }

  @override
  Widget shamirBuildModePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.shamir.mode_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.shamir.mode_subtitle'),
      children: <Widget>[
        CryptoToolSegmentedField<ShamirMode>(
          label: cryptoToolText(context, 'toolbox.crypto.file.mode_label'),
          value: shamirMode,
          options: const <CryptoToolOption<ShamirMode>>[
            CryptoToolOption<ShamirMode>(
              value: ShamirMode.split,
              labelKey: 'toolbox.crypto.shamir.mode_split',
            ),
            CryptoToolOption<ShamirMode>(
              value: ShamirMode.recover,
              labelKey: 'toolbox.crypto.shamir.mode_recover',
            ),
          ],
          onChanged: (value) {
            if (shamirBusy) {
              return;
            }
            shamirCancelActiveShamirAdmission();
            shamirOperationToken += 1;
            shamirSplitInputRevision += 1;
            shamirRecoverInputRevision += 1;
            shamirCredentialInput.clear();
            shamirWipeResultBuffers();
            setState(() {
              shamirMode = value;
              shamirSplitResult = null;
              shamirRecoverResult = null;
              shamirSaltedDefinitionFingerprint = null;
              shamirStatusMessage = null;
              shamirError = null;
            });
          },
        ),
      ],
    );
  }
}
