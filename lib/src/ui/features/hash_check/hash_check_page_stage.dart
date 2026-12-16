import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageStage<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Widget hashCheckBuildStageCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    const accent = Color(0xFF4B7A4F);
    final textMode = hashCheckMode == HashInputMode.text;
    final size = textMode
        ? hashCheckTextUtf8Bytes
        : hashCheckPickedFile?.size ?? 0;
    final isEmpty = textMode ? hashCheckTextController.text.isEmpty : size == 0;
    final sizeLabel = textMode && hashCheckTextUtf8ExceedsLimit
        ? '> ${formatCryptoBytes(widget.textUtf8Limit)}'
        : textMode && !hashCheckTextUtf8SizeExact
        ? '≥ ${formatCryptoBytes(size)}'
        : formatCryptoBytes(size);
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      color: colorScheme.surfaceContainerLowest,
      borderColor: accent.withValues(alpha: 0.22),
      shadowColor: accent,
      shadowOpacity: 0.06,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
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
                child: const Icon(Icons.tag_rounded, color: accent),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.hash.stage_title',
                      ),
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      isEmpty
                          ? cryptoToolText(
                              context,
                              'toolbox.crypto.hash.stage_empty',
                            )
                          : cryptoToolText(
                              context,
                              'toolbox.crypto.hash.stage_ready',
                              params: <String, Object?>{'size': sizeLabel},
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
                  hashCheckMode == HashInputMode.text
                      ? 'toolbox.crypto.hash.mode_text'
                      : 'toolbox.crypto.hash.mode_file',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  hashStreamAlgorithmKey(hashCheckAlgorithm),
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.hash.chip_compare',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
            ],
          ),
          if (hashCheckStatusMessage != null ||
              hashCheckError != null) ...<Widget>[
            const SizedBox(height: 12),
            hashCheckBuildStatusBlock(context, accent),
          ],
        ],
      ),
    );
  }

  @override
  Widget hashCheckBuildStatusBlock(BuildContext context, Color accent) {
    final theme = Theme.of(context);
    final isError = hashCheckError != null;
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
        hashCheckError ?? hashCheckStatusMessage ?? '',
        style: theme.textTheme.bodySmall?.copyWith(
          color: isError
              ? theme.colorScheme.error
              : theme.colorScheme.onSurface,
          height: 1.35,
        ),
      ),
    );
  }
}
