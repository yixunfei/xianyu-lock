import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageStage<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Widget hmacBuildStageCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final textMode = hmacMode == HmacInputMode.text;
    final size = textMode
        ? hmacTextUtf8Bytes
        : hmacPickedFile?.bytes.length ?? 0;
    final isEmpty = textMode ? hmacTextController.text.isEmpty : size == 0;
    final sizeLabel = textMode && hmacTextUtf8ExceedsLimit
        ? '> ${formatCryptoBytes(ToolboxCryptoExtraService.maxHmacInputBytes)}'
        : textMode && !hmacTextUtf8SizeExact
        ? '≥ ${formatCryptoBytes(size)}'
        : formatCryptoBytes(size);
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      color: colorScheme.surfaceContainerLowest,
      borderColor: hmacPageAccent.withValues(alpha: 0.22),
      shadowColor: hmacPageAccent,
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
                  color: hmacPageAccent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(
                    color: hmacPageAccent.withValues(alpha: 0.22),
                  ),
                ),
                child: const Icon(
                  Icons.verified_user_rounded,
                  color: hmacPageAccent,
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
                        'toolbox.crypto.hmac.stage_title',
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
                              'toolbox.crypto.hmac.stage_empty',
                            )
                          : cryptoToolText(
                              context,
                              'toolbox.crypto.hmac.stage_ready',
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
                  hmacMode == HmacInputMode.text
                      ? 'toolbox.crypto.hmac.mode_text'
                      : 'toolbox.crypto.hmac.mode_file',
                ),
                accent: hmacPageAccent,
                backgroundColor: hmacPageAccent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  cryptoHmacAlgorithmKey(hmacAlgorithm),
                ),
                accent: hmacPageAccent,
                backgroundColor: hmacPageAccent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(context, 'toolbox.crypto.hmac.chip_auth'),
                accent: hmacPageAccent,
                backgroundColor: hmacPageAccent.withValues(alpha: 0.08),
              ),
            ],
          ),
          if (hmacStatusMessage != null || hmacError != null) ...<Widget>[
            const SizedBox(height: 12),
            CryptoStatusBlock(
              message: hmacError ?? hmacStatusMessage ?? '',
              accent: hmacPageAccent,
              isError: hmacError != null,
            ),
          ],
        ],
      ),
    );
  }
}
