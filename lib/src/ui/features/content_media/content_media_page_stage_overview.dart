import '../../shared/content_paste_boundary.dart';
import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageStageOverview<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Widget contentMediaBuildStageCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    const accent = Color(0xFF1F7A72);
    const support = Color(0xFF586C91);
    final stageText = contentMediaIsEncode
        ? cryptoToolText(
            context,
            'toolbox.crypto.content_media.stage_encode',
            params: <String, Object?>{'size': contentMediaPlainSizeLabel},
          )
        : cryptoToolText(
            context,
            contentMediaMediaFile == null
                ? 'toolbox.crypto.content_media.stage_decode_empty'
                : 'toolbox.crypto.content_media.stage_decode',
            params: <String, Object?>{
              'name':
                  contentMediaMediaFile?.name ??
                  cryptoToolText(context, 'toolbox.crypto.common.unnamed_file'),
              'size': formatCryptoBytes(
                contentMediaMediaFile?.bytes.length ?? 0,
              ),
            },
          );
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      padding: const EdgeInsets.all(14),
      gradient: LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: <Color>[
          colorScheme.surfaceContainerLowest,
          accent.withValues(alpha: 0.055),
          support.withValues(alpha: 0.04),
        ],
      ),
      borderColor: accent.withValues(alpha: 0.22),
      shadowColor: accent,
      shadowOpacity: 0.05,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildContentMediaStageHeader(
            context,
            theme: theme,
            colorScheme: colorScheme,
            accent: accent,
            stageText: stageText,
          ),
          const SizedBox(height: 10),
          _buildContentMediaStagePills(context, accent),
          if (contentMediaPreviewPlaying ||
              contentMediaStatusMessage != null ||
              contentMediaError != null) ...<Widget>[
            const SizedBox(height: 12),
            contentMediaBuildStatusBlock(context, accent),
          ],
        ],
      ),
    );
  }

  Widget _buildContentMediaStageHeader(
    BuildContext context, {
    required ThemeData theme,
    required ColorScheme colorScheme,
    required Color accent,
    required String stageText,
  }) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          width: 42,
          height: 42,
          decoration: BoxDecoration(
            color: accent.withValues(alpha: 0.14),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: accent.withValues(alpha: 0.22)),
          ),
          child: Icon(Icons.graphic_eq_rounded, color: accent),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.content_media.stage_title',
                ),
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w800,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                stageText,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: colorScheme.onSurfaceVariant,
                  height: 1.35,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildContentMediaStagePills(BuildContext context, Color accent) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        ToolboxInfoPill(
          text: cryptoToolText(
            context,
            contentMediaIsEncode
                ? 'toolbox.crypto.content_media.mode_encode'
                : 'toolbox.crypto.content_media.mode_decode',
          ),
          accent: accent,
          backgroundColor: accent.withValues(alpha: 0.08),
        ),
        for (final key in const <String>[
          'toolbox.crypto.content_media.chip_aead',
          'toolbox.crypto.content_media.chip_lossless',
        ])
          ToolboxInfoPill(
            text: cryptoToolText(context, key),
            accent: accent,
            backgroundColor: accent.withValues(alpha: 0.08),
          ),
      ],
    );
  }

  @override
  Widget contentMediaBuildStatusBlock(BuildContext context, Color accent) {
    final theme = Theme.of(context);
    final isError = contentMediaError != null;
    final color = isError ? theme.colorScheme.error : accent;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (contentMediaBusy && !isError) ...<Widget>[
            LinearProgressIndicator(
              minHeight: 4,
              color: color,
              backgroundColor: color.withValues(alpha: 0.12),
            ),
            const SizedBox(height: 10),
          ],
          Text(
            contentMediaError ??
                contentMediaStatusMessage ??
                (contentMediaPreviewPlaying
                    ? cryptoToolText(
                        context,
                        'toolbox.crypto.content_media.preview_audio_playing',
                      )
                    : ''),
            style: theme.textTheme.bodySmall?.copyWith(
              color: isError
                  ? theme.colorScheme.error
                  : theme.colorScheme.onSurface,
              height: 1.35,
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget contentMediaBuildModePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.content_media.mode_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.mode_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<ContentMediaMode>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.content_media.mode_label',
          ),
          value: contentMediaMode,
          options: const <CryptoToolOption<ContentMediaMode>>[
            CryptoToolOption<ContentMediaMode>(
              value: ContentMediaMode.encode,
              labelKey: 'toolbox.crypto.content_media.mode_encode',
            ),
            CryptoToolOption<ContentMediaMode>(
              value: ContentMediaMode.decode,
              labelKey: 'toolbox.crypto.content_media.mode_decode',
            ),
          ],
          onChanged: contentMediaBusy
              ? (_) {}
              : (value) {
                  contentMediaResetContentMediaSourceInteraction();
                  contentMediaCredentialInput.clear();
                  contentMediaRecipientKeyCredentialInput.clear();
                  contentMediaSigningKeyCredentialInput.clear();
                  setState(() {
                    contentMediaMode = value;
                    contentMediaCredentialMode =
                        ContentMediaCredentialMode.passphrase;
                    contentMediaRecipientKey = null;
                    contentMediaVerificationKey = null;
                    contentMediaManagedKeyRevision += 1;
                    contentMediaClearResultOnly();
                    contentMediaError = null;
                    contentMediaStatusMessage = null;
                  });
                },
        ),
      ],
    );
  }

  @override
  Widget contentMediaBuildInputPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.content_media.input_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.input_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<ContentMediaInputKind>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.content_media.input_kind_label',
          ),
          value: contentMediaInputKind,
          options: const <CryptoToolOption<ContentMediaInputKind>>[
            CryptoToolOption<ContentMediaInputKind>(
              value: ContentMediaInputKind.text,
              labelKey: 'toolbox.crypto.content_media.input_text',
            ),
            CryptoToolOption<ContentMediaInputKind>(
              value: ContentMediaInputKind.file,
              labelKey: 'toolbox.crypto.content_media.input_file',
            ),
          ],
          onChanged: contentMediaBusy
              ? (_) {}
              : (value) {
                  contentMediaResetContentMediaSourceInteraction();
                  setState(() {
                    contentMediaInputKind = value;
                    contentMediaClearResultOnly();
                    contentMediaError = null;
                    contentMediaStatusMessage = null;
                  });
                },
        ),
        const SizedBox(height: 12),
        if (contentMediaInputKind == ContentMediaInputKind.text)
          ContentPasteBoundary(
            child: TextField(
              key: const ValueKey<String>('content_media_text_field'),
              controller: contentMediaTextController,
              enabled: !contentMediaBusy,
              minLines: 3,
              maxLines: 6,
              keyboardType: TextInputType.multiline,
              enableIMEPersonalizedLearning: false,
              selectionControls: ContentPasteBoundary.controlsOf(context),
              contextMenuBuilder: ContentPasteBoundary.menu,
              autocorrect: false,
              enableSuggestions: false,
              smartDashesType: SmartDashesType.disabled,
              smartQuotesType: SmartQuotesType.disabled,
              onChanged: contentMediaHandleContentTextChanged,
              decoration: InputDecoration(
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.content_media.text_label',
                ),
              ),
            ),
          )
        else
          contentMediaBuildPlainFilePicker(context),
      ],
    );
  }
}
