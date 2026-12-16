import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';
import 'content_media_preview_policy.dart';

mixin ContentMediaPageResult<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Widget contentMediaBuildResultPanel(BuildContext context) {
    final encode = contentMediaEncodeResult;
    final decode = contentMediaDecodeResult;
    final outputBytes = contentMediaOutputBytes;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.content_media.result_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.result_subtitle',
      ),
      children: <Widget>[
        if (outputBytes == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.content_media.no_result'),
            ),
          )
        else ...<Widget>[
          _buildContentMediaResultMetrics(context, encode, decode),
          const SizedBox(height: 12),
          if (encode != null) ...<Widget>[
            contentMediaBuildCreatedMediaPreview(context, encode),
            const SizedBox(height: 12),
          ],
          if (contentMediaRestoredText case final restoredText?) ...<Widget>[
            _buildContentMediaRestoredTextActions(context, restoredText),
            const SizedBox(height: 10),
          ],
          _buildContentMediaExportButton(context),
          if (encode?.format == ToolboxContentMediaFormat.imagePng) ...<Widget>[
            const SizedBox(height: 10),
            _buildContentMediaDamageAction(context),
            const SizedBox(height: 10),
          ],
          if (contentMediaOutputKind case final kind?)
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              leading: const Icon(Icons.public_rounded),
              title: Text(cryptoToolText(context, kind.uploadKey)),
              children: [_buildContentMediaPublicSharePanel(context)],
            ),
        ],
      ],
    );
  }

  Widget _buildContentMediaResultMetrics(
    BuildContext context,
    ToolboxContentMediaEncodeResult? encode,
    ToolboxContentMediaDecodeResult? decode,
  ) {
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          CryptoMetricRow(
            label: cryptoToolText(context, 'toolbox.crypto.common.file_name'),
            value:
                contentMediaOutputName ??
                cryptoToolText(context, 'toolbox.crypto.common.unnamed_file'),
          ),
          CryptoMetricRow(
            label: cryptoToolText(context, 'toolbox.crypto.common.size'),
            value: formatCryptoBytes(contentMediaOutputBytes!.length),
          ),
          if (encode != null) ...<Widget>[
            CryptoMetricRow(
              label: cryptoToolText(
                context,
                'toolbox.crypto.content_media.envelope_size',
              ),
              value: formatCryptoBytes(encode.envelopeBytes.length),
            ),
            CryptoMetricRow(
              label: cryptoToolText(
                context,
                'toolbox.crypto.content_media.envelope_sha256',
              ),
              value: encode.envelopeSha256,
            ),
            if (encode.imageWidth != null && encode.imageHeight != null)
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.content_media.image_dimensions',
                ),
                value: '${encode.imageWidth} x ${encode.imageHeight}',
              ),
            if (encode.duration != null)
              CryptoMetricRow(
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.content_media.audio_duration',
                ),
                value: contentMediaFormatDuration(encode.duration!),
              ),
          ],
          if (decode != null) ...<Widget>[
            CryptoMetricRow(
              label: cryptoToolText(
                context,
                'toolbox.crypto.content_media.restored_size',
              ),
              value: formatCryptoBytes(decode.plainBytes.length),
            ),
            CryptoMetricRow(
              label: cryptoToolText(
                context,
                'toolbox.crypto.content_media.envelope_sha256',
              ),
              value: decode.envelopeSha256,
            ),
          ],
          if (contentMediaSavedPath != null)
            CryptoMetricRow(
              label: cryptoToolText(
                context,
                'toolbox.crypto.common.saved_path',
              ),
              value: contentMediaSavedPath!,
            ),
        ],
      ),
    );
  }

  Widget _buildContentMediaRestoredTextActions(
    BuildContext context,
    String restoredText,
  ) {
    return _buildContentMediaResponsiveButtonPair(
      first: OutlinedButton.icon(
        onPressed: contentMediaBusy
            ? null
            : () => contentMediaShowRestoredTextDialog(restoredText),
        icon: const Icon(Icons.article_rounded),
        label: Text(
          cryptoToolText(context, 'toolbox.crypto.content_media.view_text'),
        ),
      ),
      second: FilledButton.tonalIcon(
        onPressed: contentMediaBusy
            ? null
            : () => contentMediaCopyRestoredText(restoredText),
        icon: const Icon(Icons.copy_rounded),
        label: Text(
          cryptoToolText(context, 'toolbox.crypto.content_media.copy_text'),
        ),
      ),
    );
  }

  Widget _buildContentMediaExportButton(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: OutlinedButton.icon(
        onPressed: contentMediaBusy || contentMediaUploading
            ? null
            : contentMediaExportOutput,
        icon: const Icon(Icons.ios_share_rounded),
        label: Text(
          cryptoToolText(
            context,
            contentMediaOutputKind?.saveKey ??
                'toolbox.crypto.content_media.export',
          ),
        ),
      ),
    );
  }

  Widget _buildContentMediaDamageAction(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: OutlinedButton.icon(
        key: const ValueKey<String>('content_media_damage_button'),
        onPressed: contentMediaBusy || contentMediaUploading
            ? null
            : contentMediaSimulatePngDamage,
        icon: const Icon(Icons.broken_image_rounded),
        label: Text(
          cryptoToolText(context, 'toolbox.crypto.content_media.damage_button'),
        ),
      ),
    );
  }

  Widget _buildContentMediaResponsiveButtonPair({
    required Widget first,
    required Widget second,
  }) {
    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 420) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[first, const SizedBox(height: 8), second],
          );
        }
        return Row(
          children: <Widget>[
            Expanded(child: first),
            const SizedBox(width: 10),
            Expanded(child: second),
          ],
        );
      },
    );
  }

  Widget _buildContentMediaPublicSharePanel(BuildContext context) {
    return ToolboxPublicSharePanel(
      title: cryptoToolText(context, 'toolbox.crypto.public_share.title'),
      riskText: cryptoToolText(context, 'toolbox.crypto.public_share.risk'),
      waitingText: cryptoToolText(
        context,
        'toolbox.crypto.public_share.waiting',
      ),
      uploadLabel: cryptoToolText(context, contentMediaOutputKind!.uploadKey),
      uploadingLabel: cryptoToolText(
        context,
        'toolbox.crypto.public_share.uploading_short',
      ),
      copyLabel: cryptoToolText(context, 'toolbox.crypto.public_share.copy'),
      openLabel: cryptoToolText(context, 'toolbox.crypto.public_share.open'),
      provider: contentMediaShareProvider,
      providers: ToolboxPublicShareService.providers,
      result: contentMediaShareResult,
      busy: contentMediaBusy,
      uploading: contentMediaUploading,
      onProviderChanged: (provider) {
        setState(() {
          contentMediaClipboardClearer.invalidatePendingFlows();
          contentMediaStatusMessage = null;
          contentMediaError = null;
          contentMediaShareProvider = provider;
          contentMediaShareResult = null;
        });
      },
      onUpload: contentMediaUploadOutput,
      onCopy: contentMediaCopyShareLink,
      onOpen: contentMediaOpenShareLink,
      formatBytes: formatCryptoBytes,
    );
  }

  @override
  Widget contentMediaBuildCreatedMediaPreview(
    BuildContext context,
    ToolboxContentMediaEncodeResult encode,
  ) {
    final theme = Theme.of(context);
    final bytes = contentMediaOutputBytes;
    if (bytes == null) {
      return const SizedBox.shrink();
    }
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.content_media.preview_title',
            ),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 10),
          if (encode.format == ToolboxContentMediaFormat.imagePng)
            _buildContentMediaImagePreview(context, theme, encode, bytes)
          else
            _buildContentMediaAudioPreviewControls(context, theme),
        ],
      ),
    );
  }

  Widget _buildContentMediaImagePreview(
    BuildContext context,
    ThemeData theme,
    ToolboxContentMediaEncodeResult encode,
    Uint8List bytes,
  ) {
    return ClipRRect(
      borderRadius: BorderRadius.circular(16),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final decodeSize = contentMediaPreviewDecodeSize(
            sourceWidth: encode.imageWidth,
            sourceHeight: encode.imageHeight,
            logicalMaxWidth: constraints.maxWidth,
            logicalMaxHeight: 220,
            devicePixelRatio: MediaQuery.devicePixelRatioOf(context),
          );
          return Container(
            width: double.infinity,
            height: 220,
            color: theme.colorScheme.surfaceContainerLowest,
            alignment: Alignment.center,
            child: Image.memory(
              bytes,
              fit: BoxFit.contain,
              gaplessPlayback: true,
              cacheWidth: decodeSize?.width,
              cacheHeight: decodeSize?.height,
              errorBuilder: (context, error, stackTrace) => Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.content_media.preview_image_failed',
                ),
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildContentMediaAudioPreviewControls(
    BuildContext context,
    ThemeData theme,
  ) {
    final label = Text(
      cryptoToolText(
        context,
        'toolbox.crypto.content_media.preview_audio_label',
      ),
      style: theme.textTheme.bodySmall?.copyWith(
        color: theme.colorScheme.onSurfaceVariant,
      ),
    );
    final button = FilledButton.tonalIcon(
      onPressed: contentMediaBusy ? null : contentMediaToggleAudioPreview,
      icon: Icon(
        contentMediaPreviewPlaying
            ? Icons.stop_rounded
            : Icons.play_arrow_rounded,
      ),
      label: Text(
        cryptoToolText(
          context,
          contentMediaPreviewPlaying
              ? 'toolbox.crypto.content_media.preview_audio_stop'
              : 'toolbox.crypto.content_media.preview_audio_play',
        ),
      ),
    );
    return _buildContentMediaResponsiveButtonPair(first: label, second: button);
  }
}
