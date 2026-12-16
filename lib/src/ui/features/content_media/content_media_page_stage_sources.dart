import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageStageSources<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Widget contentMediaBuildPlainFilePicker(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.tonalIcon(
                key: const ValueKey<String>(
                  'content_media_pick_plain_file_button',
                ),
                onPressed: contentMediaBusy ? null : contentMediaPickPlainFile,
                icon: const Icon(Icons.attach_file_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.content_media.pick_plain_file',
                  ),
                ),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
              onPressed: contentMediaBusy ? null : contentMediaClearPlainFile,
              icon: const Icon(Icons.close_rounded),
            ),
          ],
        ),
        const SizedBox(height: 12),
        CryptoToolPreviewFrame(
          child: Text(
            contentMediaSourceFile == null
                ? cryptoToolText(
                    context,
                    'toolbox.crypto.content_media.no_plain_file',
                  )
                : cryptoToolText(
                    context,
                    'toolbox.crypto.content_media.selected_file',
                    params: <String, Object?>{
                      'name': contentMediaSourceFile!.name,
                      'size': formatCryptoBytes(
                        contentMediaSourceFile!.bytes.length,
                      ),
                    },
                  ),
          ),
        ),
      ],
    );
  }

  @override
  Widget contentMediaBuildMediaPickPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.content_media.media_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.media_subtitle',
      ),
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('content_media_url_field'),
          controller: contentMediaMediaUrlController,
          enabled: !contentMediaBusy,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.content_media.network_image_url_label',
            ),
            hintText: cryptoToolText(
              context,
              'toolbox.crypto.content_media.network_image_url_hint',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.content_media.network_image_helper',
            ),
            prefixIcon: const Icon(Icons.link_rounded),
          ),
          onSubmitted: (_) {
            if (!contentMediaBusy) {
              contentMediaLoadNetworkImage();
            }
          },
        ),
        const SizedBox(height: 10),
        SizedBox(
          width: double.infinity,
          child: FilledButton.tonalIcon(
            key: const ValueKey<String>(
              'content_media_load_network_image_button',
            ),
            onPressed: contentMediaBusy ? null : contentMediaLoadNetworkImage,
            icon: const Icon(Icons.cloud_download_rounded),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.content_media.load_network_image',
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            Expanded(
              child: OutlinedButton.icon(
                key: const ValueKey<String>(
                  'content_media_pick_encoded_media_button',
                ),
                onPressed: contentMediaBusy
                    ? null
                    : contentMediaPickEncodedMedia,
                icon: const Icon(Icons.folder_open_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.content_media.pick_local_media',
                  ),
                ),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
              onPressed: contentMediaBusy
                  ? null
                  : contentMediaClearEncodedMedia,
              icon: const Icon(Icons.close_rounded),
            ),
          ],
        ),
        const SizedBox(height: 12),
        CryptoToolPreviewFrame(
          child: Text(
            contentMediaMediaFile == null
                ? cryptoToolText(
                    context,
                    'toolbox.crypto.content_media.no_media',
                  )
                : cryptoToolText(
                    context,
                    'toolbox.crypto.content_media.selected_file',
                    params: <String, Object?>{
                      'name': contentMediaMediaFile!.name,
                      'size': formatCryptoBytes(
                        contentMediaMediaFile!.bytes.length,
                      ),
                    },
                  ),
          ),
        ),
      ],
    );
  }

  @override
  Widget contentMediaBuildFormatPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.content_media.format_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.format_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxContentMediaFormat>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.content_media.format_label',
          ),
          value: contentMediaFormat,
          options: const <CryptoToolOption<ToolboxContentMediaFormat>>[
            CryptoToolOption<ToolboxContentMediaFormat>(
              value: ToolboxContentMediaFormat.imagePng,
              labelKey: 'toolbox.crypto.content_media.format_png',
            ),
            CryptoToolOption<ToolboxContentMediaFormat>(
              value: ToolboxContentMediaFormat.audioWav,
              labelKey: 'toolbox.crypto.content_media.format_wav',
            ),
          ],
          onChanged: contentMediaBusy
              ? (_) {}
              : (value) => setState(() => contentMediaFormat = value),
        ),
        const SizedBox(height: 12),
        if (contentMediaFormat ==
            ToolboxContentMediaFormat.imagePng) ...<Widget>[
          contentMediaBuildPngImageOptions(context),
          const SizedBox(height: 12),
        ],
        CryptoToolPreviewFrame(
          child: Text(
            cryptoToolText(
              context,
              contentMediaFormat == ToolboxContentMediaFormat.imagePng
                  ? 'toolbox.crypto.content_media.format_png_note'
                  : 'toolbox.crypto.content_media.format_wav_note',
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget contentMediaBuildPngImageOptions(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolSegmentedField<ContentMediaImageMinimum>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.content_media.image_min_label',
          ),
          value: contentMediaImageMinimum,
          options: const <CryptoToolOption<ContentMediaImageMinimum>>[
            CryptoToolOption<ContentMediaImageMinimum>(
              value: ContentMediaImageMinimum.auto,
              labelKey: 'toolbox.crypto.content_media.image_min_auto',
            ),
            CryptoToolOption<ContentMediaImageMinimum>(
              value: ContentMediaImageMinimum.square512,
              labelKey: 'toolbox.crypto.content_media.image_min_512',
            ),
            CryptoToolOption<ContentMediaImageMinimum>(
              value: ContentMediaImageMinimum.square1024,
              labelKey: 'toolbox.crypto.content_media.image_min_1024',
            ),
          ],
          onChanged: contentMediaBusy
              ? (_) {}
              : (value) {
                  setState(() {
                    contentMediaImageMinimum = value;
                    contentMediaClearResultOnly();
                  });
                },
        ),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxContentMediaImageFillMode>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.content_media.fill_mode_label',
          ),
          value: contentMediaImageFillMode,
          options: const <CryptoToolOption<ToolboxContentMediaImageFillMode>>[
            CryptoToolOption<ToolboxContentMediaImageFillMode>(
              value: ToolboxContentMediaImageFillMode.softGradient,
              labelKey: 'toolbox.crypto.content_media.fill_soft_gradient',
            ),
            CryptoToolOption<ToolboxContentMediaImageFillMode>(
              value: ToolboxContentMediaImageFillMode.paperGrain,
              labelKey: 'toolbox.crypto.content_media.fill_paper_grain',
            ),
            CryptoToolOption<ToolboxContentMediaImageFillMode>(
              value: ToolboxContentMediaImageFillMode.duskNoise,
              labelKey: 'toolbox.crypto.content_media.fill_dusk_noise',
            ),
          ],
          onChanged: contentMediaBusy
              ? (_) {}
              : (value) {
                  setState(() {
                    contentMediaImageFillMode = value;
                    contentMediaClearResultOnly();
                  });
                },
        ),
      ],
    );
  }
}
