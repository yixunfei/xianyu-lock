import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';
import 'steganography_wav_preview_details.dart';

mixin SteganographyPagePresentationPreview<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Widget steganographyBuildWritePreviewPanel(
    BuildContext context,
    ToolboxSteganographyCapacityCheck check,
  ) {
    final outputBytes = steganographyWritePreviewOutputBytes;
    final capacityLabel = check.dualLayer
        ? steganographyDualLayerBytesText(
            context,
            coverBytes: check.coverCapacityBytes!,
            hiddenBytes: check.hiddenCapacityBytes!,
          )
        : steganographyFormatBytes(check.capacityBytes);
    final payloadLabel = check.dualLayer
        ? steganographyDualLayerBytesText(
            context,
            coverBytes: check.coverRequiredBytes!,
            hiddenBytes: check.hiddenRequiredBytes!,
          )
        : steganographyFormatBytes(check.requiredBytes);
    final carrierValue = check.wavOutputFacts == null
        ? check.carrierLabel ??
              steganographyMediaLabel(context, check.mediaKind)
        : cryptoToolText(
            context,
            'toolbox.crypto.stego.wav_preview.carrier_wav_lsb',
          );
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.write_preview.204420b174fc',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.preflight_passed_review_capacity_out.3269f78636b0',
      ),
      children: <Widget>[
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: <Widget>[
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.carrier.6550a85a589f',
              ),
              value: carrierValue,
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.capacity.087427ad50cb',
              ),
              value: capacityLabel,
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.payload_est.a432d1159362',
              ),
              value: payloadLabel,
            ),
            if (outputBytes != null)
              CipherVaultMetricCard(
                label: cryptoToolText(
                  context,
                  'cipher_vault.ui.output_est.55ee8a4f2cab',
                ),
                value: steganographyFormatBytes(outputBytes),
              ),
          ],
        ),
        if (check.dualLayer) ...<Widget>[
          const SizedBox(height: 12),
          steganographyBuildInlineNotice(
            context,
            icon: Icons.layers_rounded,
            text: cryptoToolText(
              context,
              'cipher_vault.ui.dual_layer_writing_creates_cover_and.e6e32eee8b05',
            ),
          ),
        ],
        if (check.wavOutputFacts case final wavFacts?)
          SteganographyWavPreviewDetails(
            facts: wavFacts,
            formatBytes: steganographyFormatBytes,
          ),
      ],
    );
  }

  @override
  Widget steganographyBuildHashResultPanel(BuildContext context) {
    final result = steganographyHashResult;
    if (result == null) {
      return CryptoToolSettingsPanel(
        title: cryptoToolText(
          context,
          'cipher_vault.ui.hash_result.f13a54ecd693',
        ),
        subtitle: cryptoToolText(
          context,
          'cipher_vault.ui.hex_and_base64_digests_appear_after.02e03fad9a32',
        ),
        children: <Widget>[
          Text(
            cryptoToolText(
              context,
              'cipher_vault.ui.no_result_yet.ec5979dbfff5',
            ),
          ),
        ],
      );
    }
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.hash_result.f13a54ecd693',
      ),
      subtitle: steganographyHashLabel(context, result.algorithm),
      children: <Widget>[
        SelectableText(
          result.hex,
          key: const ValueKey<String>('life_crypto_hash_hex'),
        ),
        const SizedBox(height: 10),
        SelectableText(result.base64),
      ],
    );
  }

  @override
  Widget steganographyBuildPreviewPanel(BuildContext context) {
    if (steganographyMediaKind != ToolboxSteganographyMediaKind.image) {
      return CryptoToolSettingsPanel(
        title: cryptoToolText(
          context,
          'cipher_vault.ui.media_preview.51b3df5ad671',
        ),
        subtitle: cryptoToolText(
          context,
          'cipher_vault.ui.audio_and_video_show_file_state_here.929cd3bce02f',
        ),
        children: <Widget>[
          CryptoToolPreviewFrame(
            child: Text(
              steganographyOutputBytes == null
                  ? cryptoToolText(
                      context,
                      'cipher_vault.ui.waiting_for_generate_or_reveal.404eae4246c4',
                    )
                  : cryptoToolText(
                      context,
                      'cipher_vault.ui.output_media_size.1a32d280bd',
                      params: <String, Object?>{
                        'p0': steganographyFormatBytes(
                          steganographyOutputBytes!.length,
                        ),
                      },
                    ),
            ),
          ),
        ],
      );
    }

    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.image_preview.0bc6c6304b1c',
      ),
      subtitle: steganographyOutputPreview == null
          ? null
          : steganographyEmbedResult?.outputExtension.toUpperCase(),
      children: <Widget>[
        LayoutBuilder(
          builder: (context, constraints) {
            if (steganographyOutputPreview == null ||
                steganographySourcePreview == null) {
              final source = steganographyOutputPreview == null;
              return steganographyImageTile(
                context: context,
                titleKey: source
                    ? 'cipher_vault.ui.source.bd1f1bbdfe8e'
                    : 'cipher_vault.ui.stego.1cc36bd69b84',
                image: steganographyOutputPreview ?? steganographySourcePreview,
              );
            }
            final compact = constraints.maxWidth < 520;
            final tiles = <Widget>[
              Expanded(
                child: steganographyImageTile(
                  context: context,
                  titleKey: 'cipher_vault.ui.source.bd1f1bbdfe8e',
                  image: steganographySourcePreview,
                ),
              ),
              Expanded(
                child: steganographyImageTile(
                  context: context,
                  titleKey: 'cipher_vault.ui.stego.1cc36bd69b84',
                  image: steganographyOutputPreview,
                ),
              ),
            ];
            if (compact) {
              return Column(
                children: <Widget>[
                  steganographyImageTile(
                    context: context,
                    titleKey: 'cipher_vault.ui.source.bd1f1bbdfe8e',
                    image: steganographySourcePreview,
                  ),
                  const SizedBox(height: 10),
                  steganographyImageTile(
                    context: context,
                    titleKey: 'cipher_vault.ui.stego.1cc36bd69b84',
                    image: steganographyOutputPreview,
                  ),
                ],
              );
            }
            return Row(
              children: <Widget>[
                tiles.first,
                const SizedBox(width: 10),
                tiles.last,
              ],
            );
          },
        ),
      ],
    );
  }

  @override
  Widget steganographyBuildBoundaryPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'cipher_vault.ui.boundaries.c3b0bac973d2'),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.this_tool_processes_files_locally_an.450bd6c842a1',
      ),
      children: <Widget>[
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.stego.boundary_low_visibility',
          ),
          style: Theme.of(context).textTheme.bodySmall,
        ),
        const SizedBox(height: 8),
        Text(
          cryptoToolText(context, 'toolbox.crypto.stego.boundary_no_forensic'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
        const SizedBox(height: 8),
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.stego.boundary_cleanup_scope',
          ),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }

  @override
  Widget steganographyBuildMessagePanel(
    BuildContext context, {
    required String text,
    required IconData icon,
    required Color color,
    required Color foreground,
    bool busy = false,
  }) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, color: foreground),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  text,
                  style: Theme.of(context).textTheme.bodySmall
                      ?.copyWith(color: foreground),
                ),
              ),
            ],
          ),
          if (busy) ...<Widget>[
            const SizedBox(height: 10),
            LinearProgressIndicator(
              minHeight: 4,
              color: foreground,
              backgroundColor: foreground.withValues(alpha: 0.18),
            ),
          ],
        ],
      ),
    );
  }

  @override
  Widget steganographyBuildInlineNotice(
    BuildContext context, {
    required IconData icon,
    required String text,
  }) {
    final theme = Theme.of(context);
    return CryptoToolPreviewFrame(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 20, color: theme.colorScheme.primary),
          const SizedBox(width: 10),
          Expanded(child: Text(text, style: theme.textTheme.bodySmall)),
        ],
      ),
    );
  }

  @override
  Widget steganographyBuildAlgorithmSafetyNotice(BuildContext context) {
    return steganographyBuildInlineNotice(
      context,
      icon: Icons.verified_user_rounded,
      text: steganographyAlgorithmSafetyText(context, steganographyEncryption),
    );
  }

  @override
  ButtonStyle steganographyGreenActionButtonStyle(BuildContext context) {
    const green = Color(0xFF168A45);
    return FilledButton.styleFrom(
      backgroundColor: green,
      foregroundColor: Colors.white,
      disabledBackgroundColor: Theme.of(context)
          .colorScheme
          .surfaceContainerHighest,
      disabledForegroundColor: Theme.of(context).colorScheme.onSurfaceVariant,
      minimumSize: const Size(48, 48),
    );
  }

  @override
  String steganographyKeyFileSummary(BuildContext context) {
    final count = steganographyKeyFileEntryNames.length;
    final names = steganographyKeyFileEntryNames.take(3).join(', ');
    final suffix = count > 3 ? ' +${count - 3}' : '';
    final bytes = steganographyKeyFileBytes == null
        ? 0
        : steganographyKeyFileBytes!.length;
    return cryptoToolText(
      context,
      'cipher_vault.ui.key_file_s.83f8e7cf6c',
      params: <String, Object?>{
        'count': count,
        'p1': steganographyFormatBytes(bytes),
        'names': names,
        'suffix': suffix,
      },
    );
  }

  @override
  Widget steganographyImageTile({
    required BuildContext context,
    required String titleKey,
    required ui.Image? image,
  }) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: Theme.of(context).colorScheme.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: Theme.of(context).colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(context, titleKey),
            style: Theme.of(context).textTheme.labelLarge
                ?.copyWith(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          AspectRatio(
            aspectRatio: 1,
            child: image == null
                ? Center(
                    child: Text(
                      cryptoToolText(
                        context,
                        'cipher_vault.ui.no_preview.b2c10e9d539d',
                      ),
                    ),
                  )
                : ClipRRect(
                    borderRadius: BorderRadius.circular(10),
                    child: RawImage(image: image, fit: BoxFit.contain),
                  ),
          ),
        ],
      ),
    );
  }
}
