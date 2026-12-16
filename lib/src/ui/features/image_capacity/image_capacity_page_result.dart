import 'dart:ui' as ui;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageResultPresentation<
  TConfig extends ImageCapacityPageConfig
>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  Widget imageCapacityBuildActionRow(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.icon(
            key: const ValueKey<String>('crypto_image_capacity_run_button'),
            onPressed:
                imageCapacityHasSource &&
                    !imageCapacityProcessing &&
                    !imageCapacitySaving
                ? imageCapacityRunUpscale
                : null,
            style: const ButtonStyle(
              minimumSize: WidgetStatePropertyAll<Size>(Size.fromHeight(48)),
            ),
            icon: imageCapacityProcessing
                ? const SizedBox.square(
                    dimension: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.auto_fix_high_rounded),
            label: Text(
              imageCapacityProcessing
                  ? cryptoToolText(context, 'processing')
                  : cryptoToolText(
                      context,
                      'cipher_vault.ui.upscale.f3c3c4008080',
                    ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: OutlinedButton.icon(
            key: const ValueKey<String>('crypto_image_capacity_save_button'),
            onPressed:
                imageCapacityHasResult &&
                    !imageCapacityProcessing &&
                    !imageCapacitySaving
                ? imageCapacitySaveResult
                : null,
            style: const ButtonStyle(
              minimumSize: WidgetStatePropertyAll<Size>(Size.fromHeight(48)),
            ),
            icon: imageCapacitySaving
                ? const SizedBox.square(
                    dimension: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.save_alt_rounded),
            label: Text(
              imageCapacitySaving
                  ? cryptoToolText(
                      context,
                      'cipher_vault.ui.saving.2c9b4d88c6ff',
                    )
                  : cryptoToolText(
                      context,
                      'cipher_vault.ui.export.f7657dd92440',
                    ),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget imageCapacityBuildErrorPanel(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Theme.of(context).colorScheme.errorContainer,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Text(
        imageCapacityError!,
        style: Theme.of(context).textTheme.bodySmall
            ?.copyWith(color: Theme.of(context).colorScheme.onErrorContainer),
      ),
    );
  }

  @override
  Widget imageCapacityBuildSavedPanel(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Theme.of(context).colorScheme.primaryContainer,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Text(
        cryptoToolText(
          context,
          'cipher_vault.ui.saved.7b5e2b53bc',
          params: <String, Object?>{'_savedPath': imageCapacitySavedPath},
        ),
        style: Theme.of(context).textTheme.bodySmall
            ?.copyWith(color: Theme.of(context).colorScheme.onPrimaryContainer),
      ),
    );
  }

  @override
  Widget imageCapacityBuildMetricsPanel(BuildContext context) {
    if (!imageCapacityHasSource) {
      return CryptoToolSettingsPanel(
        title: cryptoToolText(
          context,
          'cipher_vault.ui.result_metrics.7fb4d460e8b5',
        ),
        subtitle: cryptoToolText(
          context,
          'cipher_vault.ui.pick_an_image_and_run_upscale_to_ins.cd06fd468d45',
        ),
        children: const <Widget>[],
      );
    }

    final sizeRatio = imageCapacityHasResult && imageCapacitySourceSize > 0
        ? (imageCapacityResultSize / imageCapacitySourceSize).toStringAsFixed(2)
        : '--';
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.result_metrics.7fb4d460e8b5',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.review_output_pixels_file_size_and_a.e702d35d94d5',
      ),
      children: <Widget>[
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: <Widget>[
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.source_pixels.39158dd7994b',
              ),
              value: '${imageCapacitySourceWidth}x$imageCapacitySourceHeight',
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.output_pixels.7d68371a55a4',
              ),
              value: imageCapacityHasResult
                  ? '${imageCapacityResultWidth}x$imageCapacityResultHeight'
                  : '--',
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.source_size.b47053a82484',
              ),
              value: imageCapacityFormatBytes(imageCapacitySourceSize),
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.output_size.bbdae54e8de3',
              ),
              value: imageCapacityHasResult
                  ? imageCapacityFormatBytes(imageCapacityResultSize)
                  : '--',
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.byte_ratio.076b1dfef3d2',
              ),
              value: imageCapacityHasResult ? '${sizeRatio}x' : '--',
            ),
            CipherVaultMetricCard(
              label: cryptoToolText(
                context,
                'cipher_vault.ui.processing_detail.e7253e93fc50',
              ),
              value: imageCapacityHasResult
                  ? (imageCapacityResultDetail ?? '--')
                  : '--',
            ),
          ],
        ),
      ],
    );
  }

  @override
  Widget imageCapacityBuildPreviewPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'cipher_vault.ui.preview.5f7afb14e386'),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.source_on_the_left_and_upscale_resul.66fc2d7f3bf5',
      ),
      children: <Widget>[
        LayoutBuilder(
          builder: (context, constraints) {
            final compact = constraints.maxWidth < 520;
            if (compact) {
              return Column(
                children: <Widget>[
                  imageCapacityPreviewTile(
                    context: context,
                    titleKey: 'cipher_vault.ui.source.bd1f1bbdfe8e',
                    image: imageCapacitySourcePreview,
                  ),
                  const SizedBox(height: 10),
                  imageCapacityPreviewTile(
                    context: context,
                    titleKey: 'cipher_vault.ui.upscaled.0580d6bc1ed7',
                    image: imageCapacityResultPreview,
                  ),
                ],
              );
            }
            return Row(
              children: <Widget>[
                Expanded(
                  child: imageCapacityPreviewTile(
                    context: context,
                    titleKey: 'cipher_vault.ui.source.bd1f1bbdfe8e',
                    image: imageCapacitySourcePreview,
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: imageCapacityPreviewTile(
                    context: context,
                    titleKey: 'cipher_vault.ui.upscaled.0580d6bc1ed7',
                    image: imageCapacityResultPreview,
                  ),
                ),
              ],
            );
          },
        ),
      ],
    );
  }

  @override
  Widget imageCapacityPreviewTile({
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
