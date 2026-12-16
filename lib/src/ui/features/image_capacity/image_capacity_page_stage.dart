import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageStage<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  Widget imageCapacityBuildStagePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.stage_overview.47aaca2aabf1',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.pick_an_image_then_choose_interpolat.a2f69addfd85',
      ),
      children: <Widget>[
        _imageCapacityStageMetrics(context),
        const SizedBox(height: 12),
        _imageCapacitySourceActions(context),
        const SizedBox(height: 10),
        _imageCapacitySourceOverview(context),
      ],
    );
  }

  Widget _imageCapacityStageMetrics(BuildContext context) {
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      children: <Widget>[
        CipherVaultMetricCard(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.current_mode.30bf20a5acbd',
          ),
          value: imageCapacityModeLabel(imageCapacityMode, context),
        ),
        CipherVaultMetricCard(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.algorithm.8435288f5f2f',
          ),
          value: imageCapacityAlgorithmLabel(imageCapacityAlgorithm, context),
        ),
        CipherVaultMetricCard(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.export_format.375fc1be842b',
          ),
          value: imageCapacityFormatLabel(imageCapacityFormat, context),
        ),
      ],
    );
  }

  Widget _imageCapacitySourceActions(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.tonalIcon(
            key: const ValueKey<String>('crypto_image_capacity_pick_button'),
            onPressed: imageCapacityProcessing || imageCapacitySaving
                ? null
                : imageCapacityPickImage,
            style: const ButtonStyle(
              minimumSize: WidgetStatePropertyAll<Size>(Size.fromHeight(48)),
            ),
            icon: const Icon(Icons.photo_library_rounded),
            label: Text(
              cryptoToolText(
                context,
                'cipher_vault.ui.pick_image.9ce43eb388b3',
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        IconButton.filledTonal(
          key: const ValueKey<String>('crypto_image_capacity_clear_button'),
          tooltip: cryptoToolText(context, 'cipher_vault.ui.clear.ea17218b'),
          onPressed: imageCapacityProcessing || imageCapacitySaving
              ? null
              : imageCapacityResetAll,
          constraints: const BoxConstraints.tightFor(width: 48, height: 48),
          icon: const Icon(Icons.clear_rounded),
        ),
      ],
    );
  }

  Widget _imageCapacitySourceOverview(BuildContext context) {
    final preview = imageCapacitySourcePreview;
    return CryptoToolPreviewFrame(
      child: preview == null
          ? Text(
              cryptoToolText(
                context,
                'cipher_vault.ui.no_image_selected_yet.1d4a4b1c698c',
              ),
            )
          : Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  imageCapacitySourceName ??
                      cryptoToolText(
                        context,
                        'cipher_vault.ui.unnamed_image.e89ca462aeab',
                      ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.titleSmall
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 8),
                Text(
                  '${imageCapacitySourceWidth}x$imageCapacitySourceHeight | '
                  '${imageCapacityFormatBytes(imageCapacitySourceSize)}',
                ),
                const SizedBox(height: 10),
                ClipRRect(
                  borderRadius: BorderRadius.circular(12),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxHeight: 220),
                    child: RawImage(image: preview, fit: BoxFit.contain),
                  ),
                ),
              ],
            ),
    );
  }
}
