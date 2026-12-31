import 'dart:math' as math;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

typedef _ImageCapacityDimensionBounds = ({
  double maxWidth,
  double maxHeight,
  double clampedWidth,
  double clampedHeight,
});

mixin ImageCapacityPageConfigPresentation<
  TConfig extends ImageCapacityPageConfig
>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  Widget imageCapacityBuildConfigPanel(BuildContext context) {
    final bounds = _imageCapacityDimensionBounds();
    final expected = imageCapacityExpectedSize();
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.upscale_settings.6ef8ad1fe903',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.use_common_interpolation_algorithms.4688ec98af92',
      ),
      children: <Widget>[
        _imageCapacityModeField(context),
        const SizedBox(height: 12),
        _imageCapacityAlgorithmField(context),
        const SizedBox(height: 12),
        _imageCapacityFormatField(context),
        const SizedBox(height: 12),
        ..._imageCapacitySizingControls(context, bounds),
        ..._imageCapacityCanvasControls(context),
        if (imageCapacityUsesJpegQuality) ...<Widget>[
          const SizedBox(height: 12),
          _imageCapacityJpegQualityField(context),
        ],
        const SizedBox(height: 8),
        Text(
          cryptoToolText(
            context,
            'cipher_vault.ui.note_this_is_local_interpolation_and.f3fdedfff2f6',
          ),
          style: Theme.of(context).textTheme.bodySmall,
        ),
        const SizedBox(height: 8),
        if (imageCapacityHasSource && expected.width == 0)
          Text(
            cryptoToolText(
              context,
              'cipher_vault.ui.upscale_adjust_size',
              params: {
                'pixels': ToolboxImageUpscaleService.maxOutputPixels,
                'side': ToolboxImageUpscaleService.maxSide,
              },
            ),
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          )
        else
          Text(
            cryptoToolText(
              context,
              'cipher_vault.ui.expected_output_x.ae4ed3378c',
              params: <String, Object?>{
                'p0': expected.width,
                'p1': expected.height,
              },
            ),
            style: Theme.of(context).textTheme.bodySmall,
          ),
      ],
    );
  }

  _ImageCapacityDimensionBounds _imageCapacityDimensionBounds() {
    final sourceWidth = imageCapacitySourceWidth > 0
        ? imageCapacitySourceWidth
        : 512;
    final sourceHeight = imageCapacitySourceHeight > 0
        ? imageCapacitySourceHeight
        : 512;
    final maxWidth = math.min(
      ToolboxImageUpscaleService.maxSide.toDouble(),
      math.max(
        sourceWidth.toDouble() * ToolboxImageUpscaleService.maxScale,
        512.0,
      ),
    );
    final maxHeight = math.min(
      ToolboxImageUpscaleService.maxSide.toDouble(),
      math.max(
        sourceHeight.toDouble() * ToolboxImageUpscaleService.maxScale,
        512.0,
      ),
    );
    return (
      maxWidth: maxWidth,
      maxHeight: maxHeight,
      clampedWidth: imageCapacityTargetWidth
          .clamp(math.max(32, imageCapacitySourceWidth), maxWidth)
          .toDouble(),
      clampedHeight: imageCapacityTargetHeight
          .clamp(math.max(32, imageCapacitySourceHeight), maxHeight)
          .toDouble(),
    );
  }

  Widget _imageCapacityModeField(BuildContext context) {
    return KeyedSubtree(
      key: const ValueKey<String>('crypto_image_capacity_mode_field'),
      child: CryptoToolSegmentedField<ToolboxImageUpscaleMode>(
        label: cryptoToolText(
          context,
          'cipher_vault.ui.upscale_mode.693d7c5c6529',
        ),
        value: imageCapacityMode,
        options: const <CryptoToolOption<ToolboxImageUpscaleMode>>[
          CryptoToolOption<ToolboxImageUpscaleMode>(
            value: ToolboxImageUpscaleMode.ratio,
            labelKey: 'cipher_vault.ui.by_scale.ea8b02907910',
          ),
          CryptoToolOption<ToolboxImageUpscaleMode>(
            value: ToolboxImageUpscaleMode.size,
            labelKey: 'cipher_vault.ui.target_size.f5281cce0aac',
          ),
          CryptoToolOption<ToolboxImageUpscaleMode>(
            value: ToolboxImageUpscaleMode.canvas,
            labelKey: 'cipher_vault.ui.canvas_expand.0d27fe89de89',
          ),
        ],
        onChanged: (value) => setState(() {
          imageCapacityMode = value;
          if (value == ToolboxImageUpscaleMode.canvas &&
              imageCapacityCanvasMode ==
                  ToolboxImageUpscaleCanvasMode.transparent) {
            imageCapacityFormat = ToolboxImageUpscaleFormat.png;
          }
        }),
      ),
    );
  }

  Widget _imageCapacityAlgorithmField(BuildContext context) {
    return KeyedSubtree(
      key: const ValueKey<String>('crypto_image_capacity_algorithm_field'),
      child: CryptoToolSegmentedField<ToolboxImageUpscaleAlgorithm>(
        label: cryptoToolText(
          context,
          'cipher_vault.ui.interpolation.8b6ac3aa65a1',
        ),
        value: imageCapacityAlgorithm,
        options: const <CryptoToolOption<ToolboxImageUpscaleAlgorithm>>[
          CryptoToolOption<ToolboxImageUpscaleAlgorithm>(
            value: ToolboxImageUpscaleAlgorithm.duplicate,
            labelKey: 'cipher_vault.ui.image_upscale.fast_duplicate_19fe43',
          ),
          CryptoToolOption<ToolboxImageUpscaleAlgorithm>(
            value: ToolboxImageUpscaleAlgorithm.nearest,
            labelKey: 'cipher_vault.ui.image_upscale.nearest_27b4ad',
          ),
          CryptoToolOption<ToolboxImageUpscaleAlgorithm>(
            value: ToolboxImageUpscaleAlgorithm.linear,
            labelKey: 'cipher_vault.ui.image_upscale.linear_0dcc7e',
          ),
          CryptoToolOption<ToolboxImageUpscaleAlgorithm>(
            value: ToolboxImageUpscaleAlgorithm.cubic,
            labelKey: 'cipher_vault.ui.image_upscale.cubic_175f76',
          ),
          CryptoToolOption<ToolboxImageUpscaleAlgorithm>(
            value: ToolboxImageUpscaleAlgorithm.average,
            labelKey: 'cipher_vault.ui.image_upscale.average_9c484a',
          ),
        ],
        onChanged: (value) => setState(() => imageCapacityAlgorithm = value),
      ),
    );
  }

  Widget _imageCapacityFormatField(BuildContext context) {
    return KeyedSubtree(
      key: const ValueKey<String>('crypto_image_capacity_format_field'),
      child: CryptoToolSegmentedField<ToolboxImageUpscaleFormat>(
        label: cryptoToolText(
          context,
          'cipher_vault.ui.export_format.798da28c2095',
        ),
        value: imageCapacityFormat,
        options: <CryptoToolOption<ToolboxImageUpscaleFormat>>[
          const CryptoToolOption<ToolboxImageUpscaleFormat>(
            value: ToolboxImageUpscaleFormat.png,
            labelKey: 'cipher_vault.ui.png_lossless.de21e3ccbc6d',
          ),
          if (imageCapacityMode != ToolboxImageUpscaleMode.canvas ||
              imageCapacityCanvasMode !=
                  ToolboxImageUpscaleCanvasMode.transparent)
            const CryptoToolOption<ToolboxImageUpscaleFormat>(
              value: ToolboxImageUpscaleFormat.jpg,
              labelKey: 'cipher_vault.ui.jpeg_smaller.590d2284a5b8',
            ),
        ],
        onChanged: (value) => setState(() => imageCapacityFormat = value),
      ),
    );
  }

  List<Widget> _imageCapacitySizingControls(
    BuildContext context,
    _ImageCapacityDimensionBounds bounds,
  ) {
    if (imageCapacityMode == ToolboxImageUpscaleMode.ratio) {
      return <Widget>[_imageCapacityRatioControls(context)];
    }
    return <Widget>[
      _imageCapacityDimensionField(
        context: context,
        labelKey: 'cipher_vault.ui.target_width.28e0428cadba',
        value: bounds.clampedWidth,
        minimum: math.max(32, imageCapacitySourceWidth).toDouble(),
        maximum: bounds.maxWidth,
        onChanged: (value) => imageCapacityTargetWidth = value,
      ),
      const SizedBox(height: 12),
      _imageCapacityDimensionField(
        context: context,
        labelKey: 'cipher_vault.ui.target_height.ac54c80c0ee8',
        value: bounds.clampedHeight,
        minimum: math.max(32, imageCapacitySourceHeight).toDouble(),
        maximum: bounds.maxHeight,
        onChanged: (value) => imageCapacityTargetHeight = value,
      ),
    ];
  }

  Widget _imageCapacityRatioControls(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolSliderField(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.scale_factor.dab68efca3e3',
          ),
          valueText: '${imageCapacityScale.toString()}x',
          value: imageCapacityScale.isFinite
              ? imageCapacityScale
                    .clamp(
                      ToolboxImageUpscaleService.minScale,
                      ToolboxImageUpscaleService.maxScale,
                    )
                    .toDouble()
              : ToolboxImageUpscaleService.minScale,
          min: ToolboxImageUpscaleService.minScale,
          max: ToolboxImageUpscaleService.maxScale,
          divisions:
              ((ToolboxImageUpscaleService.maxScale -
                          ToolboxImageUpscaleService.minScale) *
                      4)
                  .round(),
          onChanged: imageCapacityHasSource
              ? (value) => setState(() {
                  imageCapacityScale = value;
                  imageCapacityCustomScaleController.text = value.toString();
                })
              : (_) {},
        ),
        const SizedBox(height: 8),
        TextField(
          key: const ValueKey<String>(
            'crypto_image_capacity_custom_scale_field',
          ),
          controller: imageCapacityCustomScaleController,
          keyboardType: const TextInputType.numberWithOptions(decimal: true),
          enabled:
              imageCapacityHasSource &&
              !imageCapacityProcessing &&
              !imageCapacitySaving,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'cipher_vault.ui.custom_scale.405d379ffb69',
            ),
            hintText: cryptoToolText(
              context,
              'cipher_vault.ui.for_example_2_3_5_12.8a2e1c4ebee8',
            ),
            suffixText: 'x',
          ),
          onSubmitted: (_) => imageCapacitySyncCustomScaleFromInput(),
          onChanged: (_) => imageCapacitySyncCustomScaleFromInput(),
        ),
      ],
    );
  }

  Widget _imageCapacityDimensionField({
    required BuildContext context,
    required String labelKey,
    required double value,
    required double maximum,
    required double minimum,
    required ValueChanged<double> onChanged,
  }) {
    return CryptoToolSliderField(
      label: cryptoToolText(context, labelKey),
      valueText: '${value.round()} px',
      value: value,
      min: minimum,
      max: maximum,
      divisions: math.max(1, ((maximum - minimum) / 8).floor()),
      onChanged: imageCapacityHasSource
          ? (next) => setState(() => onChanged(next))
          : (_) {},
    );
  }

  List<Widget> _imageCapacityCanvasControls(BuildContext context) {
    if (!imageCapacityUsesCanvasMode) {
      return const <Widget>[];
    }
    return <Widget>[
      const SizedBox(height: 12),
      KeyedSubtree(
        key: const ValueKey<String>('crypto_image_capacity_canvas_mode_field'),
        child: CryptoToolSegmentedField<ToolboxImageUpscaleCanvasMode>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.canvas_fill.b63ff848a9bc',
          ),
          value: imageCapacityCanvasMode,
          options: const <CryptoToolOption<ToolboxImageUpscaleCanvasMode>>[
            CryptoToolOption<ToolboxImageUpscaleCanvasMode>(
              value: ToolboxImageUpscaleCanvasMode.edge,
              labelKey: 'cipher_vault.ui.edge_extend.efde37c9108d',
            ),
            CryptoToolOption<ToolboxImageUpscaleCanvasMode>(
              value: ToolboxImageUpscaleCanvasMode.mirror,
              labelKey: 'cipher_vault.ui.mirror_fill.9281515b28ed',
            ),
            CryptoToolOption<ToolboxImageUpscaleCanvasMode>(
              value: ToolboxImageUpscaleCanvasMode.solid,
              labelKey: 'cipher_vault.ui.solid_color.eb1e35ce00b9',
            ),
            CryptoToolOption<ToolboxImageUpscaleCanvasMode>(
              value: ToolboxImageUpscaleCanvasMode.transparent,
              labelKey: 'cipher_vault.ui.transparent.fd7f50f5a927',
            ),
          ],
          onChanged: (value) => setState(() {
            imageCapacityCanvasMode = value;
            if (value == ToolboxImageUpscaleCanvasMode.transparent) {
              imageCapacityFormat = ToolboxImageUpscaleFormat.png;
            }
          }),
        ),
      ),
      if (imageCapacityCanvasMode ==
          ToolboxImageUpscaleCanvasMode.solid) ...<Widget>[
        const SizedBox(height: 12),
        _imageCapacityCanvasColorField(context),
      ],
    ];
  }

  Widget _imageCapacityCanvasColorField(BuildContext context) {
    return CryptoToolColorField(
      label: cryptoToolText(
        context,
        'cipher_vault.ui.canvas_color.3ca332bf78d6',
      ),
      value: imageCapacityCanvasColor,
      options: const <CryptoToolColorOption>[
        CryptoToolColorOption(
          color: Color(0xFFF4F0E8),
          labelKey: 'cipher_vault.ui.warm_ivory.638874eeb403',
        ),
        CryptoToolColorOption(
          color: Color(0xFF111827),
          labelKey: 'cipher_vault.ui.ink_dark.29252d08994a',
        ),
        CryptoToolColorOption(
          color: Color(0xFF2563EB),
          labelKey: 'cipher_vault.ui.blue.e74cca65888f',
        ),
        CryptoToolColorOption(
          color: Color(0xFF16A34A),
          labelKey: 'cipher_vault.ui.green.c52c94d8b79e',
        ),
        CryptoToolColorOption(
          color: Color(0xFFF97316),
          labelKey: 'cipher_vault.ui.orange.314513e06d79',
        ),
      ],
      onChanged: (value) => setState(() => imageCapacityCanvasColor = value),
    );
  }

  Widget _imageCapacityJpegQualityField(BuildContext context) {
    return CryptoToolSliderField(
      label: cryptoToolText(
        context,
        'cipher_vault.ui.jpeg_quality.6f509fde325f',
      ),
      valueText: '${imageCapacityJpegQuality.round()}',
      value: imageCapacityJpegQuality,
      min: 60,
      max: 100,
      divisions: 40,
      onChanged: (value) => setState(() => imageCapacityJpegQuality = value),
    );
  }
}
