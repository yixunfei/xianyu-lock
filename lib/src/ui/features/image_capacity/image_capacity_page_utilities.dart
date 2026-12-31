import 'dart:ui' as ui;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageUtilities<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  String imageCapacityLocalizedUpscaleError(Object error) {
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    if (error is ToolboxImageUpscaleException) {
      return switch (error.failure) {
        ToolboxImageUpscaleFailure.inputTooLarge ||
        ToolboxImageUpscaleFailure.encodedOutputTooLarge => cryptoToolText(
          context,
          'cipher_vault.ui.error.image_file_too_large_with_limit',
          params: <String, Object?>{
            'limit': imageCapacityFormatBytes(
              error.limitBytes ?? ToolboxImageUpscaleService.maxInputBytes,
            ),
          },
        ),
        ToolboxImageUpscaleFailure.unsupportedImage ||
        ToolboxImageUpscaleFailure.invalidScale ||
        ToolboxImageUpscaleFailure.invalidTarget => cryptoToolText(
          context,
          'toolbox.crypto.content_media.error_image_invalid',
        ),
        ToolboxImageUpscaleFailure.sourceTooLarge ||
        ToolboxImageUpscaleFailure.outputTooLarge ||
        ToolboxImageUpscaleFailure.estimatedPeakTooLarge => cryptoToolText(
          context,
          'cipher_vault.ui.error.image_dimensions_too_large_with_limit',
          params: <String, Object?>{
            'pixels':
                error.maxPixels ?? ToolboxImageUpscaleService.maxOutputPixels,
          },
        ),
      };
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.error.operation_failed_redacted',
    );
  }

  @override
  String imageCapacityModeLabel(
    ToolboxImageUpscaleMode mode,
    BuildContext context,
  ) {
    return switch (mode) {
      ToolboxImageUpscaleMode.ratio => cryptoToolText(
        context,
        'cipher_vault.ui.by_scale.ea8b02907910',
      ),
      ToolboxImageUpscaleMode.size => cryptoToolText(
        context,
        'cipher_vault.ui.target_size.f5281cce0aac',
      ),
      ToolboxImageUpscaleMode.canvas => cryptoToolText(
        context,
        'cipher_vault.ui.canvas_expand.0d27fe89de89',
      ),
    };
  }

  @override
  String imageCapacityAlgorithmLabel(
    ToolboxImageUpscaleAlgorithm algorithm,
    BuildContext context,
  ) {
    return switch (algorithm) {
      ToolboxImageUpscaleAlgorithm.duplicate => cryptoToolText(
        context,
        'cipher_vault.ui.image_upscale.fast_duplicate_19fe43',
      ),
      ToolboxImageUpscaleAlgorithm.nearest => cryptoToolText(
        context,
        'cipher_vault.ui.image_upscale.nearest_27b4ad',
      ),
      ToolboxImageUpscaleAlgorithm.linear => cryptoToolText(
        context,
        'cipher_vault.ui.image_upscale.linear_0dcc7e',
      ),
      ToolboxImageUpscaleAlgorithm.cubic => cryptoToolText(
        context,
        'cipher_vault.ui.image_upscale.cubic_175f76',
      ),
      ToolboxImageUpscaleAlgorithm.average => cryptoToolText(
        context,
        'cipher_vault.ui.image_upscale.average_9c484a',
      ),
    };
  }

  @override
  String imageCapacityFormatLabel(
    ToolboxImageUpscaleFormat format,
    BuildContext context,
  ) {
    return switch (format) {
      ToolboxImageUpscaleFormat.png => cryptoToolText(
        context,
        'cipher_vault.ui.png_lossless.de21e3ccbc6d',
      ),
      ToolboxImageUpscaleFormat.jpg => cryptoToolText(
        context,
        'cipher_vault.ui.jpeg_smaller.590d2284a5b8',
      ),
    };
  }

  @override
  String imageCapacityCanvasModeLabel(
    ToolboxImageUpscaleCanvasMode canvasMode,
    BuildContext context,
  ) {
    return switch (canvasMode) {
      ToolboxImageUpscaleCanvasMode.transparent => cryptoToolText(
        context,
        'cipher_vault.ui.transparent.fd7f50f5a927',
      ),
      ToolboxImageUpscaleCanvasMode.edge => cryptoToolText(
        context,
        'cipher_vault.ui.edge_extend.efde37c9108d',
      ),
      ToolboxImageUpscaleCanvasMode.mirror => cryptoToolText(
        context,
        'cipher_vault.ui.mirror_fill.9281515b28ed',
      ),
      ToolboxImageUpscaleCanvasMode.solid => cryptoToolText(
        context,
        'cipher_vault.ui.solid_color.eb1e35ce00b9',
      ),
    };
  }

  @override
  String imageCapacityFormatExtension(ToolboxImageUpscaleFormat format) {
    return switch (format) {
      ToolboxImageUpscaleFormat.png => 'png',
      ToolboxImageUpscaleFormat.jpg => 'jpg',
    };
  }

  @override
  String imageCapacityBuildResultDetail(
    ImageUpscaleSettingsSnapshot settings,
    ToolboxImageUpscaleResult result,
  ) {
    final parts = <String>[
      imageCapacityModeLabel(settings.mode, context),
      imageCapacityAlgorithmLabel(settings.algorithm, context),
      imageCapacityFormatLabel(settings.format, context),
    ];
    if (settings.mode == ToolboxImageUpscaleMode.canvas) {
      parts.add(imageCapacityCanvasModeLabel(settings.canvasMode, context));
    } else if (settings.mode == ToolboxImageUpscaleMode.ratio) {
      parts.add(
        '${settings.scale.toString().replaceFirst(RegExp(r'\.0$'), '')}x',
      );
    } else {
      parts.add('${result.width}x${result.height}');
    }
    if (settings.format == ToolboxImageUpscaleFormat.jpg) {
      parts.add('q${settings.jpegQuality}');
    }
    return parts.join(' | ');
  }

  @override
  Future<ui.Image> imageCapacityDecodePreview(Uint8List bytes) async {
    final codec = await ui.instantiateImageCodec(bytes);
    try {
      final frame = await codec.getNextFrame();
      return frame.image;
    } finally {
      codec.dispose();
    }
  }

  @override
  String imageCapacityFormatBytes(int bytes) {
    if (bytes < 1024) {
      return '$bytes B';
    }
    final kb = bytes / 1024;
    if (kb < 1024) {
      return '${kb.toStringAsFixed(1)} KB';
    }
    final mb = kb / 1024;
    return '${mb.toStringAsFixed(2)} MB';
  }
}
