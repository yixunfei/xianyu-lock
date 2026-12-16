import 'dart:typed_data';

import 'image_upscale/image_upscale_models.dart';
import 'image_upscale/image_upscale_preflight.dart';
import 'image_upscale/image_upscale_processor.dart';

export 'image_upscale/image_upscale_models.dart';

class ToolboxImageUpscaleService {
  const ToolboxImageUpscaleService._();

  static const int maxInputBytes = ImageUpscalePreflightPolicy.maxInputBytes;
  static const int maxEncodedOutputBytes =
      ImageUpscalePreflightPolicy.maxEncodedOutputBytes;
  static const int maxSourcePixels =
      ImageUpscalePreflightPolicy.maxSourcePixels;
  static const int maxOutputPixels =
      ImageUpscalePreflightPolicy.maxOutputPixels;
  static const int maxSide = ImageUpscalePreflightPolicy.maxSide;
  static const int maxEstimatedPeakBytes =
      ImageUpscalePreflightPolicy.maxEstimatedPeakBytes;
  static const int maxPreviewStagingPeakBytes =
      ImageUpscalePreflightPolicy.maxPreviewStagingPeakBytes;
  static const double minScale = ImageUpscalePreflightPolicy.minScale;
  static const double maxScale = ImageUpscalePreflightPolicy.maxScale;

  static ToolboxImageUpscaleResult process(ToolboxImageUpscaleRequest request) {
    return ImageUpscaleProcessor.process(request);
  }

  static void validateSourceDimensionsForPreview(Uint8List bytes) {
    ImageUpscalePreflightPolicy.validateSourceDimensionsForPreview(bytes);
  }

  static void validateEncodedInputLength(int length) {
    ImageUpscalePreflightPolicy.validateEncodedInputLength(length);
  }

  static void validateEncodedOutputLength(int length) {
    ImageUpscalePreflightPolicy.validateEncodedOutputLength(length);
  }

  static ToolboxImageUpscalePreflight preflight(
    ToolboxImageUpscaleRequest request,
  ) {
    return ImageUpscalePreflightPolicy.preflight(request);
  }

  static int estimatePeakBytes({
    required int inputBytes,
    required int sourcePixels,
    required int outputPixels,
  }) {
    return ImageUpscalePreflightPolicy.estimatePeakBytes(
      inputBytes: inputBytes,
      sourcePixels: sourcePixels,
      outputPixels: outputPixels,
    );
  }

  static int estimatePreviewStagingPeakBytes({required int inputBytes}) {
    return ImageUpscalePreflightPolicy.estimatePreviewStagingPeakBytes(
      inputBytes: inputBytes,
    );
  }

  static ({int width, int height}) expectedSize(
    int sourceWidth,
    int sourceHeight,
    ToolboxImageUpscaleRequest request,
  ) {
    return ImageUpscalePreflightPolicy.expectedSize(
      sourceWidth,
      sourceHeight,
      request,
    );
  }
}
