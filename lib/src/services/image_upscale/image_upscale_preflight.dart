import 'dart:math' as math;
import 'dart:typed_data';

import 'package:image/image.dart' as img;

import 'image_upscale_models.dart';

final class ImageUpscaleInspection {
  const ImageUpscaleInspection({
    required this.decoder,
    required this.preflight,
  });

  final img.Decoder decoder;
  final ToolboxImageUpscalePreflight preflight;
}

final class ImageUpscalePreflightPolicy {
  const ImageUpscalePreflightPolicy._();

  // This whole-image pipeline is intentionally bounded for low-memory devices.
  static const int maxInputBytes = 12 * 1024 * 1024;
  static const int maxEncodedOutputBytes = 20 * 1024 * 1024;
  static const int maxSourcePixels = 3 * 1024 * 1024;
  static const int maxOutputPixels = 4 * 1024 * 1024;
  static const int maxSide = 8192;
  static const int maxEstimatedPeakBytes = 224 * 1024 * 1024;
  static const int maxPreviewStagingPeakBytes = 88 * 1024 * 1024;
  static const int _estimatedFixedWorkingBytes = 16 * 1024 * 1024;
  static const int _estimatedInputCopies = 2;
  static const int _maxWorkerBytesPerPixel = 8;
  static const int _estimatedSourceBytesPerPixel = 28;
  static const int _estimatedOutputBytesPerPixel = 32;
  static const int _previewBytesPerPixel = 16;
  static const double minScale = 1;
  static const double maxScale = 16;

  static void validateSourceDimensionsForPreview(Uint8List bytes) {
    _probeSource(bytes);
  }

  static void validateEncodedInputLength(int length) {
    if (length <= 0 || length > maxInputBytes) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.inputTooLarge,
        limitBytes: maxInputBytes,
      );
    }
  }

  static void validateEncodedOutputLength(int length) {
    if (length <= 0 || length > maxEncodedOutputBytes) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.encodedOutputTooLarge,
        limitBytes: maxEncodedOutputBytes,
      );
    }
  }

  static ToolboxImageUpscalePreflight preflight(
    ToolboxImageUpscaleRequest request,
  ) {
    return inspectRequest(request).preflight;
  }

  static int estimatePeakBytes({
    required int inputBytes,
    required int sourcePixels,
    required int outputPixels,
  }) {
    if (inputBytes < 0 || sourcePixels < 0 || outputPixels < 0) {
      throw ArgumentError('Image peak estimate values must be non-negative.');
    }
    // Conservative simultaneous working-set model: encoded input copies,
    // source decode/orientation buffers, output codec buffers and fixed costs.
    return _estimatedFixedWorkingBytes +
        inputBytes * _estimatedInputCopies +
        sourcePixels * _estimatedSourceBytesPerPixel +
        outputPixels * _estimatedOutputBytesPerPixel;
  }

  static int estimatePreviewStagingPeakBytes({required int inputBytes}) {
    validateEncodedInputLength(inputBytes);
    return _estimatedFixedWorkingBytes +
        inputBytes * _estimatedInputCopies +
        maxSourcePixels * _previewBytesPerPixel;
  }

  static ImageUpscaleInspection inspectRequest(
    ToolboxImageUpscaleRequest request,
  ) {
    if (request.mode == ToolboxImageUpscaleMode.canvas &&
        request.canvasMode == ToolboxImageUpscaleCanvasMode.transparent &&
        request.format != ToolboxImageUpscaleFormat.png) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidTarget,
      );
    }
    final probe = _probeSource(request.sourceBytes);
    final candidates = _candidateSourceDimensions(request, probe.info);
    ToolboxImageUpscalePreflight? highest;
    for (final candidate in candidates) {
      final checked = preflightForDimensions(
        request,
        sourceWidth: candidate.width,
        sourceHeight: candidate.height,
      );
      if (highest == null ||
          checked.estimatedPeakBytes > highest.estimatedPeakBytes) {
        highest = checked;
      }
    }
    return ImageUpscaleInspection(decoder: probe.decoder, preflight: highest!);
  }

  /// Reads only decoder metadata before any full pixel allocation. Animated
  /// and multi-page inputs are rejected because they multiply every pixel
  /// buffer in this non-streaming pipeline.
  static ({img.Decoder decoder, img.DecodeInfo info}) _probeSource(
    Uint8List bytes,
  ) {
    validateEncodedInputLength(bytes.length);
    try {
      final decoder = img.findDecoderForData(bytes);
      if (decoder == null) {
        throw const ToolboxImageUpscaleException(
          ToolboxImageUpscaleFailure.unsupportedImage,
        );
      }
      final info = decoder.startDecode(bytes);
      if (info == null || info.numFrames != 1) {
        throw const ToolboxImageUpscaleException(
          ToolboxImageUpscaleFailure.unsupportedImage,
        );
      }
      _validateSourceDimensions(info.width, info.height);
      return (decoder: decoder, info: info);
    } on ToolboxImageUpscaleException {
      rethrow;
    } on Object {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.unsupportedImage,
      );
    }
  }

  static List<({int width, int height})> _candidateSourceDimensions(
    ToolboxImageUpscaleRequest request,
    img.DecodeInfo info,
  ) {
    final expectedWidth = request.expectedSourceWidth;
    final expectedHeight = request.expectedSourceHeight;
    if ((expectedWidth == null) != (expectedHeight == null)) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidTarget,
      );
    }
    if (expectedWidth != null && expectedHeight != null) {
      final matchesHeader =
          expectedWidth == info.width && expectedHeight == info.height;
      final matchesSwappedHeader =
          expectedWidth == info.height && expectedHeight == info.width;
      if (expectedWidth <= 0 ||
          expectedHeight <= 0 ||
          (!matchesHeader && !matchesSwappedHeader)) {
        throw const ToolboxImageUpscaleException(
          ToolboxImageUpscaleFailure.invalidTarget,
        );
      }
      return <({int width, int height})>[
        (width: expectedWidth, height: expectedHeight),
      ];
    }

    final candidates = <({int width, int height})>[
      (width: info.width, height: info.height),
    ];
    if (info.width != info.height) {
      candidates.add((width: info.height, height: info.width));
    }
    return candidates;
  }

  static void validateExpectedSourceDimensions(
    ToolboxImageUpscaleRequest request, {
    required int width,
    required int height,
  }) {
    final expectedWidth = request.expectedSourceWidth;
    final expectedHeight = request.expectedSourceHeight;
    if (expectedWidth == null && expectedHeight == null) {
      return;
    }
    if (expectedWidth != width || expectedHeight != height) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidTarget,
      );
    }
  }

  static ToolboxImageUpscalePreflight preflightForDimensions(
    ToolboxImageUpscaleRequest request, {
    required int sourceWidth,
    required int sourceHeight,
  }) {
    _validateEncodingOptions(request);
    _validateSourceDimensions(sourceWidth, sourceHeight);
    final target = _targetDimensions(
      sourceWidth: sourceWidth,
      sourceHeight: sourceHeight,
      request: request,
    );
    final sourcePixels = sourceWidth * sourceHeight;
    final outputPixels = target.width * target.height;
    final estimatedPeakBytes = estimatePeakBytes(
      inputBytes: request.sourceBytes.length,
      sourcePixels: sourcePixels,
      outputPixels: outputPixels,
    );
    if (estimatedPeakBytes > maxEstimatedPeakBytes) {
      throw ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.estimatedPeakTooLarge,
        limitBytes: maxEstimatedPeakBytes,
        maxPixels: maxOutputPixels,
        estimatedPeakBytes: estimatedPeakBytes,
      );
    }
    return ToolboxImageUpscalePreflight(
      sourceWidth: sourceWidth,
      sourceHeight: sourceHeight,
      targetWidth: target.width,
      targetHeight: target.height,
      sourcePixels: sourcePixels,
      outputPixels: outputPixels,
      estimatedPeakBytes: estimatedPeakBytes,
    );
  }

  static void _validateSourceDimensions(int width, int height) {
    if (width <= 0 || height <= 0) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.unsupportedImage,
      );
    }
    if (width > maxSide ||
        height > maxSide ||
        width > maxSourcePixels ~/ height) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.sourceTooLarge,
        maxPixels: maxSourcePixels,
      );
    }
  }

  static void validateImageStorage(img.Image image, {required int maxPixels}) {
    var storageBytes = image.lengthInBytes;
    final extraChannels = image.extraChannels;
    if (extraChannels != null) {
      for (final channel in extraChannels.values) {
        storageBytes += channel.lengthInBytes;
      }
    }
    if (storageBytes > maxPixels * _maxWorkerBytesPerPixel) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.sourceTooLarge,
        maxPixels: maxSourcePixels,
      );
    }
  }

  static ({int width, int height}) expectedSize(
    int sourceWidth,
    int sourceHeight,
    ToolboxImageUpscaleRequest request,
  ) {
    if (sourceWidth <= 0 || sourceHeight <= 0) {
      return (
        width: request.mode == ToolboxImageUpscaleMode.ratio
            ? 0
            : request.targetWidth,
        height: request.mode == ToolboxImageUpscaleMode.ratio
            ? 0
            : request.targetHeight,
      );
    }
    _validateSourceDimensions(sourceWidth, sourceHeight);
    return _targetDimensions(
      sourceWidth: sourceWidth,
      sourceHeight: sourceHeight,
      request: request,
    );
  }

  static ({int width, int height}) _targetDimensions({
    required int sourceWidth,
    required int sourceHeight,
    required ToolboxImageUpscaleRequest request,
  }) {
    final width = switch (request.mode) {
      ToolboxImageUpscaleMode.ratio => _scaledSide(sourceWidth, request.scale),
      ToolboxImageUpscaleMode.size || ToolboxImageUpscaleMode.canvas =>
        math.max(sourceWidth, request.targetWidth),
    };
    final height = switch (request.mode) {
      ToolboxImageUpscaleMode.ratio => _scaledSide(sourceHeight, request.scale),
      ToolboxImageUpscaleMode.size || ToolboxImageUpscaleMode.canvas =>
        math.max(sourceHeight, request.targetHeight),
    };
    _validateTarget(width, height);
    return (width: width, height: height);
  }

  static int _scaledSide(int sourceSide, double scale) {
    if (scale.isNaN ||
        scale.isInfinite ||
        scale < minScale ||
        scale > maxScale) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidScale,
      );
    }
    return math.max(1, (sourceSide * scale).round());
  }

  static void _validateTarget(int width, int height) {
    if (width <= 0 || height <= 0) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidTarget,
      );
    }
    if (width > maxSide ||
        height > maxSide ||
        width > maxOutputPixels ~/ height) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.outputTooLarge,
        maxPixels: maxOutputPixels,
      );
    }
  }

  static void _validateEncodingOptions(ToolboxImageUpscaleRequest request) {
    if (request.format == ToolboxImageUpscaleFormat.jpg &&
        (request.jpegQuality < 60 || request.jpegQuality > 100)) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidTarget,
      );
    }
    if (request.mode == ToolboxImageUpscaleMode.canvas &&
        request.canvasMode == ToolboxImageUpscaleCanvasMode.solid &&
        (request.canvasRgb < 0 || request.canvasRgb > 0xFFFFFF)) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.invalidTarget,
      );
    }
  }
}
