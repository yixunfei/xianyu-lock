import 'dart:typed_data';

enum ToolboxImageUpscaleMode { ratio, size, canvas }

enum ToolboxImageUpscaleAlgorithm { duplicate, nearest, linear, cubic, average }

enum ToolboxImageUpscaleFormat { png, jpg }

enum ToolboxImageUpscaleCanvasMode { transparent, edge, mirror, solid }

enum ToolboxImageUpscaleFailure {
  inputTooLarge,
  unsupportedImage,
  invalidScale,
  invalidTarget,
  sourceTooLarge,
  outputTooLarge,
  estimatedPeakTooLarge,
  encodedOutputTooLarge,
}

class ToolboxImageUpscaleException implements Exception {
  const ToolboxImageUpscaleException(
    this.failure, {
    this.limitBytes,
    this.maxPixels,
    this.estimatedPeakBytes,
  });

  final ToolboxImageUpscaleFailure failure;
  final int? limitBytes;
  final int? maxPixels;
  final int? estimatedPeakBytes;

  @override
  String toString() => 'ToolboxImageUpscaleException($failure)';
}

class ToolboxImageUpscaleRequest {
  const ToolboxImageUpscaleRequest({
    required this.sourceBytes,
    this.mode = ToolboxImageUpscaleMode.ratio,
    this.algorithm = ToolboxImageUpscaleAlgorithm.duplicate,
    this.format = ToolboxImageUpscaleFormat.png,
    this.canvasMode = ToolboxImageUpscaleCanvasMode.edge,
    this.scale = 2,
    this.targetWidth = 2048,
    this.targetHeight = 2048,
    this.jpegQuality = 92,
    this.canvasRgb = 0xF4F0E8,
    this.expectedSourceWidth,
    this.expectedSourceHeight,
  });

  final Uint8List sourceBytes;
  final ToolboxImageUpscaleMode mode;
  final ToolboxImageUpscaleAlgorithm algorithm;
  final ToolboxImageUpscaleFormat format;
  final ToolboxImageUpscaleCanvasMode canvasMode;
  final double scale;
  final int targetWidth;
  final int targetHeight;
  final int jpegQuality;
  final int canvasRgb;
  final int? expectedSourceWidth;
  final int? expectedSourceHeight;
}

class ToolboxImageUpscalePreflight {
  const ToolboxImageUpscalePreflight({
    required this.sourceWidth,
    required this.sourceHeight,
    required this.targetWidth,
    required this.targetHeight,
    required this.sourcePixels,
    required this.outputPixels,
    required this.estimatedPeakBytes,
  });

  final int sourceWidth;
  final int sourceHeight;
  final int targetWidth;
  final int targetHeight;
  final int sourcePixels;
  final int outputPixels;
  final int estimatedPeakBytes;
}

class ToolboxImageUpscaleResult {
  const ToolboxImageUpscaleResult({
    required this.bytes,
    required this.sourceWidth,
    required this.sourceHeight,
    required this.width,
    required this.height,
    required this.sourceBytesLength,
    required this.outputBytesLength,
  });

  final Uint8List bytes;
  final int sourceWidth;
  final int sourceHeight;
  final int width;
  final int height;
  final int sourceBytesLength;
  final int outputBytesLength;
}
