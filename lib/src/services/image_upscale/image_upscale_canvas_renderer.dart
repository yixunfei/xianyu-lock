import 'package:image/image.dart' as img;

import 'image_upscale_models.dart';

final class ImageUpscaleCanvasRenderer {
  const ImageUpscaleCanvasRenderer._();

  static img.Image expand(
    img.Image source,
    ToolboxImageUpscaleRequest request, {
    required int targetWidth,
    required int targetHeight,
  }) {
    if (source.width == targetWidth && source.height == targetHeight) {
      return source;
    }
    if (request.canvasMode == ToolboxImageUpscaleCanvasMode.transparent) {
      return img.copyExpandCanvas(
        source,
        newWidth: targetWidth,
        newHeight: targetHeight,
      );
    }
    if (request.canvasMode == ToolboxImageUpscaleCanvasMode.solid) {
      return img.copyExpandCanvas(
        source,
        newWidth: targetWidth,
        newHeight: targetHeight,
        backgroundColor: _rgbColor(request.canvasRgb),
      );
    }

    final canvas = img.Image(
      width: targetWidth,
      height: targetHeight,
      numChannels: source.numChannels,
    );
    _fillBySampling(
      canvas: canvas,
      source: source,
      offsetX: (targetWidth - source.width) ~/ 2,
      offsetY: (targetHeight - source.height) ~/ 2,
      mirror: request.canvasMode == ToolboxImageUpscaleCanvasMode.mirror,
    );
    return canvas;
  }

  static img.ColorRgb8 _rgbColor(int rgb) {
    final value = rgb & 0xFFFFFF;
    return img.ColorRgb8(
      (value >> 16) & 0xFF,
      (value >> 8) & 0xFF,
      value & 0xFF,
    );
  }

  static void _fillBySampling({
    required img.Image canvas,
    required img.Image source,
    required int offsetX,
    required int offsetY,
    required bool mirror,
  }) {
    for (var y = 0; y < canvas.height; y += 1) {
      for (var x = 0; x < canvas.width; x += 1) {
        final inside =
            x >= offsetX &&
            x < offsetX + source.width &&
            y >= offsetY &&
            y < offsetY + source.height;
        if (inside) {
          canvas.setPixel(x, y, source.getPixel(x - offsetX, y - offsetY));
          continue;
        }
        final sampleX = mirror
            ? _mirrorSample(x - offsetX, source.width)
            : _clampSample(x - offsetX, source.width);
        final sampleY = mirror
            ? _mirrorSample(y - offsetY, source.height)
            : _clampSample(y - offsetY, source.height);
        canvas.setPixel(x, y, source.getPixel(sampleX, sampleY));
      }
    }
  }

  static int _clampSample(int value, int length) {
    if (length <= 1) {
      return 0;
    }
    return value.clamp(0, length - 1);
  }

  static int _mirrorSample(int value, int length) {
    if (length <= 1) {
      return 0;
    }
    var sample = value;
    final period = (length - 1) * 2;
    sample %= period;
    if (sample < 0) {
      sample += period;
    }
    if (sample >= length) {
      sample = period - sample;
    }
    return sample.clamp(0, length - 1);
  }
}
