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
    final mode = request.canvasMode;
    final solid = mode == ToolboxImageUpscaleCanvasMode.solid;
    final transparent = mode == ToolboxImageUpscaleCanvasMode.transparent;
    final format =
        source.format == img.Format.uint16 &&
            request.format == ToolboxImageUpscaleFormat.png
        ? img.Format.uint16
        : img.Format.uint8;
    final canvas = img.Image(
      width: targetWidth,
      height: targetHeight,
      format: format,
      numChannels: transparent || source.hasAlpha ? 4 : 3,
    );
    final max = canvas.maxChannelValue.toInt();
    final offsetX = (targetWidth - source.width) ~/ 2;
    final offsetY = (targetHeight - source.height) ~/ 2;
    final sample = mode == ToolboxImageUpscaleCanvasMode.mirror
        ? _mirrorSample
        : _clampSample;
    int component(int shift) =>
        ((request.canvasRgb >> shift) & 255) * max ~/ 255;
    final red = component(16);
    final green = component(8);
    final blue = component(0);
    for (var y = 0; y < canvas.height; y++) {
      final sy = y - offsetY;
      for (var x = 0; x < canvas.width; x++) {
        final sx = x - offsetX;
        final outside =
            sx < 0 || sy < 0 || sx >= source.width || sy >= source.height;
        if (outside && transparent) continue;
        if (outside && solid) {
          canvas.setPixelRgba(x, y, red, green, blue, max);
          continue;
        }
        final pixel = source.getPixel(
          outside ? sample(sx, source.width) : sx,
          outside ? sample(sy, source.height) : sy,
        );
        final gray = !source.hasPalette && source.numChannels < 3;
        final r = (pixel.rNormalized * max).round();
        canvas.setPixelRgba(
          x,
          y,
          r,
          gray ? r : (pixel.gNormalized * max).round(),
          gray ? r : (pixel.bNormalized * max).round(),
          source.hasAlpha ? (pixel.aNormalized * max).round() : max,
        );
      }
    }
    return canvas;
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
