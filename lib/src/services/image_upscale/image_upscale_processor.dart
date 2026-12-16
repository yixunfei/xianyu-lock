import 'dart:math' as math;
import 'dart:typed_data';

import 'package:image/image.dart' as img;

import 'image_upscale_canvas_renderer.dart';
import 'image_upscale_models.dart';
import 'image_upscale_preflight.dart';

final class ImageUpscaleProcessor {
  const ImageUpscaleProcessor._();

  static ToolboxImageUpscaleResult process(ToolboxImageUpscaleRequest request) {
    final inspection = ImageUpscalePreflightPolicy.inspectRequest(request);
    final img.Image decoded;
    try {
      final frame = inspection.decoder.decodeFrame(0);
      if (frame == null || frame.width <= 0 || frame.height <= 0) {
        throw const ToolboxImageUpscaleException(
          ToolboxImageUpscaleFailure.unsupportedImage,
        );
      }
      decoded = frame;
    } on ToolboxImageUpscaleException {
      rethrow;
    } on Object {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.unsupportedImage,
      );
    }

    final orientation = decoded.exif.imageIfd.orientation;
    if (orientation != null && (orientation < 1 || orientation > 8)) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.unsupportedImage,
      );
    }
    final swapsDimensions = orientation != null && orientation >= 5;
    final orientedWidth = swapsDimensions ? decoded.height : decoded.width;
    final orientedHeight = swapsDimensions ? decoded.width : decoded.height;
    ImageUpscalePreflightPolicy.validateImageStorage(
      decoded,
      maxPixels: orientedWidth * orientedHeight,
    );
    ImageUpscalePreflightPolicy.validateExpectedSourceDimensions(
      request,
      width: orientedWidth,
      height: orientedHeight,
    );

    final exactPreflight = ImageUpscalePreflightPolicy.preflightForDimensions(
      request,
      sourceWidth: orientedWidth,
      sourceHeight: orientedHeight,
    );
    final source = orientation == null || orientation == 1
        ? decoded
        : img.bakeOrientation(decoded);
    if (source.width != orientedWidth || source.height != orientedHeight) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.unsupportedImage,
      );
    }

    final output = request.mode == ToolboxImageUpscaleMode.canvas
        ? ImageUpscaleCanvasRenderer.expand(
            source,
            request,
            targetWidth: exactPreflight.targetWidth,
            targetHeight: exactPreflight.targetHeight,
          )
        : _resizeImage(
            source,
            request.algorithm,
            targetWidth: exactPreflight.targetWidth,
            targetHeight: exactPreflight.targetHeight,
          );
    if (output.width != exactPreflight.targetWidth ||
        output.height != exactPreflight.targetHeight) {
      throw const ToolboxImageUpscaleException(
        ToolboxImageUpscaleFailure.unsupportedImage,
      );
    }
    ImageUpscalePreflightPolicy.validateImageStorage(
      output,
      maxPixels: exactPreflight.outputPixels,
    );
    final bytes = _encode(output, request);
    return ToolboxImageUpscaleResult(
      bytes: bytes,
      sourceWidth: source.width,
      sourceHeight: source.height,
      width: output.width,
      height: output.height,
      sourceBytesLength: request.sourceBytes.length,
      outputBytesLength: bytes.length,
    );
  }

  static img.Image _resizeImage(
    img.Image source,
    ToolboxImageUpscaleAlgorithm algorithm, {
    required int targetWidth,
    required int targetHeight,
  }) {
    final safeWidth = math.max(1, targetWidth);
    final safeHeight = math.max(1, targetHeight);
    if (source.width == safeWidth && source.height == safeHeight) {
      return source;
    }
    return img.copyResize(
      source,
      width: safeWidth,
      height: safeHeight,
      interpolation: _interpolationFor(algorithm),
    );
  }

  static Uint8List _encode(
    img.Image image,
    ToolboxImageUpscaleRequest request,
  ) {
    final bytes = switch (request.format) {
      ToolboxImageUpscaleFormat.png => img.encodePng(
        image,
        level: 6,
        filter: img.PngFilter.paeth,
      ),
      ToolboxImageUpscaleFormat.jpg => img.encodeJpg(
        image,
        quality: request.jpegQuality,
        chroma: img.JpegChroma.yuv444,
      ),
    };
    ImageUpscalePreflightPolicy.validateEncodedOutputLength(bytes.length);
    return bytes;
  }

  static img.Interpolation _interpolationFor(
    ToolboxImageUpscaleAlgorithm algorithm,
  ) {
    return switch (algorithm) {
      ToolboxImageUpscaleAlgorithm.duplicate => img.Interpolation.nearest,
      ToolboxImageUpscaleAlgorithm.nearest => img.Interpolation.nearest,
      ToolboxImageUpscaleAlgorithm.linear => img.Interpolation.linear,
      ToolboxImageUpscaleAlgorithm.cubic => img.Interpolation.cubic,
      ToolboxImageUpscaleAlgorithm.average => img.Interpolation.average,
    };
  }
}
