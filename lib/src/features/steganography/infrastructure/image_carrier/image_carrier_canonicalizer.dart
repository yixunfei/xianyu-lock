import 'package:image/image.dart' as img;

import '../../application/media_reveal_budget.dart';
import 'image_carrier_buffer_wiper.dart';
import 'image_carrier_orientation.dart';
import 'image_carrier_validation_support.dart';

final class SteganographyImageCanonicalizer {
  const SteganographyImageCanonicalizer({
    this.bufferWiper = const SteganographyImageCarrierBufferWiper(),
  });

  final SteganographyImageCarrierBufferWiper bufferWiper;

  static const SteganographyImageOrientationReader _orientationReader =
      SteganographyImageOrientationReader();

  static const SteganographyImageValidationSupport _support =
      SteganographyImageValidationSupport();

  img.Image canonicalize(
    img.Image source, {
    required String failureMessage,
    bool applyOrientation = true,
    int? orientationOverride,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final resolvedOrientation =
        orientationOverride ??
        _orientationReader
            .resolveRawOrientation(
              source.exif.imageIfd.orientation,
              failureMessage: failureMessage,
            )
            .canonicalValue;
    // Reveal/sanitize operations must read the exact decoded pixel order that
    // was used when the payload was written. A metadata orientation tag is a
    // presentation hint, not a license to move LSB positions. Write paths
    // keep the default and bake the hint into pixels before embedding.
    final orientation = applyOrientation ? resolvedOrientation : 1;
    final channels = source.hasAlpha ? 4 : 3;
    if (orientation == 1 &&
        source.format == img.Format.uint8 &&
        !source.hasPalette &&
        source.numChannels == channels) {
      return source;
    }
    final swapsAxes = orientation >= 5;
    final output = img.Image(
      width: swapsAxes ? source.height : source.width,
      height: swapsAxes ? source.width : source.height,
      format: img.Format.uint8,
      numChannels: channels,
    );
    var ownershipTransferred = false;
    try {
      _copyCanonicalPixels(source, output, orientation, revealBudget);
      revealBudget?.checkpoint();
      ownershipTransferred = true;
      return output;
    } finally {
      if (!ownershipTransferred) {
        bufferWiper.wipe(output);
      }
    }
  }

  void sanitizeMetadata(img.Image image) {
    for (final frame in image.frames) {
      frame.textData = null;
      frame.iccProfile = null;
      frame.exif = img.ExifData();
      frame.extraChannels = null;
      frame.backgroundColor = null;
      frame.loopCount = 0;
      frame.frameDuration = 0;
      frame.frameType = img.FrameType.sequence;
    }
  }

  void validateDecodedDimensions(img.Image image) {
    if (_support.exceedsPixelBudget(image.width, image.height)) {
      _support.throwDimensionLimit();
    }
  }

  void _copyCanonicalPixels(
    img.Image source,
    img.Image output,
    int orientation,
    SteganographyMediaRevealBudget? revealBudget,
  ) {
    for (var y = 0; y < source.height; y += 1) {
      if ((y & 0xff) == 0) {
        revealBudget?.checkpoint();
      }
      for (var x = 0; x < source.width; x += 1) {
        final pixel = source.getPixel(x, y);
        final (targetX, targetY) = _orientedCoordinates(
          source,
          x,
          y,
          orientation,
        );
        output.setPixelRgba(
          targetX,
          targetY,
          (pixel.rNormalized * 255).round().clamp(0, 255),
          (pixel.gNormalized * 255).round().clamp(0, 255),
          (pixel.bNormalized * 255).round().clamp(0, 255),
          source.hasAlpha
              ? (pixel.aNormalized * 255).round().clamp(0, 255)
              : 255,
        );
      }
    }
  }

  (int, int) _orientedCoordinates(
    img.Image source,
    int x,
    int y,
    int orientation,
  ) {
    return switch (orientation) {
      2 => (source.width - 1 - x, y),
      3 => (source.width - 1 - x, source.height - 1 - y),
      4 => (x, source.height - 1 - y),
      5 => (y, x),
      6 => (source.height - 1 - y, x),
      7 => (source.height - 1 - y, source.width - 1 - x),
      8 => (y, source.width - 1 - x),
      _ => (x, y),
    };
  }
}
