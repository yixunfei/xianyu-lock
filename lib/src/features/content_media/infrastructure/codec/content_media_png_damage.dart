import 'dart:math' as math;
import 'dart:typed_data';

import 'package:image/image.dart' as img;
import 'package:meta/meta.dart';

import 'content_media_codec_contracts.dart';
import 'content_media_codec_utilities.dart';
import 'content_media_png_encoding.dart';

@internal
mixin ContentMediaPngDamage on ContentMediaPngEncoding {
  Uint8List simulatePngTransferDamage({
    required Uint8List imageBytes,
    ToolboxContentMediaDamageLevel level = ToolboxContentMediaDamageLevel.light,
  }) {
    final damaged = contentMediaDecodePngWithinBudget(imageBytes);
    try {
      final envelope = contentMediaExtractNaturalizedImageEnvelope(damaged);
      ToolboxContentMediaSecureWiper.clearSmallBuffer(envelope);
    } on ToolboxContentMediaException {
      throw const ToolboxContentMediaException(
        'Damage simulation requires naturalized PNG media.',
      );
    }
    contentMediaAddDamageScratches(damaged, level);
    contentMediaAddDamageBlocks(damaged, level);
    return img.encodePng(damaged, level: 1);
  }

  void contentMediaAddDamageScratches(
    img.Image image,
    ToolboxContentMediaDamageLevel level,
  ) {
    final count = level == ToolboxContentMediaDamageLevel.light ? 4 : 10;
    for (var line = 0; line < count; line += 1) {
      final y = contentMediaSecureRandom.nextInt(image.height);
      final thickness =
          1 +
          contentMediaSecureRandom.nextInt(
            level == ToolboxContentMediaDamageLevel.light ? 2 : 4,
          );
      final high = contentMediaSecureRandom.nextInt(16) << 4;
      for (var dy = 0; dy < thickness && y + dy < image.height; dy += 1) {
        for (var x = 0; x < image.width; x += 1) {
          contentMediaRewritePixelHighNibbles(
            image,
            x,
            y + dy,
            high,
            high,
            high,
          );
        }
      }
    }
  }

  void contentMediaAddDamageBlocks(
    img.Image image,
    ToolboxContentMediaDamageLevel level,
  ) {
    final count = level == ToolboxContentMediaDamageLevel.light ? 5 : 14;
    for (var block = 0; block < count; block += 1) {
      final x0 = contentMediaSecureRandom.nextInt(image.width);
      final y0 = contentMediaSecureRandom.nextInt(image.height);
      final w =
          4 +
          contentMediaSecureRandom.nextInt(
            level == ToolboxContentMediaDamageLevel.light ? 16 : 42,
          );
      final h =
          3 +
          contentMediaSecureRandom.nextInt(
            level == ToolboxContentMediaDamageLevel.light ? 10 : 28,
          );
      final rHigh = contentMediaSecureRandom.nextInt(16) << 4;
      final gHigh = contentMediaSecureRandom.nextInt(16) << 4;
      final bHigh = contentMediaSecureRandom.nextInt(16) << 4;
      for (var y = y0; y < math.min(image.height, y0 + h); y += 1) {
        for (var x = x0; x < math.min(image.width, x0 + w); x += 1) {
          contentMediaRewritePixelHighNibbles(image, x, y, rHigh, gHigh, bHigh);
        }
      }
    }
  }
}
