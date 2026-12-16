import 'dart:math' as math;
import 'dart:typed_data';

import 'package:image/image.dart' as img;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import 'content_media_codec_contracts.dart';
import 'content_media_codec_policy.dart';
import 'content_media_codec_types.dart';
import 'content_media_codec_utilities.dart';
import 'content_media_envelope_codec.dart';

@internal
mixin ContentMediaPngPayloadCodec on ContentMediaEnvelopeCodec {
  img.Image contentMediaDecodePngWithinBudget(Uint8List imageBytes) {
    contentMediaValidatePngProcessingBudget(imageBytes);
    for (var offset = 8; offset + 12 <= imageBytes.length;) {
      final length = contentMediaReadPngUint32(imageBytes, offset);
      if (length > imageBytes.length - offset - 12) {
        throw const ToolboxContentMediaException('Invalid PNG chunk length.');
      }
      final type = contentMediaReadPngUint32(imageBytes, offset + 4);
      if (type == 0x6163544c || type == 0x6663544c || type == 0x66644154) {
        throw const ToolboxContentMediaException('Choose a static PNG image.');
      }
      offset += length + 12;
    }
    contentMediaValidateDecodableDimensions(imageBytes);
    final img.Image decoded;
    try {
      final image = img.decodePng(imageBytes, frame: 0);
      if (image == null) {
        throw const ToolboxContentMediaException(
          'Image media is invalid or unsupported.',
        );
      }
      decoded = image;
    } on ToolboxContentMediaException {
      rethrow;
    } catch (_) {
      throw const ToolboxContentMediaException(
        'Image media is invalid or unsupported.',
      );
    }
    contentMediaValidatePngWorkingSet(
      encodedBytes: imageBytes.length,
      width: decoded.width,
      height: decoded.height,
      kdfWorkingMemoryBytes:
          ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    );
    return decoded;
  }

  Uint8List contentMediaExtractNaturalizedImageEnvelope(img.Image decoded) {
    final availablePayloadBytes = decoded.width * decoded.height * 3 ~/ 2;
    final header = contentMediaReadImageNibbleBytes(
      decoded,
      byteOffset: 0,
      byteLength: contentMediaPayloadHeaderBytes,
    );
    final envelopeLength = contentMediaValidatedEnvelopeLength(
      header,
      availablePayloadBytes: availablePayloadBytes,
    );
    final envelope = contentMediaReadImageNibbleBytes(
      decoded,
      byteOffset: contentMediaPayloadHeaderBytes,
      byteLength: envelopeLength,
    );
    contentMediaValidatePayloadDigest(header, envelope);
    return envelope;
  }

  Uint8List contentMediaReadImageNibbleBytes(
    img.Image image, {
    required int byteOffset,
    required int byteLength,
  }) {
    if (byteOffset < 0 || byteLength < 0) {
      throw const ToolboxContentMediaException(
        'Encrypted media payload length is invalid.',
      );
    }
    final startChannel = byteOffset * 2;
    final endChannel = (byteOffset + byteLength) * 2;
    if (endChannel > image.width * image.height * 3) {
      throw const ToolboxContentMediaException(
        'Encrypted media payload is incomplete.',
      );
    }
    final output = Uint8List(byteLength);
    var flatChannel = 0;
    var pendingHighNibble = -1;
    var outputOffset = 0;
    for (var y = 0; y < image.height && outputOffset < byteLength; y += 1) {
      for (var x = 0; x < image.width && outputOffset < byteLength; x += 1) {
        final pixel = image.getPixel(x, y);
        for (var channelIndex = 0; channelIndex < 3; channelIndex += 1) {
          final channel = switch (channelIndex) {
            0 => pixel.r.toInt(),
            1 => pixel.g.toInt(),
            _ => pixel.b.toInt(),
          };
          if (flatChannel >= endChannel) {
            break;
          }
          if (flatChannel >= startChannel) {
            final nibble = channel & 0x0f;
            if (pendingHighNibble < 0) {
              pendingHighNibble = nibble;
            } else {
              output[outputOffset] = (pendingHighNibble << 4) | nibble;
              outputOffset += 1;
              pendingHighNibble = -1;
            }
          }
          flatChannel += 1;
        }
      }
    }
    if (outputOffset != byteLength) {
      throw const ToolboxContentMediaException(
        'Encrypted media payload is incomplete.',
      );
    }
    return output;
  }

  ContentMediaImageDimensions contentMediaImageDimensions(
    int requiredPixels, {
    required int minimumWidth,
    required int minimumHeight,
  }) {
    final rawWidth = math.sqrt(requiredPixels).ceil();
    final minWidth = contentMediaBoundedMinimumDimension(
      minimumWidth,
      fallback: contentMediaPngMinimumWidth,
    );
    final minHeight = contentMediaBoundedMinimumDimension(
      minimumHeight,
      fallback: 1,
    );
    final width = math.max(minWidth, rawWidth);
    final height = math.max(minHeight, (requiredPixels + width - 1) ~/ width);
    if (width * height > contentMediaMaxImagePixels) {
      throw const ToolboxContentMediaException(
        'Encrypted payload is too large for image media.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    return ContentMediaImageDimensions(width: width, height: height);
  }

  int contentMediaBoundedMinimumDimension(int value, {required int fallback}) {
    if (value <= 0) {
      return fallback;
    }
    return value.clamp(1, contentMediaPngMaximumMinimumDimension).toInt();
  }

  void contentMediaWriteNaturalizedImage({
    required img.Image image,
    required Uint8List payloadHeader,
    required Uint8List envelopeBytes,
    required ToolboxContentMediaImageFillMode fillMode,
  }) {
    final payloadBytes = payloadHeader.length + envelopeBytes.length;
    if (payloadBytes * 2 > image.width * image.height * 3) {
      throw const ToolboxContentMediaException(
        'Encrypted payload is too large for image media.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    var channelOffset = 0;
    final safeWidth = math.max(1, image.width - 1);
    final safeHeight = math.max(1, image.height - 1);
    for (var y = 0; y < image.height; y += 1) {
      final fy = y / safeHeight;
      for (var x = 0; x < image.width; x += 1) {
        final fx = x / safeWidth;
        final grain = contentMediaGrain(x, y);
        final wave = math.sin((fx * 5.4 + fy * 3.2) * math.pi);
        final base = contentMediaNaturalizedBaseChannels(
          fillMode: fillMode,
          fx: fx,
          fy: fy,
          grain: grain,
          wave: wave,
        );
        image.setPixelRgba(
          x,
          y,
          contentMediaNaturalizedChannel(
            base.$1,
            channelOffset++,
            payloadHeader,
            envelopeBytes,
          ),
          contentMediaNaturalizedChannel(
            base.$2,
            channelOffset++,
            payloadHeader,
            envelopeBytes,
          ),
          contentMediaNaturalizedChannel(
            base.$3,
            channelOffset++,
            payloadHeader,
            envelopeBytes,
          ),
          255,
        );
      }
    }
  }

  (int, int, int) contentMediaNaturalizedBaseChannels({
    required ToolboxContentMediaImageFillMode fillMode,
    required double fx,
    required double fy,
    required int grain,
    required double wave,
  }) {
    return switch (fillMode) {
      ToolboxContentMediaImageFillMode.softGradient => (
        (120 + fx * 54 + wave * 12 + grain * 0.32).round(),
        (142 + fy * 42 + wave * 7 + grain * 0.26).round(),
        (148 + (1 - fx) * 48 + wave * 10 + grain * 0.22).round(),
      ),
      ToolboxContentMediaImageFillMode.paperGrain => (
        (186 + fx * 26 - fy * 18 + grain * 0.42).round(),
        (174 + fy * 22 + wave * 6 + grain * 0.34).round(),
        (139 + (1 - fx) * 20 + grain * 0.30).round(),
      ),
      ToolboxContentMediaImageFillMode.duskNoise => (
        (74 + fx * 48 + wave * 14 + grain * 0.30).round(),
        (89 + fy * 42 + wave * 9 + grain * 0.24).round(),
        (126 + (1 - fy) * 54 + wave * 11 + grain * 0.28).round(),
      ),
    };
  }

  int contentMediaNaturalizedChannel(
    int value,
    int channelOffset,
    Uint8List payloadHeader,
    Uint8List envelopeBytes,
  ) {
    final clamped = value.clamp(0, 255).toInt();
    final payloadByteOffset = channelOffset ~/ 2;
    final payloadLength = payloadHeader.length + envelopeBytes.length;
    if (payloadByteOffset >= payloadLength) {
      return (clamped & 0xf0) | contentMediaSecureRandom.nextInt(16);
    }
    final payloadByte = payloadByteOffset < payloadHeader.length
        ? payloadHeader[payloadByteOffset]
        : envelopeBytes[payloadByteOffset - payloadHeader.length];
    final nibble = channelOffset.isEven
        ? (payloadByte >> 4) & 0x0f
        : payloadByte & 0x0f;
    return (clamped & 0xf0) | nibble;
  }

  int contentMediaGrain(int x, int y) {
    var value = x * 374761393 + y * 668265263;
    value = (value ^ (value >> 13)) * 1274126177;
    return ((value ^ (value >> 16)) & 255) - 128;
  }

  void contentMediaRewritePixelHighNibbles(
    img.Image image,
    int x,
    int y,
    int rHigh,
    int gHigh,
    int bHigh,
  ) {
    final pixel = image.getPixel(x, y);
    image.setPixelRgba(
      x,
      y,
      (rHigh & 0xf0) | (pixel.r.toInt() & 0x0f),
      (gHigh & 0xf0) | (pixel.g.toInt() & 0x0f),
      (bHigh & 0xf0) | (pixel.b.toInt() & 0x0f),
      pixel.a.toInt() & 255,
    );
  }
}
