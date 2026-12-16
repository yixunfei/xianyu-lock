import 'dart:convert';
import 'dart:typed_data';

import '../../domain/steganography_limits.dart';
import '../../domain/steganography_models.dart';

final class SteganographyImageValidationSupport {
  const SteganographyImageValidationSupport();

  bool exceedsPixelBudget(int width, int height) {
    if (width <= 0 || height <= 0) {
      return false;
    }
    if (width > SteganographyLimits.maxImagePixels ||
        height > SteganographyLimits.maxImagePixels) {
      return true;
    }
    return width > SteganographyLimits.maxImagePixels ~/ height;
  }

  int checkedMetadataTotal(int currentBytes, int chunkBytes) {
    if (chunkBytes < 0 ||
        chunkBytes > SteganographyLimits.maxImageMetadataChunkBytes ||
        currentBytes >
            SteganographyLimits.maxImageMetadataTotalBytes - chunkBytes) {
      throwMetadataLimit();
    }
    return currentBytes + chunkBytes;
  }

  void guardStructureEntries(int entries) {
    if (entries > SteganographyLimits.maxImageStructureEntryCount) {
      throw const ToolboxSteganographyException(
        'Image carrier structure is too complex.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  int readPngUint32(Uint8List bytes, int offset) {
    if (offset < 0 || offset + 4 > bytes.length) {
      throw const ToolboxSteganographyException(
        'Unsupported image format or no hidden payload found.',
      );
    }
    return (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
  }

  String asciiText(Uint8List bytes, int start, int end) {
    if (start < 0 || end > bytes.length || start >= end) {
      throw const ToolboxSteganographyException(
        'ISO BMFF carrier is damaged or incomplete.',
      );
    }
    final chars = bytes.sublist(start, end);
    if (chars.any((byte) => byte < 0x20 || byte > 0x7e)) {
      return '';
    }
    return ascii.decode(chars);
  }

  Never throwInvalid(String failureMessage) {
    throw ToolboxSteganographyException(
      failureMessage,
      code: ToolboxSteganographyErrorCode.invalidFormat,
    );
  }

  Never throwAnimated() {
    throw const ToolboxSteganographyException(
      'Animated or multi-page images are not supported as steganography carriers.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }

  Never throwMetadataLimit() {
    throw const ToolboxSteganographyException(
      'Image metadata exceeds the resource limit.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }

  Never throwDimensionLimit() {
    throw const ToolboxSteganographyException(
      'Image dimensions are too large.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
}
