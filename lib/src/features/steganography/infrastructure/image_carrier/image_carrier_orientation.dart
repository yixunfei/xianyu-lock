import 'dart:typed_data';

import 'package:image/image.dart' as img;

import '../../domain/steganography_models.dart';
import '../steganography_binary_codec.dart';
import 'image_carrier_png_validator.dart';
import 'image_carrier_validation_support.dart';

/// The normalized interpretation of an image orientation tag.
///
/// A missing tag and the EXIF value `0` both mean that no transform should be
/// applied. The latter is not a standards-compliant value, but is emitted by
/// a number of screenshot and export pipelines. Keeping the raw value lets
/// the picker decide whether the metadata must be rewritten while all image
/// consumers use the same canonical orientation.
final class SteganographyImageOrientationResolution {
  const SteganographyImageOrientationResolution({
    required this.rawValue,
    required this.canonicalValue,
    required this.requiresMetadataRewrite,
  });

  final int? rawValue;
  final int canonicalValue;
  final bool requiresMetadataRewrite;

  bool get requiresPixelTransform => canonicalValue != 1;

  bool get requiresNormalization =>
      requiresMetadataRewrite || requiresPixelTransform;
}

final class SteganographyImageOrientationReader {
  const SteganographyImageOrientationReader();

  static const SteganographyImageValidationSupport _support =
      SteganographyImageValidationSupport();

  ({int width, int height}) normalizedDimensions(
    Uint8List bytes,
    img.DecodeInfo info, {
    required String failureMessage,
  }) {
    final orientation = readResolution(
      bytes,
      failureMessage: failureMessage,
    ).canonicalValue;
    if (orientation >= 5) {
      return (width: info.height, height: info.width);
    }
    return (width: info.width, height: info.height);
  }

  int? readOrientation(Uint8List bytes, {required String failureMessage}) {
    final resolution = readResolution(bytes, failureMessage: failureMessage);
    // Preserve the legacy nullable view: a missing tag and vendor "unset"
    // value 0 are both reported as absent. Callers that need to distinguish
    // repairable metadata should use [readResolution] instead.
    if (resolution.rawValue == null || resolution.rawValue == 0) {
      return null;
    }
    return resolution.canonicalValue;
  }

  SteganographyImageOrientationResolution readResolution(
    Uint8List bytes, {
    required String failureMessage,
  }) {
    try {
      final rawOrientation =
          bytes.length >= 2 && bytes[0] == 0xff && bytes[1] == 0xd8
          ? img.decodeJpgExif(bytes)?.imageIfd.orientation
          : _pngExifOrientation(bytes) ?? _webpExifOrientation(bytes);
      return resolveRawOrientation(
        rawOrientation,
        failureMessage: failureMessage,
      );
    } catch (_) {
      throw ToolboxSteganographyException(
        failureMessage,
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  SteganographyImageOrientationResolution resolveRawOrientation(
    int? rawOrientation, {
    required String failureMessage,
  }) {
    if (rawOrientation == null || rawOrientation == 1) {
      return SteganographyImageOrientationResolution(
        rawValue: rawOrientation,
        canonicalValue: 1,
        requiresMetadataRewrite: false,
      );
    }
    // A few Android screenshot producers write an EXIF Orientation LONG with
    // value 0 to mean "not set". Preserve the image pixels but mark the
    // metadata for repair at the picker boundary.
    if (rawOrientation == 0) {
      return const SteganographyImageOrientationResolution(
        rawValue: 0,
        canonicalValue: 1,
        requiresMetadataRewrite: true,
      );
    }
    if (rawOrientation >= 2 && rawOrientation <= 8) {
      return SteganographyImageOrientationResolution(
        rawValue: rawOrientation,
        canonicalValue: rawOrientation,
        requiresMetadataRewrite: true,
      );
    }
    throw ToolboxSteganographyException(
      failureMessage,
      code: ToolboxSteganographyErrorCode.invalidFormat,
    );
  }

  int? _pngExifOrientation(Uint8List bytes) {
    if (!startsWithBytes(bytes, SteganographyPngCarrierValidator.signature)) {
      return null;
    }
    var offset = 8;
    while (offset + 12 <= bytes.length) {
      final dataLength = _support.readPngUint32(bytes, offset);
      final dataOffset = offset + 8;
      final dataEnd = dataOffset + dataLength;
      if (dataEnd < dataOffset || dataEnd + 4 > bytes.length) {
        return null;
      }
      final type = _support.asciiText(bytes, offset + 4, offset + 8);
      if (type == 'eXIf') {
        return _decodeExifOrientation(bytes, dataOffset, dataEnd);
      }
      offset = dataEnd + 4;
      if (type == 'IEND') {
        return null;
      }
    }
    return null;
  }

  int? _webpExifOrientation(Uint8List bytes) {
    if (bytes.length < 12 ||
        _support.asciiText(bytes, 0, 4) != 'RIFF' ||
        _support.asciiText(bytes, 8, 12) != 'WEBP') {
      return null;
    }
    var offset = 12;
    while (offset + 8 <= bytes.length) {
      final type = _support.asciiText(bytes, offset, offset + 4);
      final dataLength = readUint32LittleEndian(bytes, offset + 4);
      final dataOffset = offset + 8;
      final dataEnd = dataOffset + dataLength;
      if (dataEnd < dataOffset || dataEnd > bytes.length) {
        return null;
      }
      if (type == 'EXIF') {
        return _decodeExifOrientation(bytes, dataOffset, dataEnd);
      }
      offset = dataEnd + (dataLength.isOdd ? 1 : 0);
    }
    return null;
  }

  int? _decodeExifOrientation(Uint8List bytes, int start, int end) {
    if (start < 0 || end < start || end > bytes.length) {
      return null;
    }
    var exifStart = start;
    // WebP producers are split between the WebP EXIF convention (a raw TIFF
    // stream) and the JPEG APP1 convention ("Exif\\0\\0" followed by TIFF).
    // Accept both forms so the same policy applies across decoders.
    if (end - exifStart >= 6 &&
        bytes[exifStart] == 0x45 &&
        bytes[exifStart + 1] == 0x78 &&
        bytes[exifStart + 2] == 0x69 &&
        bytes[exifStart + 3] == 0x66 &&
        bytes[exifStart + 4] == 0 &&
        bytes[exifStart + 5] == 0) {
      exifStart += 6;
    }
    if (end - exifStart < 8) {
      return null;
    }
    final input = img.InputBuffer(Uint8List.sublistView(bytes, exifStart, end));
    return img.ExifData.fromInputBuffer(input).imageIfd.orientation;
  }
}
