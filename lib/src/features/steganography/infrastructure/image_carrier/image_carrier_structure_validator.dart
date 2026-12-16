import 'dart:typed_data';

import 'image_carrier_gif_validator.dart';
import 'image_carrier_jpeg_validator.dart';
import 'image_carrier_png_validator.dart';
import 'image_carrier_validation_support.dart';
import 'image_carrier_webp_validator.dart';

final class SteganographyImageStructureValidator {
  const SteganographyImageStructureValidator();

  static const SteganographyImageValidationSupport _support =
      SteganographyImageValidationSupport();
  static const SteganographyPngCarrierValidator _png =
      SteganographyPngCarrierValidator(_support);
  static const SteganographyJpegCarrierValidator _jpeg =
      SteganographyJpegCarrierValidator(_support);
  static const SteganographyGifCarrierValidator _gif =
      SteganographyGifCarrierValidator(_support);
  static const SteganographyWebpCarrierValidator _webp =
      SteganographyWebpCarrierValidator(_support);

  void validate(Uint8List bytes, {required String failureMessage}) {
    if (_jpeg.matches(bytes)) {
      _jpeg.validateStatic(bytes, failureMessage);
      return;
    }
    if (_png.matches(bytes)) {
      _png.validateStatic(bytes, failureMessage);
      return;
    }
    if (_gif.matches(bytes)) {
      _gif.validateStatic(bytes, failureMessage);
      return;
    }
    if (_webp.matches(bytes)) {
      _webp.validateStatic(bytes, failureMessage);
    }
  }

  Uint8List normalizeJpegTrailingMetadata(Uint8List bytes) {
    if (!_jpeg.matches(bytes)) {
      return bytes;
    }
    final imageLength = _jpeg.validateStatic(
      bytes,
      'Image carrier is invalid.',
      allowTrailingMetadata: true,
    );
    if (imageLength == bytes.length) {
      return bytes;
    }
    return Uint8List.fromList(bytes.sublist(0, imageLength));
  }

  void validatePngDimensions(
    Uint8List bytes, {
    required String failureMessage,
  }) {
    _png.validateDimensions(bytes, failureMessage: failureMessage);
  }
}
