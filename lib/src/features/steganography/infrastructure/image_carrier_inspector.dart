import 'dart:typed_data';

import 'package:image/image.dart' as img;

import '../../../core/security/sensitive_bytes.dart';
import '../application/media_reveal_budget.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'image_carrier/image_carrier_buffer_wiper.dart';
import 'image_carrier/image_carrier_canonicalizer.dart';
import 'image_carrier/image_carrier_normalization.dart';
import 'image_carrier/image_carrier_orientation.dart';
import 'image_carrier/image_carrier_structure_validator.dart';
import 'image_carrier/image_carrier_validation_support.dart';

/// Admits, normalizes, and structurally validates image carriers.
///
/// Container parsing is bounded before the image package allocates decoded
/// frames, which keeps decompression-bomb and metadata-list protections at the
/// infrastructure boundary instead of in the service coordinator.
final class SteganographyImageCarrierInspector {
  SteganographyImageCarrierInspector({
    SteganographyImageCarrierBufferWiper bufferWiper =
        const SteganographyImageCarrierBufferWiper(),
  }) : bufferWiper = bufferWiper,
       _canonicalizer = SteganographyImageCanonicalizer(
         bufferWiper: bufferWiper,
       );

  final SteganographyImageCarrierBufferWiper bufferWiper;
  final SteganographyImageCanonicalizer _canonicalizer;

  static const SteganographyImageValidationSupport _support =
      SteganographyImageValidationSupport();
  static const SteganographyImageStructureValidator _structure =
      SteganographyImageStructureValidator();
  static const SteganographyImageOrientationReader _orientation =
      SteganographyImageOrientationReader();
  void validateForPreview(Uint8List carrierBytes) {
    _validateCarrierSize(carrierBytes);
    _structure.validatePngDimensions(
      carrierBytes,
      failureMessage: 'Image carrier is invalid.',
    );
    validateDecodableDimensions(
      carrierBytes,
      failureMessage: 'Image carrier is invalid.',
    );
    _orientation.readResolution(
      carrierBytes,
      failureMessage: 'Image carrier is invalid.',
    );
  }

  SteganographyImageCarrierNormalizationResult normalizeImageCarrierForPicker(
    Uint8List carrierBytes, {
    bool preserveExistingPayload = false,
  }) {
    _validateCarrierSize(carrierBytes);
    final normalizedTrailer = _structure.normalizeJpegTrailingMetadata(
      carrierBytes,
    );
    final trailerChanged = !identical(normalizedTrailer, carrierBytes);
    try {
      _structure.validatePngDimensions(
        normalizedTrailer,
        failureMessage: 'Image carrier is invalid.',
      );
      validateDecodableDimensions(
        normalizedTrailer,
        failureMessage: 'Image carrier is invalid.',
      );
      final orientation = _orientation.readResolution(
        normalizedTrailer,
        failureMessage: 'Image carrier is invalid.',
      );
      final extension = sourceExtension(normalizedTrailer);
      if (!orientation.requiresNormalization || preserveExistingPayload) {
        // Never return a provider-owned picker buffer. This is important for
        // Orientation=1 carriers, where the normalized trailer can otherwise
        // alias the input and be wiped by the UI immediately after adoption.
        return SteganographyImageCarrierNormalizationResult(
          bytes: Uint8List.fromList(normalizedTrailer),
          changed: trailerChanged,
          action: trailerChanged
              ? SteganographyImageCarrierNormalizationAction.strippedJpegTrailer
              : SteganographyImageCarrierNormalizationAction.unchanged,
          outputExtension: extension,
        );
      }

      // A non-canonical orientation cannot safely be carried into a JPEG DCT
      // operation. Decode once, bake the transform into pixels, remove all
      // orientation metadata, and adopt a canonical PNG carrier. This same
      // path also repairs vendor-written Orientation=0 values.
      final image = decodeCarrierImage(
        normalizedTrailer,
        failureMessage: 'Image carrier is invalid.',
      );
      try {
        final png = Uint8List.fromList(img.encodePng(image, level: 6));
        validateForPreview(png);
        return SteganographyImageCarrierNormalizationResult(
          bytes: png,
          changed: true,
          action: orientation.requiresPixelTransform
              ? SteganographyImageCarrierNormalizationAction
                    .bakedOrientationToPng
              : SteganographyImageCarrierNormalizationAction
                    .repairedOrientationMetadata,
          outputExtension: 'png',
        );
      } on ToolboxSteganographyException {
        rethrow;
      } on Object {
        throw const ToolboxSteganographyException(
          'Image carrier is invalid.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      } finally {
        bufferWiper.wipe(image);
      }
    } finally {
      if (!identical(normalizedTrailer, carrierBytes)) {
        wipeSensitiveBytes(normalizedTrailer);
      }
    }
  }

  /// Backwards-compatible byte-only view of the picker normalization result.
  Uint8List normalizeJpegTrailingMetadata(Uint8List carrierBytes) {
    return normalizeImageCarrierForPicker(carrierBytes).bytes;
  }

  img.Image decodeCarrierImage(
    Uint8List carrierBytes, {
    required String failureMessage,
    bool applyOrientation = true,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    revealBudget?.chargeScanBytes(carrierBytes.length);
    _validateCarrierSize(carrierBytes);
    _structure.validatePngDimensions(
      carrierBytes,
      failureMessage: failureMessage,
    );
    validateDecodableDimensions(carrierBytes, failureMessage: failureMessage);
    final orientation = _orientation.readResolution(
      carrierBytes,
      failureMessage: failureMessage,
    );
    revealBudget?.checkpoint();
    img.Image? decoded;
    img.Image? canonical;
    var ownershipTransferred = false;
    try {
      decoded = img.decodeImage(carrierBytes, frame: 0);
      revealBudget?.checkpoint();
      if (decoded == null) {
        throw ToolboxSteganographyException(failureMessage);
      }
      if (decoded.numFrames != 1) {
        _support.throwAnimated();
      }
      canonical = _canonicalizer.canonicalize(
        decoded,
        failureMessage: failureMessage,
        applyOrientation: applyOrientation,
        // package:image's JPEG decoder already bakes EXIF orientation into
        // the raster and clears the tag. PNG and WebP decoders retain raw
        // pixel order, so the shared resolver must provide their transform
        // explicitly (including metadata variants the decoder cannot parse).
        orientationOverride: _isJpeg(carrierBytes)
            ? 1
            : orientation.canonicalValue,
        revealBudget: revealBudget,
      );
      if (!identical(decoded, canonical)) {
        bufferWiper.wipe(decoded);
        decoded = null;
      }
      revealBudget?.checkpoint();
      bufferWiper.wipeMetadataBuffers(canonical);
      _canonicalizer.sanitizeMetadata(canonical);
      if (canonical.numFrames != 1 ||
          canonical.hasPalette ||
          canonical.format != img.Format.uint8 ||
          canonical.numChannels < 3) {
        throw ToolboxSteganographyException(failureMessage);
      }
      _canonicalizer.validateDecodedDimensions(canonical);
      ownershipTransferred = true;
      return canonical;
    } finally {
      if (!ownershipTransferred) {
        bufferWiper.wipe(canonical);
        if (!identical(decoded, canonical)) {
          bufferWiper.wipe(decoded);
        }
      }
    }
  }

  /// Returns the exact RGBA reservation needed by a bounded image decode.
  ///
  /// The method only parses container headers. JPEG screenshot trailers are
  /// removed for the probe, but no pixel buffer is allocated. Callers use this
  /// value to admit normalization/preview work without reserving the global
  /// maximum for every small image.
  int decodedPixelBytesForCarrier(
    Uint8List carrierBytes, {
    required String failureMessage,
  }) {
    _validateCarrierSize(carrierBytes);
    final normalizedTrailer = _structure.normalizeJpegTrailingMetadata(
      carrierBytes,
    );
    try {
      _structure.validatePngDimensions(
        normalizedTrailer,
        failureMessage: failureMessage,
      );
      final info = validateDecodableDimensions(
        normalizedTrailer,
        failureMessage: failureMessage,
      );
      final dimensions = normalizedDimensions(
        normalizedTrailer,
        info,
        failureMessage: failureMessage,
      );
      final pixels = dimensions.width * dimensions.height;
      if (pixels <= 0 || pixels > SteganographyLimits.maxImagePixels) {
        _support.throwDimensionLimit();
      }
      return pixels * 4;
    } finally {
      if (!identical(normalizedTrailer, carrierBytes)) {
        wipeSensitiveBytes(normalizedTrailer);
      }
    }
  }

  img.DecodeInfo validateDecodableDimensions(
    Uint8List bytes, {
    required String failureMessage,
  }) {
    _structure.validate(bytes, failureMessage: failureMessage);
    final info = _startDecode(bytes, failureMessage);
    if (info is img.PngInfo && info.bits > 8) {
      throw const ToolboxSteganographyException(
        'High-bit-depth PNG images are not supported as steganography carriers.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final decodedFrameCount = info is img.WebPInfo && !info.hasAnimation
        ? 1
        : info.numFrames;
    if (decodedFrameCount != 1) {
      _support.throwAnimated();
    }
    if (info is img.GifInfo) {
      _validateGifDecodeInfo(info, failureMessage);
    }
    if (_support.exceedsPixelBudget(info.width, info.height)) {
      _support.throwDimensionLimit();
    }
    return info;
  }

  ({int width, int height}) normalizedDimensions(
    Uint8List bytes,
    img.DecodeInfo info, {
    required String failureMessage,
  }) {
    return _orientation.normalizedDimensions(
      bytes,
      info,
      failureMessage: failureMessage,
    );
  }

  String sourceExtension(Uint8List bytes) {
    final decoder = img.findDecoderForData(bytes);
    return switch (decoder) {
      img.PngDecoder() => 'png',
      img.JpegDecoder() => 'jpg',
      img.WebPDecoder() => 'webp',
      img.GifDecoder() => 'gif',
      _ => throw const ToolboxSteganographyException(
        'Unsupported image format or no hidden payload found.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      ),
    };
  }

  void _validateCarrierSize(Uint8List bytes) {
    if (bytes.length > SteganographyLimits.maxImageCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Image file is too large.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  img.DecodeInfo _startDecode(Uint8List bytes, String failureMessage) {
    try {
      final decoder = img.findDecoderForData(bytes);
      if (decoder == null || !_isSupportedDecoder(decoder)) {
        throw ToolboxSteganographyException(failureMessage);
      }
      final info = decoder.startDecode(bytes);
      if (info == null) {
        throw ToolboxSteganographyException(failureMessage);
      }
      return info;
    } on ToolboxSteganographyException {
      rethrow;
    } catch (_) {
      throw ToolboxSteganographyException(failureMessage);
    }
  }

  bool _isSupportedDecoder(img.Decoder decoder) {
    return decoder is img.PngDecoder ||
        decoder is img.JpegDecoder ||
        decoder is img.WebPDecoder ||
        decoder is img.GifDecoder;
  }

  bool _isJpeg(Uint8List bytes) {
    return bytes.length >= 2 && bytes[0] == 0xff && bytes[1] == 0xd8;
  }

  void _validateGifDecodeInfo(img.GifInfo info, String failureMessage) {
    final frame = info.frames.single;
    if (frame.width <= 0 ||
        frame.height <= 0 ||
        _support.exceedsPixelBudget(frame.width, frame.height)) {
      _support.throwDimensionLimit();
    }
    if (frame.x != 0 ||
        frame.y != 0 ||
        frame.width != info.width ||
        frame.height != info.height) {
      _support.throwInvalid(failureMessage);
    }
  }
}
