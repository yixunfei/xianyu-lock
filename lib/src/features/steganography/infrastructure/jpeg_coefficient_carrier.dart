import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/crypto_native/crypto_native_jpeg_probe.dart';
import '../domain/steganography_models.dart';
import 'image_carrier/image_carrier_jpeg_validator.dart';
import 'image_carrier/image_carrier_orientation.dart';
import 'image_carrier/image_carrier_validation_support.dart';

/// Fail-closed application adapter for the native quantized-DCT JPEG codec.
///
/// JPEG recognition is deliberately only a cheap routing hint. Every actual
/// operation still enters the native strict marker probe before coefficient
/// allocation, and recognized JPEG bytes never fall back to raster LSB.
final class SteganographyJpegCoefficientCarrier {
  const SteganographyJpegCoefficientCarrier();

  static const int locatorPositionCount = 434;
  static const SteganographyImageOrientationReader _orientationReader =
      SteganographyImageOrientationReader();
  static const SteganographyJpegCarrierValidator _structureValidator =
      SteganographyJpegCarrierValidator(SteganographyImageValidationSupport());

  bool matches(Uint8List bytes) {
    return bytes.length >= 3 &&
        bytes[0] == 0xff &&
        bytes[1] == 0xd8 &&
        bytes[2] == 0xff;
  }

  CryptoNativeJpegProbeFacts probe(Uint8List bytes) {
    return _guardCanonicalJpeg(
      bytes,
      () => CryptoNativeJpegProbe.probe(bytes),
      failureMessage: 'Unsupported JPEG coefficient carrier.',
    );
  }

  CryptoNativeJpegProtocolFacts capacity(Uint8List bytes) {
    return _guardCanonicalJpeg(
      bytes,
      () => CryptoNativeJpegProbe.scanProtocolCapacity(bytes),
      failureMessage: 'Unsupported JPEG coefficient carrier.',
    );
  }

  CryptoNativeJpegEmbedResult embedSingle({
    required Uint8List input,
    required CryptoNativeKeyHandle locatorKey,
    required Uint8List locatorDescriptor,
    required Uint8List payloadBlock,
  }) {
    return _guardCanonicalJpeg(
      input,
      () => CryptoNativeJpegProbe.embedSingle(
        input: input,
        key: locatorKey,
        locatorDescriptor: locatorDescriptor,
        payloadBlock: payloadBlock,
      ),
      failureMessage: 'JPEG coefficient embedding failed.',
    );
  }

  Uint8List extractLocator(Uint8List input) {
    return _guardCanonicalJpeg(
      input,
      () => CryptoNativeJpegProbe.extractLocator(input),
      failureMessage: 'No hidden JPEG payload found.',
      noPayload: true,
    );
  }

  CryptoNativeJpegPayloadResult extractPayload({
    required Uint8List input,
    required CryptoNativeKeyHandle locatorKey,
  }) {
    return _guardCanonicalJpeg(
      input,
      () => CryptoNativeJpegProbe.extractPayloadBlock(
        input: input,
        key: locatorKey,
      ),
      failureMessage: 'No hidden JPEG payload found.',
      noPayload: true,
    );
  }

  int positionProbesForPayload(int payloadBytes) {
    if (payloadBytes <= 0) {
      throw RangeError.value(payloadBytes, 'payloadBytes');
    }
    final payloadGroups = (payloadBytes * 8 + 2) ~/ 3;
    return locatorPositionCount + payloadGroups * 7;
  }

  String describe(
    CryptoNativeJpegProbeFacts probe,
    CryptoNativeJpegProtocolFacts capacity,
  ) {
    final process = switch (probe.process) {
      CryptoNativeJpegProcess.baseline => 'baseline',
      CryptoNativeJpegProcess.progressive => 'progressive',
    };
    final sampling = switch (probe.subsampling) {
      CryptoNativeJpegSubsampling.grayscale => 'grayscale',
      CryptoNativeJpegSubsampling.yuv444 => '4:4:4',
      CryptoNativeJpegSubsampling.yuv422 => '4:2:2',
      CryptoNativeJpegSubsampling.yuv420 => '4:2:0',
    };
    return '${probe.width}x${probe.height} JPEG $process $sampling, '
        'matrix-coded DCT capacity ${capacity.payloadCapacityBytes} B';
  }

  T _guardCanonicalJpeg<T>(
    Uint8List bytes,
    T Function() operation, {
    required String failureMessage,
    bool noPayload = false,
  }) {
    _structureValidator.validateStatic(bytes, failureMessage);
    final orientation = _orientationReader.readOrientation(
      bytes,
      failureMessage: failureMessage,
    );
    if (orientation != null && orientation != 1) {
      throw const ToolboxSteganographyException(
        'JPEG EXIF orientation must be normalized before coefficient operations.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return _guard(
      operation,
      failureMessage: failureMessage,
      noPayload: noPayload,
    );
  }

  T _guard<T>(
    T Function() operation, {
    required String failureMessage,
    bool noPayload = false,
  }) {
    try {
      return operation();
    } on CryptoNativeException catch (error) {
      final resourceFailure = error.code == 8 || error.code == 11;
      throw ToolboxSteganographyException(
        failureMessage,
        code: resourceFailure
            ? ToolboxSteganographyErrorCode.resourceLimit
            : noPayload
            ? ToolboxSteganographyErrorCode.noPayload
            : ToolboxSteganographyErrorCode.invalidFormat,
      );
    } on UnsupportedError {
      throw ToolboxSteganographyException(
        failureMessage,
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    } on RangeError {
      throw ToolboxSteganographyException(
        failureMessage,
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    } on ArgumentError {
      throw ToolboxSteganographyException(
        failureMessage,
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }
}
