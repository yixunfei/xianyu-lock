import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_image_upscale_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

void main() {
  group('ToolboxImageUpscaleService', () {
    _registerUpscalesByRatioAndEncodesPNG();

    _canvasColors();
    _registerEdgeCanvasModeExtendsBorderPixels();

    _registerMirrorCanvasModeSamplesReflectedPixels();

    _registerSolidCanvasModeAndJPEGOutputDecode();

    _registerRejectsUnsupportedImages();

    _registerRejectsInvalidScaleAndOversizedTarget();

    _registerEncodedByteLimitsAcceptExactMaxAndRejectMaxPlusOne();

    _registerSourcePixelCapAcceptsExactMaxAndRejectsMaxPlusOne();

    _registerOutputPixelCapAcceptsExactMaxAndRejectsMaxPlusOne();

    _registerOrientationAwareTargetPlanningRejectsTheHigherPeakLayout();

    _registerModeledLowEndPeakStaysBoundedAndRejectsCombinedMaxima();

    _registerPickerPreviewStagingReservesTheFullUntrustedSourceCap();

    _registerBakesEXIFRotationOnlyWhenRequiredAndReportsOrientedSize();
  });
}

void _registerUpscalesByRatioAndEncodesPNG() {
  test('upscales by ratio and encodes PNG', () {
    final source = _samplePng();

    final result = ToolboxImageUpscaleService.process(
      ToolboxImageUpscaleRequest(sourceBytes: source, scale: 2),
    );
    final decoded = img.decodeImage(result.bytes);

    expect(result.sourceWidth, 2);
    expect(result.sourceHeight, 2);
    expect(result.width, 4);
    expect(result.height, 4);
    expect(result.outputBytesLength, result.bytes.length);
    expect(decoded, isNotNull);
    expect(decoded!.width, 4);
    expect(decoded.height, 4);
  });
}

void _registerEdgeCanvasModeExtendsBorderPixels() {
  test('edge canvas mode extends border pixels', () {
    final source = _samplePng();

    final result = ToolboxImageUpscaleService.process(
      ToolboxImageUpscaleRequest(
        sourceBytes: source,
        mode: ToolboxImageUpscaleMode.canvas,
        targetWidth: 4,
        targetHeight: 4,
        canvasMode: ToolboxImageUpscaleCanvasMode.edge,
      ),
    );
    final decoded = img.decodeImage(result.bytes)!;

    expect(decoded.width, 4);
    expect(decoded.height, 4);
    expect(_rgbAt(decoded, 0, 0), _rgb(255, 0, 0));
    expect(_rgbAt(decoded, 3, 3), _rgb(255, 255, 0));
  });
}

void _registerMirrorCanvasModeSamplesReflectedPixels() {
  test('mirror canvas mode samples reflected pixels', () {
    final source = _samplePng();

    final result = ToolboxImageUpscaleService.process(
      ToolboxImageUpscaleRequest(
        sourceBytes: source,
        mode: ToolboxImageUpscaleMode.canvas,
        targetWidth: 4,
        targetHeight: 4,
        canvasMode: ToolboxImageUpscaleCanvasMode.mirror,
      ),
    );
    final decoded = img.decodeImage(result.bytes)!;

    expect(decoded.width, 4);
    expect(decoded.height, 4);
    expect(_rgbAt(decoded, 0, 0), _rgb(255, 255, 0));
    expect(_rgbAt(decoded, 3, 3), _rgb(255, 0, 0));
  });
}

void _registerSolidCanvasModeAndJPEGOutputDecode() {
  test('solid canvas mode and JPEG output decode', () {
    final source = _samplePng();

    final result = ToolboxImageUpscaleService.process(
      ToolboxImageUpscaleRequest(
        sourceBytes: source,
        mode: ToolboxImageUpscaleMode.canvas,
        targetWidth: 4,
        targetHeight: 4,
        canvasMode: ToolboxImageUpscaleCanvasMode.solid,
        format: ToolboxImageUpscaleFormat.jpg,
        jpegQuality: 80,
        canvasRgb: 0x123456,
      ),
    );
    final decoded = img.decodeJpg(result.bytes);

    expect(decoded, isNotNull);
    expect(decoded!.width, 4);
    expect(decoded.height, 4);
  });
}

void _registerRejectsUnsupportedImages() {
  test('rejects unsupported images', () {
    expect(
      () => ToolboxImageUpscaleService.process(
        ToolboxImageUpscaleRequest(sourceBytes: Uint8List.fromList(<int>[1])),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.unsupportedImage,
        ),
      ),
    );
  });
}

void _registerRejectsInvalidScaleAndOversizedTarget() {
  test('rejects invalid scale and oversized target', () {
    final source = _samplePng();

    expect(
      () => ToolboxImageUpscaleService.process(
        ToolboxImageUpscaleRequest(sourceBytes: source, scale: 99),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.invalidScale,
        ),
      ),
    );

    expect(
      () => ToolboxImageUpscaleService.process(
        ToolboxImageUpscaleRequest(
          sourceBytes: source,
          mode: ToolboxImageUpscaleMode.canvas,
          targetWidth: ToolboxImageUpscaleService.maxSide + 1,
          targetHeight: 4,
        ),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.outputTooLarge,
        ),
      ),
    );
  });
}

void _registerEncodedByteLimitsAcceptExactMaxAndRejectMaxPlusOne() {
  test('encoded byte limits accept exact max and reject max plus one', () {
    expect(
      () => ToolboxImageUpscaleService.validateEncodedInputLength(
        ToolboxImageUpscaleService.maxInputBytes,
      ),
      returnsNormally,
    );
    expect(
      () => ToolboxImageUpscaleService.validateEncodedInputLength(
        ToolboxImageUpscaleService.maxInputBytes + 1,
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.inputTooLarge,
        ),
      ),
    );
    expect(
      () => ToolboxImageUpscaleService.validateEncodedOutputLength(
        ToolboxImageUpscaleService.maxEncodedOutputBytes,
      ),
      returnsNormally,
    );
    expect(
      () => ToolboxImageUpscaleService.validateEncodedOutputLength(
        ToolboxImageUpscaleService.maxEncodedOutputBytes + 1,
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.encodedOutputTooLarge,
        ),
      ),
    );
  });
}

void _registerSourcePixelCapAcceptsExactMaxAndRejectsMaxPlusOne() {
  test('source pixel cap accepts exact max and rejects max plus one', () {
    final exact = ToolboxImageUpscaleService.preflight(
      ToolboxImageUpscaleRequest(
        sourceBytes: _bmpHeader(width: 2048, height: 1536),
        scale: 1,
      ),
    );

    expect(exact.sourcePixels, ToolboxImageUpscaleService.maxSourcePixels);
    expect(exact.outputPixels, exact.sourcePixels);

    expect(
      () => ToolboxImageUpscaleService.preflight(
        ToolboxImageUpscaleRequest(
          // 727 * 4327 == maxSourcePixels + 1.
          sourceBytes: _bmpHeader(width: 727, height: 4327),
          scale: 1,
        ),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.sourceTooLarge,
        ),
      ),
    );
  });
}

void _registerOutputPixelCapAcceptsExactMaxAndRejectsMaxPlusOne() {
  test('output pixel cap accepts exact max and rejects max plus one', () {
    final source = _bmpHeader(width: 1, height: 1);
    final exact = ToolboxImageUpscaleService.preflight(
      ToolboxImageUpscaleRequest(
        sourceBytes: source,
        mode: ToolboxImageUpscaleMode.size,
        targetWidth: 2048,
        targetHeight: 2048,
      ),
    );

    expect(exact.outputPixels, ToolboxImageUpscaleService.maxOutputPixels);

    expect(
      () => ToolboxImageUpscaleService.preflight(
        ToolboxImageUpscaleRequest(
          sourceBytes: source,
          mode: ToolboxImageUpscaleMode.size,
          // 1985 * 2113 == maxOutputPixels + 1.
          targetWidth: 1985,
          targetHeight: 2113,
        ),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.outputTooLarge,
        ),
      ),
    );
  });
}

void _registerOrientationAwareTargetPlanningRejectsTheHigherPeakLayout() {
  test('orientation-aware target planning rejects the higher peak layout', () {
    final source = _bmpHeader(width: 2048, height: 1536);
    final unrotated = ToolboxImageUpscaleService.preflight(
      ToolboxImageUpscaleRequest(
        sourceBytes: source,
        mode: ToolboxImageUpscaleMode.size,
        targetWidth: 2048,
        targetHeight: 1536,
        expectedSourceWidth: 2048,
        expectedSourceHeight: 1536,
      ),
    );
    expect(unrotated.outputPixels, 2048 * 1536);

    expect(
      () => ToolboxImageUpscaleService.preflight(
        ToolboxImageUpscaleRequest(
          sourceBytes: source,
          mode: ToolboxImageUpscaleMode.size,
          targetWidth: 2048,
          targetHeight: 1536,
          // Models EXIF 90-degree orientation reported by the UI preview.
          expectedSourceWidth: 1536,
          expectedSourceHeight: 2048,
        ),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.estimatedPeakTooLarge,
        ),
      ),
    );
  });
}

void _registerModeledLowEndPeakStaysBoundedAndRejectsCombinedMaxima() {
  test('modeled low-end peak stays bounded and rejects combined maxima', () {
    final exactInput = _bmpHeader(
      width: 2048,
      height: 1536,
      encodedLength: ToolboxImageUpscaleService.maxInputBytes,
    );
    final accepted = ToolboxImageUpscaleService.preflight(
      ToolboxImageUpscaleRequest(sourceBytes: exactInput, scale: 1),
    );

    expect(accepted.estimatedPeakBytes, 220 * 1024 * 1024);
    expect(
      accepted.estimatedPeakBytes,
      lessThanOrEqualTo(ToolboxImageUpscaleService.maxEstimatedPeakBytes),
    );
    expect(
      accepted.estimatedPeakBytes,
      ToolboxImageUpscaleService.estimatePeakBytes(
        inputBytes: ToolboxImageUpscaleService.maxInputBytes,
        sourcePixels: ToolboxImageUpscaleService.maxSourcePixels,
        outputPixels: ToolboxImageUpscaleService.maxSourcePixels,
      ),
    );

    expect(
      () => ToolboxImageUpscaleService.preflight(
        ToolboxImageUpscaleRequest(
          sourceBytes: _bmpHeader(width: 2048, height: 1536),
          mode: ToolboxImageUpscaleMode.size,
          targetWidth: 2048,
          targetHeight: 2048,
        ),
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>()
            .having(
              (error) => error.failure,
              'failure',
              ToolboxImageUpscaleFailure.estimatedPeakTooLarge,
            )
            .having(
              (error) => error.estimatedPeakBytes,
              'estimatedPeakBytes',
              greaterThan(ToolboxImageUpscaleService.maxEstimatedPeakBytes),
            ),
      ),
    );
  });
}

void _registerPickerPreviewStagingReservesTheFullUntrustedSourceCap() {
  test('picker preview staging reserves the full untrusted source cap', () {
    expect(
      ToolboxImageUpscaleService.estimatePreviewStagingPeakBytes(
        inputBytes: ToolboxImageUpscaleService.maxInputBytes,
      ),
      ToolboxImageUpscaleService.maxPreviewStagingPeakBytes,
    );
    expect(
      ToolboxImageUpscaleService.maxPreviewStagingPeakBytes,
      88 * 1024 * 1024,
    );
    expect(
      () => ToolboxImageUpscaleService.estimatePreviewStagingPeakBytes(
        inputBytes: ToolboxImageUpscaleService.maxInputBytes + 1,
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.inputTooLarge,
        ),
      ),
    );
  });
}

void _registerBakesEXIFRotationOnlyWhenRequiredAndReportsOrientedSize() {
  test('bakes EXIF rotation only when required and reports oriented size', () {
    final image = img.Image(width: 2, height: 3, numChannels: 4);
    image.exif.imageIfd.orientation = 6;
    final source = Uint8List.fromList(img.encodeJpg(image));

    final result = ToolboxImageUpscaleService.process(
      ToolboxImageUpscaleRequest(
        sourceBytes: source,
        scale: 1,
        expectedSourceWidth: 3,
        expectedSourceHeight: 2,
      ),
    );

    expect(result.sourceWidth, 3);
    expect(result.sourceHeight, 2);
    expect(result.width, 3);
    expect(result.height, 2);
  });
}

Uint8List _bmpHeader({
  required int width,
  required int height,
  int encodedLength = 54,
}) {
  final bytes = Uint8List(encodedLength);
  final data = ByteData.view(bytes.buffer);
  data
    ..setUint8(0, 0x42)
    ..setUint8(1, 0x4d)
    ..setUint32(2, encodedLength, Endian.little)
    ..setUint32(10, 54, Endian.little)
    ..setUint32(14, 40, Endian.little)
    ..setInt32(18, width, Endian.little)
    ..setInt32(22, height, Endian.little)
    ..setUint16(26, 1, Endian.little)
    ..setUint16(28, 24, Endian.little);
  return bytes;
}

Uint8List _samplePng() {
  final image = img.Image(width: 2, height: 2, numChannels: 4);
  image.setPixelRgba(0, 0, 255, 0, 0, 255);
  image.setPixelRgba(1, 0, 0, 255, 0, 255);
  image.setPixelRgba(0, 1, 0, 0, 255, 255);
  image.setPixelRgba(1, 1, 255, 255, 0, 255);
  return Uint8List.fromList(img.encodePng(image));
}

int _rgbAt(img.Image image, int x, int y) {
  final pixel = image.getPixel(x, y);
  return _rgb(pixel.r.toInt(), pixel.g.toInt(), pixel.b.toInt());
}

int _rgb(int r, int g, int b) {
  return (r << 16) | (g << 8) | b;
}

void _canvasColors() {
  for (final format in [img.Format.uint8, img.Format.uint16]) {
    for (final channels in [1, 2, 3, 4]) {
      test('canvas preserves $format with $channels channels', () {
        final input = img.Image(
          width: 2,
          height: 2,
          format: format,
          numChannels: channels,
        );
        final max = input.maxChannelValue.toInt();
        final middle = (max + 1) ~/ 2;
        final alpha = max ~/ 3;
        for (final pixel in input) {
          pixel.setRgba(middle, 0, max, alpha);
        }
        final bytes = img.encodePng(input);
        for (final mode in ToolboxImageUpscaleCanvasMode.values) {
          final output = img.decodePng(
            ToolboxImageUpscaleService.process(
              ToolboxImageUpscaleRequest(
                sourceBytes: bytes,
                mode: ToolboxImageUpscaleMode.canvas,
                targetWidth: 4,
                targetHeight: 4,
                canvasMode: mode,
                canvasRgb: 0x123456,
              ),
            ).bytes,
          )!;
          final center = output.getPixel(1, 1);
          expect(
            [center.r, center.g, center.b, center.a],
            [
              middle,
              channels <= 2 ? middle : 0,
              channels <= 2 ? middle : max,
              channels == 2 || channels == 4 ? alpha : max,
            ],
          );
          for (final x in [0, 3]) {
            for (final y in [0, 3]) {
              final edge = output.getPixel(x, y);
              if (mode == ToolboxImageUpscaleCanvasMode.transparent) {
                expect(edge.a, 0);
              } else if (mode == ToolboxImageUpscaleCanvasMode.solid) {
                expect([
                  edge.r,
                  edge.g,
                  edge.b,
                  edge.a,
                ], [18, 52, 86, 255].map((v) => v * max ~/ 255));
              } else {
                expect(
                  [edge.r, edge.g, edge.b, edge.a],
                  [center.r, center.g, center.b, center.a],
                );
              }
            }
          }
        }
      });
    }
  }
}
