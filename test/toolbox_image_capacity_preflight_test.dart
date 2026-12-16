import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_image_upscale_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('oversized scale is rejected before worker invocation', () async {
    var workerInvocations = 0;
    final request = ToolboxImageUpscaleRequest(
      sourceBytes: _bmpHeader(width: 1024, height: 1024),
      scale: ToolboxImageUpscaleService.maxScale,
      expectedSourceWidth: 1024,
      expectedSourceHeight: 1024,
    );

    await expectLater(
      dispatchImageUpscaleRequestForTesting(
        request,
        worker: (validatedRequest) async {
          workerInvocations += 1;
          return _unusedResult(validatedRequest.sourceBytes.length);
        },
      ),
      throwsA(
        isA<ToolboxImageUpscaleException>().having(
          (error) => error.failure,
          'failure',
          ToolboxImageUpscaleFailure.outputTooLarge,
        ),
      ),
    );
    expect(workerInvocations, 0);
  });

  test('valid preflight invokes the worker exactly once', () async {
    var workerInvocations = 0;
    final request = ToolboxImageUpscaleRequest(
      sourceBytes: _bmpHeader(width: 2, height: 2),
      scale: 1,
      expectedSourceWidth: 2,
      expectedSourceHeight: 2,
    );

    final result = await dispatchImageUpscaleRequestForTesting(
      request,
      worker: (validatedRequest) async {
        workerInvocations += 1;
        return _unusedResult(validatedRequest.sourceBytes.length);
      },
    );

    expect(result.sourceBytesLength, request.sourceBytes.length);
    expect(workerInvocations, 1);
  });

  test('custom scale parser preserves weak or extreme user choices', () {
    expect(parseImageUpscaleScaleForTesting('0.25'), 0.25);
    expect(parseImageUpscaleScaleForTesting('99'), 99);
    expect(parseImageUpscaleScaleForTesting('not-a-number').isNaN, isTrue);
  });

  test('saved output exposes only a basename to the screen', () {
    expect(
      imageCapacityDisplayedSavePathForTesting(
        r'C:\Users\alice\Private\upscaled.png',
      ),
      'upscaled.png',
    );
    expect(
      imageCapacityDisplayedSavePathForTesting(
        '/home/alice/private/result.jpg',
      ),
      'result.jpg',
    );
  });
}

ToolboxImageUpscaleResult _unusedResult(int sourceBytesLength) {
  return ToolboxImageUpscaleResult(
    bytes: Uint8List.fromList(<int>[1]),
    sourceWidth: 1,
    sourceHeight: 1,
    width: 1,
    height: 1,
    sourceBytesLength: sourceBytesLength,
    outputBytesLength: 1,
  );
}

Uint8List _bmpHeader({required int width, required int height}) {
  final bytes = Uint8List(54);
  final data = ByteData.view(bytes.buffer);
  data
    ..setUint8(0, 0x42)
    ..setUint8(1, 0x4d)
    ..setUint32(2, bytes.length, Endian.little)
    ..setUint32(10, 54, Endian.little)
    ..setUint32(14, 40, Endian.little)
    ..setInt32(18, width, Endian.little)
    ..setInt32(22, height, Endian.little)
    ..setUint16(26, 1, Endian.little)
    ..setUint16(28, 24, Endian.little);
  return bytes;
}
