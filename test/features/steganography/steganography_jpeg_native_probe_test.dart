import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_jpeg_probe.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

void main() {
  _registerProbeTests();
  _registerCandidateSessionTest();
  _registerFactModelTests();
  _registerCodecTest();
}

void _registerProbeTests() {
  test('native JPEG probe exposes bounded baseline coefficient facts', () {
    expect(CryptoNativeJpegProbe.isSupported, isTrue);
    final jpeg = _jpegFixture();

    final probe = CryptoNativeJpegProbe.probe(jpeg);
    final capacity = CryptoNativeJpegProbe.scanCoefficientCapacity(jpeg);

    expect(probe.width, 80);
    expect(probe.height, 48);
    expect(probe.componentCount, 3);
    expect(probe.process, CryptoNativeJpegProcess.baseline);
    expect(probe.subsampling, CryptoNativeJpegSubsampling.yuv444);
    expect(probe.estimatedCoefficientBytes, probe.estimatedBlockCount * 128);
    expect(capacity.totalBlockCount, probe.estimatedBlockCount);
    expect(capacity.lumaBlockCount, greaterThan(0));
    expect(capacity.lumaNonzeroAcCount, greaterThan(0));
    expect(capacity.lumaShrinkageSafeAcCount, greaterThan(0));
    expect(
      capacity.lumaShrinkageSafeAcCount,
      lessThanOrEqualTo(capacity.lumaNonzeroAcCount),
    );
  });

  test('native JPEG probe rejects 12-bit input before coefficient scan', () {
    final jpeg = _jpegFixture();
    final sof = _findSof(jpeg);
    jpeg[sof + 4] = 12;

    expect(
      () => CryptoNativeJpegProbe.probe(jpeg),
      throwsA(
        isA<CryptoNativeException>()
            .having((error) => error.operation, 'operation', 'jpeg_probe')
            .having((error) => error.code, 'code', 3),
      ),
    );
  });
}

void _registerCandidateSessionTest() {
  test(
    'native JPEG candidate session keeps keyed order opaque and bounded',
    () {
      final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: null,
        keyFileBytes: Uint8List.fromList('jpeg candidate key file'.codeUnits),
        salt: Uint8List.fromList('jpeg-order-salt!'.codeUnits),
        context: Uint8List.fromList('jpeg-candidate-test/v1'.codeUnits),
        memoryKib: 32,
        iterations: 1,
        parallelism: 1,
        outputLength: 32,
      );
      final jpeg = _jpegFixture();
      CryptoNativeJpegCandidateSession? first;
      CryptoNativeJpegCandidateSession? repeated;
      try {
        first = CryptoNativeJpegProbe.createCandidateSession(
          input: jpeg,
          key: derived.key,
        );
        repeated = CryptoNativeJpegProbe.createCandidateSession(
          input: jpeg,
          key: derived.key,
        );
        expect(first.facts.maximumOccupancyBasisPoints, 1500);
        expect(first.length, first.facts.orderedCandidateLimit);
        expect(
          first.protection,
          anyOf(
            CryptoNativeMemoryProtection.locked,
            CryptoNativeMemoryProtection.unlockedWithSessionConsent,
          ),
        );
        final count = first.length < 64 ? first.length : 64;
        final positions = first.readBatch(start: 0, maximumPositions: count);
        final repeatedPositions = repeated.readBatch(
          start: 0,
          maximumPositions: count,
        );
        expect(positions, repeatedPositions);
        expect(positions.toSet(), hasLength(positions.length));
        expect(
          positions.map((packed) => packed & 63),
          everyElement(inInclusiveRange(5, 32)),
        );
      } finally {
        first?.dispose();
        repeated?.dispose();
        derived.key.dispose();
      }
    },
  );
}

void _registerFactModelTests() {
  test('Dart JPEG fact models reject inconsistent native output', () {
    expect(
      () => CryptoNativeJpegProbeFacts(
        width: 8,
        height: 8,
        componentCount: 3,
        process: CryptoNativeJpegProcess.baseline,
        subsampling: CryptoNativeJpegSubsampling.grayscale,
        markerCount: 4,
        scanCount: 1,
        quantizationTableCount: 1,
        metadataMarkerCount: 0,
        hasJfif: true,
        estimatedBlockCount: 1,
        estimatedCoefficientBytes: 128,
      ),
      throwsArgumentError,
    );
    expect(
      () => CryptoNativeJpegCapacityFacts(
        totalBlockCount: 2,
        lumaBlockCount: 1,
        nonzeroAcCount: 1,
        lumaNonzeroAcCount: 2,
        lumaShrinkageSafeAcCount: 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerCodecTest() {
  test(
    'native JPEG codec round-trips public locator and protected-key payload',
    () {
      expect(CryptoNativeJpegProbe.isCodecSupported, isTrue);
      final jpeg = _jpegProtocolFixture();
      final capacity = CryptoNativeJpegProbe.scanProtocolCapacity(jpeg);
      final locator = Uint8List.fromList(<int>[
        ...'CVSL'.codeUnits,
        1,
        1,
        ...List<int>.generate(16, (index) => index + 1),
        0x6d,
      ]);
      final payload = _payloadBlockFixture(32);
      expect(capacity.locatorSupported, isTrue);
      expect(capacity.locatorPositionCount, 434);
      expect(
        capacity.payloadCapacityBytes,
        greaterThanOrEqualTo(payload.length),
      );

      final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: null,
        keyFileBytes: Uint8List.fromList('jpeg codec key file'.codeUnits),
        salt: Uint8List.fromList('jpeg-codec-salt!'.codeUnits),
        context: Uint8List.fromList('jpeg-codec-test/v1'.codeUnits),
        memoryKib: 32,
        iterations: 1,
        parallelism: 1,
        outputLength: 32,
      );
      try {
        final embedded = CryptoNativeJpegProbe.embedSingle(
          input: jpeg,
          key: derived.key,
          locatorDescriptor: locator,
          payloadBlock: payload,
        );
        expect(embedded.locatorBits, locator.length * 8);
        expect(embedded.payloadBits, payload.length * 8);
        expect(
          embedded.protection,
          anyOf(
            CryptoNativeMemoryProtection.locked,
            CryptoNativeMemoryProtection.unlockedWithSessionConsent,
          ),
        );
        expect(
          CryptoNativeJpegProbe.probe(embedded.bytes).process,
          CryptoNativeJpegProcess.baseline,
        );
        expect(CryptoNativeJpegProbe.extractLocator(embedded.bytes), locator);
        final extracted = CryptoNativeJpegProbe.extractPayloadBlock(
          input: embedded.bytes,
          key: derived.key,
        );
        expect(extracted.bytes, payload);
        expect(extracted.protection, embedded.protection);
      } finally {
        derived.key.dispose();
      }
    },
  );
}

Uint8List _jpegFixture() {
  final image = img.Image(width: 80, height: 48, numChannels: 3);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      final noise = (x * 37 + y * 73 + x * y * 3) & 0xff;
      image.setPixelRgb(
        x,
        y,
        noise,
        ((noise << 3) | (noise >> 5)) & 0xff,
        (noise + x * 5 + y * 7) & 0xff,
      );
    }
  }
  return Uint8List.fromList(img.encodeJpg(image, quality: 82));
}

Uint8List _jpegProtocolFixture() {
  const width = 512;
  const height = 512;
  final image = img.Image(width: width, height: height, numChannels: 3);
  var state = 0x6d2b79f5;
  int nextByte() {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    state &= 0xffffffff;
    return state & 0xff;
  }

  for (var y = 0; y < height; y += 1) {
    for (var x = 0; x < width; x += 1) {
      image.setPixelRgb(x, y, nextByte(), nextByte(), nextByte());
    }
  }
  return Uint8List.fromList(img.encodeJpg(image, quality: 82));
}

Uint8List _payloadBlockFixture(int bodyLength) {
  final bytes = Uint8List(10 + bodyLength + 16);
  bytes.setRange(0, 4, 'CVSB'.codeUnits);
  bytes[4] = 1;
  bytes[5] = 0;
  bytes[6] = (bodyLength >> 24) & 0xff;
  bytes[7] = (bodyLength >> 16) & 0xff;
  bytes[8] = (bodyLength >> 8) & 0xff;
  bytes[9] = bodyLength & 0xff;
  for (var index = 0; index < bodyLength; index += 1) {
    bytes[10 + index] = (index * 37 + 11) & 0xff;
  }
  return bytes;
}

int _findSof(Uint8List jpeg) {
  for (var index = 0; index < jpeg.length - 1; index += 1) {
    if (jpeg[index] == 0xff &&
        (jpeg[index + 1] == 0xc0 || jpeg[index + 1] == 0xc2)) {
      return index;
    }
  }
  throw StateError('Generated JPEG has no supported SOF marker.');
}
