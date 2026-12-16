import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/application/media_reveal_budget.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/image_carrier/image_carrier_buffer_wiper.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/image_carrier_inspector.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

void main() {
  _testBufferWiper();
  _testInspectorOwnership();
}

void _testBufferWiper() {
  group('SteganographyImageCarrierBufferWiper', () {
    test('clears frame, palette, extra-channel, and ICC buffers once', () {
      final image = img.Image(
        width: 2,
        height: 2,
        numChannels: 3,
        withPalette: true,
      );
      final extra = img.Image(width: 2, height: 2, numChannels: 1);
      image.extraChannels = <String, img.ImageData>{'mask': extra.data!};
      image.iccProfile = img.IccProfile(
        'test',
        img.IccProfileCompression.none,
        Uint8List.fromList(<int>[9, 8, 7]),
      );
      final frame = img.Image(width: 2, height: 2, numChannels: 4);
      image.addFrame(frame);
      final buffers = <Uint8List>[
        image.data!.buffer.asUint8List(),
        image.palette!.buffer.asUint8List(),
        extra.data!.buffer.asUint8List(),
        image.iccProfile!.data,
        frame.data!.buffer.asUint8List(),
      ];
      for (var index = 0; index < buffers.length; index += 1) {
        buffers[index].fillRange(0, buffers[index].length, index + 1);
      }
      final observed = <Uint8List>[];

      const SteganographyImageCarrierBufferWiper().wipe(
        image,
        onBufferWiped: observed.add,
      );

      expect(observed, hasLength(buffers.length));
      for (final buffer in buffers) {
        expect(buffer, everyElement(0));
      }
    });

    test('clears detached metadata without changing primary pixels', () {
      final image = img.Image(width: 2, height: 2, numChannels: 3);
      final extra = img.Image(width: 2, height: 2, numChannels: 1);
      final primaryBytes = image.data!.buffer.asUint8List()
        ..fillRange(0, 12, 5);
      final extraBytes = extra.data!.buffer.asUint8List()..fillRange(0, 4, 7);
      image.extraChannels = <String, img.ImageData>{'mask': extra.data!};

      const SteganographyImageCarrierBufferWiper().wipeMetadataBuffers(image);

      expect(primaryBytes, everyElement(5));
      expect(extraBytes, everyElement(0));
    });
  });
}

void _testInspectorOwnership() {
  group('SteganographyImageCarrierInspector buffer ownership', () {
    test('clears the decoded source after canonicalization copies pixels', () {
      final wipedImages = <img.Image>[];
      final inspector = SteganographyImageCarrierInspector(
        bufferWiper: SteganographyImageCarrierBufferWiper(
          onImageWiped: wipedImages.add,
        ),
      );
      final source = img.Image(width: 8, height: 8, numChannels: 1);
      for (var y = 0; y < source.height; y += 1) {
        for (var x = 0; x < source.width; x += 1) {
          source.setPixelIndex(x, y, 173);
        }
      }
      final carrier = Uint8List.fromList(img.encodePng(source));
      final canonical = inspector.decodeCarrierImage(
        carrier,
        failureMessage: 'invalid test image',
      );
      try {
        expect(canonical.numChannels, 3);
        expect(wipedImages, hasLength(1));
        expect(identical(wipedImages.single, canonical), isFalse);
        expect(wipedImages.single.data!.buffer.asUint8List(), everyElement(0));
        expect(canonical.data!.buffer.asUint8List(), isNot(everyElement(0)));
      } finally {
        const SteganographyImageCarrierBufferWiper().wipe(canonical);
      }
    });

    test('clears decoded and partial canonical pixels at the deadline', () {
      final wipedImages = <img.Image>[];
      final inspector = SteganographyImageCarrierInspector(
        bufferWiper: SteganographyImageCarrierBufferWiper(
          onImageWiped: wipedImages.add,
        ),
      );
      final source = img.Image(width: 8, height: 8, numChannels: 1);
      for (var y = 0; y < source.height; y += 1) {
        for (var x = 0; x < source.width; x += 1) {
          source.setPixelIndex(x, y, 41);
        }
      }
      final carrier = Uint8List.fromList(img.encodePng(source));
      var clock = 0;
      final budget = SteganographyMediaRevealBudget(
        carrier.length,
        mediaKind: ToolboxSteganographyMediaKind.image,
        clockMicros: () => ++clock,
        deadlineEpochMicros: 5,
      );

      expect(
        () => inspector.decodeCarrierImage(
          carrier,
          failureMessage: 'invalid test image',
          revealBudget: budget,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.resourceLimit,
          ),
        ),
      );
      expect(wipedImages, hasLength(2));
      for (final image in wipedImages) {
        expect(image.data!.buffer.asUint8List(), everyElement(0));
      }
    });
  });
}
