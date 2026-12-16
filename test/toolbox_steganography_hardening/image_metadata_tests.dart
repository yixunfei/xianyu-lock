import 'package:image/image.dart' as img;

import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyImageMetadataTests() {
  _registerStripsPNGTextXMPAndAncillaryImageMetadata();
  _registerImageOrientationPolicies();
  _registerUnifiedOrientationContainerPolicies();
  _registerPreservesPayloadPixelOrderWhenReadingOrientedPng();
  _registerHeaderOnlyImagePixelEstimate();
  _registerMalformedJpegOrientationZero();
  _registerNormalizesJpegScreenshotTrailersAtPickerBoundary();
  _registerRejectsDuplicateJPEGEXIFOrientationSegments();
  _registerFailedImageStripPreservesTheDetectedSourceExtension();
  _registerWipesDecodedBuffersAcrossImageServicePaths();
}

void _registerUnifiedOrientationContainerPolicies() {
  _registerUnifiedOrientationContainerPoliciesPart1();
  _registerUnifiedOrientationContainerPoliciesPart2();
}

void _registerPreservesPayloadPixelOrderWhenReadingOrientedPng() {
  test('reads and clears an oriented PNG without moving LSB positions', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyHardeningTestMakeRgbPng(),
      text: 'payload survives presentation orientation',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'oriented-png-pixel-order-passphrase',
      ),
      allowCarrierOverwrite: true,
    );
    final oriented = steganographyHardeningTestInsertPngChunk(
      embedded.bytes,
      'eXIf',
      _steganographyHardeningTestExifBytes(6),
    );

    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: oriented,
      credential: createAutoDisposedNativeTestCredential(
        'oriented-png-pixel-order-passphrase',
      ),
    );
    expect(revealed.text, 'payload survives presentation orientation');

    final stripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: oriented,
      credential: createAutoDisposedNativeTestCredential(
        'oriented-png-pixel-order-passphrase',
      ),
    );
    expect(stripped.removed, isTrue);
    steganographyHardeningTestExpectSanitizedPng(stripped.bytes);
  });
}

void _registerHeaderOnlyImagePixelEstimate() {
  test(
    'estimates decoded pixels from headers without changing the carrier',
    () {
      final service = ToolboxSteganographyService();
      final carrier = steganographyHardeningTestMakeOrientedJpeg(
        orientation: 6,
      );
      final before = Uint8List.fromList(carrier);
      expect(service.estimateImageDecodedPixelBytes(carrier), 160 * 96 * 4);
      expect(carrier, orderedEquals(before));
    },
  );

  test('picker normalization returns an owned copy for canonical carriers', () {
    final service = ToolboxSteganographyService();
    final source = steganographyHardeningTestMakeRgbPng();
    final normalized = service.normalizeImageCarrierForPickerResult(source);
    expect(identical(normalized.bytes, source), isFalse);
    final adopted = Uint8List.fromList(normalized.bytes);
    source.fillRange(0, source.length, 0);
    expect(adopted.any((byte) => byte != 0), isTrue);
  });
}

Uint8List _steganographyHardeningTestExifBytes(int orientation) {
  final exif = img.ExifData()..imageIfd.orientation = orientation;
  final buffer = img.OutputBuffer();
  exif.write(buffer);
  return buffer.getBytes();
}

void _registerMalformedJpegOrientationZero() {
  test('accepts Android JPEGs with an unset EXIF orientation value', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final image = img.Image(width: 320, height: 240, numChannels: 3);
    var state = 0x6d2b79f5;
    for (var y = 0; y < image.height; y += 1) {
      for (var x = 0; x < image.width; x += 1) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        image.setPixelRgb(
          x,
          y,
          state & 0xff,
          (state >> 8) & 0xff,
          (state >> 16) & 0xff,
        );
      }
    }
    final exif = img.ExifData()..imageIfd.orientation = 0;
    final carrier = img.injectJpgExif(
      Uint8List.fromList(img.encodeJpg(image, quality: 91)),
      exif,
    )!;

    final normalized = service.normalizeImageCarrierForPickerResult(carrier);
    expect(normalized.changed, isTrue);
    expect(
      normalized.action,
      SteganographyImageCarrierNormalizationAction.repairedOrientationMetadata,
    );
    expect(normalized.outputExtension, 'png');
    expect(img.decodePng(normalized.bytes), isNotNull);

    final check = service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: normalized.bytes,
      text: 'screenshot orientation zero',
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(check.width, 320);
    expect(check.height, 240);
    expect(check.capacityBytes, greaterThan(0));
  });
}

void _registerNormalizesJpegScreenshotTrailersAtPickerBoundary() {
  test('normalizes bounded vendor bytes after a JPEG EOI marker', () {
    final service = ToolboxSteganographyService();
    final jpeg = Uint8List.fromList(
      img.encodeJpg(
        img.decodePng(steganographyHardeningTestMakeRgbPng())!,
        quality: 91,
      ),
    );
    final trailer = Uint8List.fromList(
      'vivo{"com.vivo.smartshot.screenshot.type":"fastshot"}'.codeUnits,
    );
    final withTrailer = Uint8List(jpeg.length + trailer.length);
    withTrailer.setRange(0, jpeg.length, jpeg);
    withTrailer.setRange(jpeg.length, withTrailer.length, trailer);

    expect(
      () => service.validateImageCarrierForPreview(withTrailer),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    final normalized = service.normalizeImageCarrierForPicker(withTrailer);

    expect(identical(normalized, withTrailer), isFalse);
    expect(normalized, jpeg);
    expect(
      () => service.validateImageCarrierForPreview(normalized),
      returnsNormally,
    );
  });
}

void _registerStripsPNGTextXMPAndAncillaryImageMetadata() {
  test('strips PNG text XMP and ancillary image metadata', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final carrier = steganographyHardeningTestMakeMetadataPng();
    final input = img.decodePng(carrier)!;
    expect(input.textData, isNotEmpty);
    expect(steganographyHardeningTestPngChunkTypes(carrier), contains('tEXt'));

    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      text: 'metadata-free output',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'metadata-strip-passphrase',
      ),
      allowCarrierOverwrite: true,
    );
    steganographyHardeningTestExpectSanitizedPng(embedded.bytes);

    final stripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential(
        'metadata-strip-passphrase',
      ),
    );
    expect(stripped.removed, isTrue);
    expect(stripped.outputExtension, 'png');
    steganographyHardeningTestExpectSanitizedPng(stripped.bytes);
  });
}

void _registerImageOrientationPolicies() {
  _registerImageOrientationPoliciesPart1();
  _registerImageOrientationPoliciesPart2();
  _registerImageOrientationPoliciesPart3();
}

void _registerRejectsDuplicateJPEGEXIFOrientationSegments() {
  test('rejects duplicate JPEG EXIF orientation segments', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final duplicated = steganographyHardeningTestDuplicateJpegExifSegment(
      steganographyHardeningTestMakeOrientedJpeg(orientation: 1),
    );
    expect(
      () => service.checkTextWriteCapacity(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: duplicated,
        text: 'duplicate orientation',
        dualLayerEnabled: false,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.invalidFormat,
        ),
      ),
    );
  });
}

void _registerFailedImageStripPreservesTheDetectedSourceExtension() {
  test('failed image strip preserves the detected source extension', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final sourceImage = img.decodePng(steganographyHardeningTestMakeRgbPng())!;
    final carriers = <String, Uint8List>{
      'jpg': Uint8List.fromList(img.encodeJpg(sourceImage, quality: 91)),
      'gif': Uint8List.fromList(img.encodeGif(sourceImage)),
    };

    for (final entry in carriers.entries) {
      final stripped = service.stripHiddenData(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: entry.value,
        credential: createAutoDisposedNativeTestCredential(
          'no-payload-strip-passphrase',
        ),
        allowHighCostLocator: true,
      );
      expect(stripped.removed, isFalse, reason: entry.key);
      expect(stripped.outputExtension, entry.key, reason: entry.key);
      expect(stripped.bytes, entry.value, reason: entry.key);
    }
  });
}

void _registerWipesDecodedBuffersAcrossImageServicePaths() {
  test('wipes decoded buffers across image service paths', () {
    final wipes = <({String label, bool zeroed})>[];
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
      onSensitiveBytesWiped: (label, bytes) {
        if (label.startsWith('image.')) {
          wipes.add((label: label, zeroed: bytes.every((byte) => byte == 0)));
        }
      },
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyHardeningTestMakeRgbPng(),
      text: 'decoded buffer lifecycle',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'decoded-buffer-lifecycle-passphrase',
      ),
      allowCarrierOverwrite: true,
    );
    _expectZeroedImageWipe(wipes, 'image.embed.single');

    wipes.clear();
    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential(
        'decoded-buffer-lifecycle-passphrase',
      ),
    );
    expect(revealed.text, 'decoded buffer lifecycle');
    _expectZeroedImageWipe(wipes, 'image.inspect');
    _expectZeroedImageWipe(wipes, 'image.reveal');

    wipes.clear();
    final stripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential(
        'decoded-buffer-lifecycle-passphrase',
      ),
    );
    expect(stripped.removed, isTrue);
    _expectZeroedImageWipe(wipes, 'image.inspect');
    _expectZeroedImageWipe(wipes, 'image.strip.single');

    wipes.clear();
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: stripped.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'decoded-buffer-lifecycle-passphrase',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    _expectZeroedImageWipe(wipes, 'image.inspect');
  });
}

void _expectZeroedImageWipe(
  List<({String label, bool zeroed})> wipes,
  String label,
) {
  final matching = wipes.where((wipe) => wipe.label == label).toList();
  expect(matching, isNotEmpty, reason: label);
  expect(matching.every((wipe) => wipe.zeroed), isTrue, reason: label);
}

void _registerImageOrientationPoliciesPart1() {
  test('normalizes WebP orientation before dual capacity checks', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final carrier = steganographyHardeningTestMakeOrientedWebp();
    final descriptor = service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      text: 'hidden orientation payload',
      dualLayerEnabled: true,
      coverText: 'cover orientation payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );
    expect(descriptor.width, 96);
    expect(descriptor.height, 160);

    final embedded = service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
      coverText: 'cover orientation payload',
      hiddenText: 'hidden orientation payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(
        'oriented-cover-passphrase',
      ),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        'oriented-hidden-passphrase',
      ),
      allowCarrierOverwrite: true,
    );
    steganographyHardeningTestExpectSanitizedPng(embedded.bytes);
    final output = img.decodePng(embedded.bytes)!;
    expect(output.width, descriptor.width);
    expect(output.height, descriptor.height);
  });

  test('rejects noncanonical JPEG EXIF orientation before DCT capacity', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    expect(
      () => service.checkTextWriteCapacity(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyHardeningTestMakeOrientedJpeg(),
        text: 'orientation payload',
        dualLayerEnabled: false,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.invalidFormat,
        ),
      ),
    );
  });
}

void _registerImageOrientationPoliciesPart2() {
  test('bakes JPEG Orientation=6 into a canonical PNG at picker boundary', () {
    final service = ToolboxSteganographyService();
    final normalized = service.normalizeImageCarrierForPickerResult(
      steganographyHardeningTestMakeOrientedJpeg(),
    );

    expect(normalized.changed, isTrue);
    expect(
      normalized.action,
      SteganographyImageCarrierNormalizationAction.bakedOrientationToPng,
    );
    expect(normalized.outputExtension, 'png');
    final image = img.decodePng(normalized.bytes)!;
    expect(image.width, 96);
    expect(image.height, 160);
    expect(image.exif.imageIfd.orientation, isNull);

    final repeated = service.normalizeImageCarrierForPickerResult(
      normalized.bytes,
    );
    expect(repeated.changed, isFalse);
    expect(
      repeated.action,
      SteganographyImageCarrierNormalizationAction.unchanged,
    );
    expect(repeated.bytes, orderedEquals(normalized.bytes));

    final revealCarrier = service.normalizeImageCarrierForPickerResult(
      steganographyHardeningTestMakeOrientedJpeg(),
      preserveExistingPayload: true,
    );
    expect(revealCarrier.changed, isFalse);
    expect(revealCarrier.outputExtension, 'jpg');
    expect(
      revealCarrier.action,
      SteganographyImageCarrierNormalizationAction.unchanged,
    );
  });

  test('uses the same picker orientation policy for WebP carriers', () {
    final service = ToolboxSteganographyService();
    final transformed = service.normalizeImageCarrierForPickerResult(
      steganographyHardeningTestMakeOrientedWebp(),
    );
    final repairedUnset = service.normalizeImageCarrierForPickerResult(
      steganographyHardeningTestMakeOrientedWebp(orientation: 0),
    );

    expect(
      transformed.action,
      SteganographyImageCarrierNormalizationAction.bakedOrientationToPng,
    );
    expect(transformed.outputExtension, 'png');
    final transformedImage = img.decodePng(transformed.bytes)!;
    expect(transformedImage.width, 96);
    expect(transformedImage.height, 160);

    expect(
      repairedUnset.action,
      SteganographyImageCarrierNormalizationAction.repairedOrientationMetadata,
    );
    expect(repairedUnset.outputExtension, 'png');
    final repairedImage = img.decodePng(repairedUnset.bytes)!;
    expect(repairedImage.width, 160);
    expect(repairedImage.height, 96);
  });
}

void _registerImageOrientationPoliciesPart3() {
  test('rejects unsupported orientation values at the picker boundary', () {
    final service = ToolboxSteganographyService();
    final invalid = steganographyHardeningTestMakeOrientedJpeg(orientation: 9);

    expect(
      () => service.normalizeImageCarrierForPickerResult(invalid),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.invalidFormat,
        ),
      ),
    );
  });
}

void _registerUnifiedOrientationContainerPoliciesPart1() {
  test('applies one pixel transform policy to JPEG, PNG, and WebP', () {
    final service = ToolboxSteganographyService();
    for (final orientation in <int>[2, 3, 4, 5, 6, 7, 8]) {
      final carriers = <String, Uint8List>{
        'jpg': steganographyHardeningTestMakeOrientedJpeg(
          orientation: orientation,
        ),
        'png': steganographyHardeningTestMakeOrientedPng(
          orientation: orientation,
        ),
        'webp': steganographyHardeningTestMakeOrientedWebp(
          orientation: orientation,
        ),
      };
      for (final entry in carriers.entries) {
        final normalized = service.normalizeImageCarrierForPickerResult(
          entry.value,
        );
        expect(
          normalized.action,
          SteganographyImageCarrierNormalizationAction.bakedOrientationToPng,
          reason: '${entry.key} orientation $orientation',
        );
        final image = img.decodePng(normalized.bytes);
        expect(
          image,
          isNotNull,
          reason: '${entry.key} orientation $orientation',
        );
        final swapsAxes = orientation >= 5;
        expect(
          image!.width,
          swapsAxes ? 96 : 160,
          reason: '${entry.key} orientation $orientation',
        );
        expect(
          image.height,
          swapsAxes ? 160 : 96,
          reason: '${entry.key} orientation $orientation',
        );
      }
    }
  });

  test('accepts raw-TIFF and Exif-prefixed WebP metadata uniformly', () {
    final service = ToolboxSteganographyService();
    for (final exifPrefix in <bool>[false, true]) {
      final normalized = service.normalizeImageCarrierForPickerResult(
        steganographyHardeningTestMakeWebpWithOrientation(
          orientation: 6,
          exifPrefix: exifPrefix,
        ),
      );
      expect(
        normalized.action,
        SteganographyImageCarrierNormalizationAction.bakedOrientationToPng,
        reason: 'Exif prefix: $exifPrefix',
      );
      final image = img.decodePng(normalized.bytes)!;
      expect(image.width, 96, reason: 'Exif prefix: $exifPrefix');
      expect(image.height, 160, reason: 'Exif prefix: $exifPrefix');
    }
  });
}

void _registerUnifiedOrientationContainerPoliciesPart2() {
  test(
    'repairs unset orientation and rejects invalid values for every container',
    () {
      final service = ToolboxSteganographyService();
      final unsetCarriers = <Uint8List>[
        steganographyHardeningTestMakeOrientedJpeg(orientation: 0),
        steganographyHardeningTestMakeOrientedPng(orientation: 0),
        steganographyHardeningTestMakeOrientedWebp(orientation: 0),
      ];
      for (final carrier in unsetCarriers) {
        final normalized = service.normalizeImageCarrierForPickerResult(
          carrier,
        );
        expect(
          normalized.action,
          SteganographyImageCarrierNormalizationAction
              .repairedOrientationMetadata,
        );
        final image = img.decodePng(normalized.bytes)!;
        expect(image.width, 160);
        expect(image.height, 96);
        expect(image.exif.imageIfd.orientation, isNull);
      }

      final invalidCarriers = <Uint8List>[
        steganographyHardeningTestMakeOrientedJpeg(orientation: 9),
        steganographyHardeningTestMakeOrientedPng(orientation: 9),
        steganographyHardeningTestMakeOrientedWebp(orientation: 9),
      ];
      for (final carrier in invalidCarriers) {
        expect(
          () => service.normalizeImageCarrierForPickerResult(carrier),
          throwsA(
            isA<ToolboxSteganographyException>().having(
              (error) => error.code,
              'code',
              ToolboxSteganographyErrorCode.invalidFormat,
            ),
          ),
        );
      }
    },
  );
}
