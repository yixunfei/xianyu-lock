import 'package:image/image.dart' as img;

import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyCredentialImageFormatTests() {
  _registerAllowsWeakFileCredentialsWithoutStartingKdfWork();
  _registerRejectsMalformedCarriersBeforeEveryConveniencePayloadKDF();
  _registerRejectsUndersizedCarriersBeforeEveryConveniencePayloadKDF();
  _registerLengthOnlyCapacityPreviewDoesNotStartKdfWork();
  _registerSupportsAKeyFileOnlyEncryptedFilePayload();
  _registerNormalizesAnEmptyKeyFileToTheAbsentKeyCredential();
  _registerNormalizesAnEmptyKeyFileForHiddenMediaLocators();
  _registerRoundTripsFilesThroughGrayscaleAndPaletteImages();
  _registerRejectsHighBitDepthPNGAndNonAllowlistedImageFormats();
  _registerRejectsAnimatedGIFAndAPNGDuringHeaderAdmission();
  _registerRejectsAnimatedWebPDuringHeaderAdmission();
  _registerRejectsCompressedAndOversizedMetadataBeforeImageDecode();
}

void _registerAllowsWeakFileCredentialsWithoutStartingKdfWork() {
  test('allows weak file credentials without starting KDF work', () {
    var scryptCalls = 0;
    final service = ToolboxSteganographyService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptCalls += 1,
      ),
    );

    expect(
      () => service.validateWriteCredentialPolicy(
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential('short'),
        dualLayerEnabled: false,
      ),
      returnsNormally,
    );
    expect(scryptCalls, 0);
  });
}

void _registerRejectsMalformedCarriersBeforeEveryConveniencePayloadKDF() {
  test('rejects malformed carriers before every convenience payload KDF', () {
    var scryptCalls = 0;
    final service = ToolboxSteganographyService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptCalls += 1,
      ),
    );

    for (final attempt in steganographyHardeningTestCapacityPreviewAttempts(
      service: service,
      carrierBytes: Uint8List.fromList(const <int>[1, 2, 3]),
    )) {
      expect(attempt, throwsA(isA<ToolboxSteganographyException>()));
      expect(scryptCalls, 0);
    }
  });
}

void _registerRejectsUndersizedCarriersBeforeEveryConveniencePayloadKDF() {
  test('rejects undersized carriers before every convenience payload KDF', () {
    var scryptCalls = 0;
    final service = ToolboxSteganographyService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptCalls += 1,
      ),
    );
    final carrier = steganographyHardeningTestMakeRgbPng(width: 20, height: 20);

    for (final attempt in steganographyHardeningTestCapacityPreviewAttempts(
      service: service,
      carrierBytes: carrier,
    )) {
      expect(attempt().fits, isFalse);
      expect(scryptCalls, 0);
    }
  });
}

void _registerLengthOnlyCapacityPreviewDoesNotStartKdfWork() {
  test('length-only capacity preview does not start payload KDF work', () {
    var scryptCalls = 0;
    final service = ToolboxSteganographyService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptCalls += 1,
      ),
    );
    final carrier = steganographyHardeningTestMakeRgbPng();

    for (final attempt in steganographyHardeningTestCapacityPreviewAttempts(
      service: service,
      carrierBytes: carrier,
    )) {
      expect(attempt, returnsNormally);
      expect(scryptCalls, 0);
    }
  });
}

void _registerSupportsAKeyFileOnlyEncryptedFilePayload() {
  test('supports a key-file-only encrypted file payload', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final keyFile = Uint8List.fromList(
      List<int>.generate(
        ToolboxCryptoService.minKeyFileBytes,
        (index) => (index * 29 + 11) & 0xff,
      ),
    );
    final secret = Uint8List.fromList(
      List<int>.generate(64, (index) => (index * 17) & 0xff),
    );

    final embedded = service.embedFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyHardeningTestMakeRgbPng(),
      fileBytes: secret,
      fileName: 'key-only.bin',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: null,
      keyFileBytes: keyFile,
      allowCarrierOverwrite: true,
    );
    final revealed = service.revealFile(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: null,
      keyFileBytes: keyFile,
    );

    expect(revealed.bytes, secret);
    expect(revealed.fileName, 'key-only.bin');
  });
}

void _registerNormalizesAnEmptyKeyFileToTheAbsentKeyCredential() {
  test('normalizes an empty key file to the absent-key credential', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyHardeningTestMakeRgbPng(),
      text: 'empty key-file normalization',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'empty-keyfile-passphrase',
      ),
      keyFileBytes: Uint8List(0),
      allowCarrierOverwrite: true,
    );

    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'empty-keyfile-passphrase',
            ),
          )
          .text,
      'empty key-file normalization',
    );
  });
}

void _registerNormalizesAnEmptyKeyFileForHiddenMediaLocators() {
  test('normalizes an empty key file for hidden media locators', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final carriers = <({ToolboxSteganographyMediaKind kind, Uint8List bytes})>[
      (
        kind: ToolboxSteganographyMediaKind.audio,
        bytes: steganographyHardeningTestMakePcmWav(
          bitsPerSample: 16,
          channels: 2,
          sampleFrames: 160000,
        ),
      ),
      (
        kind: ToolboxSteganographyMediaKind.video,
        bytes: steganographyHardeningTestMakeMp4Carrier(
          freePaddingBytes: 96000,
        ),
      ),
    ];

    for (final carrier in carriers) {
      final embedded = service.embedDualText(
        mediaKind: carrier.kind,
        carrierBytes: carrier.bytes,
        coverText: 'empty key-file cover',
        hiddenText: 'empty key-file hidden',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        coverCredential: createAutoDisposedNativeTestCredential(
          'empty-keyfile-cover-passphrase',
        ),
        hiddenCredential: createAutoDisposedNativeTestCredential(
          'empty-keyfile-hidden-passphrase',
        ),
        hiddenKeyFileBytes: Uint8List(0),
        allowCarrierOverwrite: true,
      );

      expect(
        service
            .revealText(
              mediaKind: carrier.kind,
              carrierBytes: embedded.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'empty-keyfile-hidden-passphrase',
              ),
              hiddenLayer: true,
            )
            .text,
        'empty key-file hidden',
        reason: carrier.kind.name,
      );
    }
  });
}

void _registerRoundTripsFilesThroughGrayscaleAndPaletteImages() {
  test('round-trips files through grayscale and palette images', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final secret = Uint8List.fromList(
      List<int>.generate(96, (index) => (index * 31 + 7) & 0xff),
    );
    final carriers = <String, Uint8List>{
      'grayscale': steganographyHardeningTestMakeGrayscalePng(),
      'palette': steganographyHardeningTestMakePalettePng(),
    };

    for (final entry in carriers.entries) {
      final embedded = service.embedFile(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: entry.value,
        fileBytes: secret,
        fileName: '${entry.key}.bin',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          'canonical-image-passphrase',
        ),
        allowCarrierOverwrite: true,
      );
      final outputImage = img.decodePng(embedded.bytes);
      expect(outputImage, isNotNull, reason: entry.key);
      expect(outputImage!.format, img.Format.uint8, reason: entry.key);
      expect(outputImage.hasPalette, isFalse, reason: entry.key);
      expect(outputImage.numChannels, greaterThanOrEqualTo(3));

      final revealed = service.revealFile(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'canonical-image-passphrase',
        ),
      );
      expect(revealed.bytes, secret, reason: entry.key);
      expect(revealed.fileName, '${entry.key}.bin', reason: entry.key);
    }
  });
}

void _registerRejectsHighBitDepthPNGAndNonAllowlistedImageFormats() {
  test('rejects high-bit-depth PNG and non-allowlisted image formats', () {
    final service = ToolboxSteganographyService();
    expect(
      () => service.validateImageCarrierForPreview(
        steganographyHardeningTestMakeUint16Png(),
      ),
      throwsA(
        isA<ToolboxSteganographyException>()
            .having(
              (error) => error.code,
              'code',
              ToolboxSteganographyErrorCode.resourceLimit,
            )
            .having(
              (error) => error.message,
              'message',
              contains('High-bit-depth PNG'),
            ),
      ),
    );
    expect(
      () => service.validateImageCarrierForPreview(
        Uint8List.fromList(
          img.encodeBmp(img.decodePng(steganographyHardeningTestMakeRgbPng())!),
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

void _registerRejectsAnimatedGIFAndAPNGDuringHeaderAdmission() {
  test('rejects animated GIF and APNG during header admission', () {
    final service = ToolboxSteganographyService();
    final carriers = <String, Uint8List>{
      'gif': steganographyHardeningTestMakeAnimatedImage(gif: true),
      'apng': steganographyHardeningTestMakeAnimatedImage(gif: false),
    };

    for (final entry in carriers.entries) {
      final decoder = img.findDecoderForData(entry.value);
      expect(decoder, isNotNull, reason: entry.key);
      expect(
        decoder!.startDecode(entry.value)!.numFrames,
        greaterThan(1),
        reason: entry.key,
      );
      expect(
        () => service.validateImageCarrierForPreview(entry.value),
        throwsA(
          isA<ToolboxSteganographyException>()
              .having(
                (error) => error.code,
                'code',
                ToolboxSteganographyErrorCode.resourceLimit,
              )
              .having(
                (error) => error.message,
                'message',
                contains('Animated or multi-page'),
              ),
        ),
        reason: entry.key,
      );
      expect(
        () => service.checkTextWriteCapacity(
          mediaKind: ToolboxSteganographyMediaKind.image,
          carrierBytes: entry.value,
          text: 'animated carrier rejection',
          dualLayerEnabled: false,
          encryption: ToolboxCryptoAlgorithm.aesGcm,
        ),
        throwsA(isA<ToolboxSteganographyException>()),
        reason: entry.key,
      );
    }
  });
}

void _registerRejectsAnimatedWebPDuringHeaderAdmission() {
  test('rejects animated WebP during header admission', () {
    final service = ToolboxSteganographyService();
    expect(
      () => service.validateImageCarrierForPreview(
        steganographyHardeningTestMakeAnimatedWebp(),
      ),
      throwsA(
        isA<ToolboxSteganographyException>()
            .having(
              (error) => error.code,
              'code',
              ToolboxSteganographyErrorCode.resourceLimit,
            )
            .having(
              (error) => error.message,
              'message',
              contains('Animated or multi-page'),
            ),
      ),
    );
  });
}

void _registerRejectsCompressedAndOversizedMetadataBeforeImageDecode() {
  test('rejects compressed and oversized metadata before image decode', () {
    final service = ToolboxSteganographyService();
    for (final carrier in <Uint8List>[
      steganographyHardeningTestMakePngWithCompressedIcc(),
      steganographyHardeningTestMakePngWithOversizedText(),
      steganographyHardeningTestMakeWebpWithOversizedExif(),
    ]) {
      expect(
        () => service.validateImageCarrierForPreview(carrier),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.resourceLimit,
          ),
        ),
      );
    }
  });
}
