import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyLayeredStripTests(
  ToolboxSteganographyService service,
) {
  _registerNormalizesExtensionsWithSharedServiceRule(service);
  _registerUsesOptionalKeyFileForHiddenPayloads(service);
  _registerReportsImageCapacityBeforeWritingPayload(service);
  _registerEmbedsDualTextLayersAndRevealsOnlyMatchingLayer(service);
  _registerRoundTripsBothCredentialLayersInWAVAndMP4Carriers(service);
  _registerStrippingEitherDualMediaLayerPreservesTheOtherLayer();
  _registerStripsCurrentWAVPayloadWithoutChangingBytesOnFailure(service);
  _registerRequiresCredentialsForEveryCurrentImagePayloadWrite(service);
  _registerStripsHiddenImagePayloadOnlyWithTheCurrentCredential(service);
  _registerStripsDualLayerImagePayloadSlotsByMatchingCredential(service);
}

void _registerNormalizesExtensionsWithSharedServiceRule(
  ToolboxSteganographyService service,
) {
  test('normalizes extensions with shared service rule', () {
    expect(ToolboxSteganographyService.maxExtensionLength, 12);
    expect(
      ToolboxSteganographyService.cleanExtension('.APPINSTALLER'),
      'appinstaller',
    );
    expect(
      ToolboxSteganographyService.cleanExtension('.verylongextension'),
      isNull,
    );
    expect(ToolboxSteganographyService.cleanExtension('.---'), isNull);
    expect(ToolboxSteganographyService.cleanExtension(null), isNull);
  });
}

void _registerUsesOptionalKeyFileForHiddenPayloads(
  ToolboxSteganographyService service,
) {
  test('uses optional key file for hidden payloads', () {
    final keyFile = steganographyTestFixedKeyFileBytes(8);
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'key file secret',
      encryption: ToolboxCryptoAlgorithm.twofishGcm,
      credential: createAutoDisposedNativeTestCredential('right-secure'),
      keyFileBytes: keyFile,
      sourceExtension: 'png',
      allowCarrierOverwrite: true,
    );

    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('right-secure'),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('right-secure'),
      keyFileBytes: keyFile,
    );
    expect(revealed.text, 'key file secret');
    expect(revealed.encryption, ToolboxCryptoAlgorithm.twofishGcm);
  });
}

void _registerReportsImageCapacityBeforeWritingPayload(
  ToolboxSteganographyService service,
) {
  test('reports image capacity before writing payload', () {
    final check = service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 20, height: 20),
      text: 'capacity' * 200,
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(check.fits, isFalse);
    expect(check.requiredBytes, greaterThan(check.capacityBytes));
    expect(check.minimumPixels, greaterThan(20 * 20));
  });
}

void _registerEmbedsDualTextLayersAndRevealsOnlyMatchingLayer(
  ToolboxSteganographyService service,
) {
  test('embeds dual text layers and reveals only matching layer', () {
    final embedded = service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 180, height: 180),
      coverText: 'cover note',
      hiddenText: 'real note',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(
        'cover-key-secure',
      ),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        'hidden-key-secure',
      ),
      sourceExtension: 'png',
      allowCarrierOverwrite: true,
    );

    final cover = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('cover-key-secure'),
    );
    final hidden = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('hidden-key-secure'),
      hiddenLayer: true,
    );

    expect(cover.text, 'cover note');
    expect(hidden.text, 'real note');
  });
}

void _registerRoundTripsBothCredentialLayersInWAVAndMP4Carriers(
  ToolboxSteganographyService service,
) {
  test('round-trips both credential layers in WAV and MP4 carriers', () {
    for (final item
        in <({ToolboxSteganographyMediaKind kind, Uint8List carrier})>[
          (
            kind: ToolboxSteganographyMediaKind.audio,
            carrier: steganographyTestMakeWavCarrier(samples: 240000),
          ),
          (
            kind: ToolboxSteganographyMediaKind.video,
            carrier: steganographyTestMakeMp4Carrier(freePaddingBytes: 128000),
          ),
        ]) {
      final embedded = service.embedDualText(
        mediaKind: item.kind,
        carrierBytes: item.carrier,
        coverText: 'media cover',
        hiddenText: 'media hidden',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        coverCredential: createAutoDisposedNativeTestCredential(
          'media-cover-key',
        ),
        hiddenCredential: createAutoDisposedNativeTestCredential(
          'media-hidden-key',
        ),
        allowCarrierOverwrite: true,
      );

      expect(
        service
            .revealText(
              mediaKind: item.kind,
              carrierBytes: embedded.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'media-cover-key',
              ),
            )
            .text,
        'media cover',
      );
      expect(
        service
            .revealText(
              mediaKind: item.kind,
              carrierBytes: embedded.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'media-hidden-key',
              ),
              hiddenLayer: true,
            )
            .text,
        'media hidden',
      );
    }
  });
}

final _dualMediaStripService = ToolboxSteganographyService(
  cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
);

void _registerStrippingEitherDualMediaLayerPreservesTheOtherLayer() {
  test('stripping either dual media layer preserves the other layer', () {
    final stripService = _dualMediaStripService;
    for (final item
        in <({ToolboxSteganographyMediaKind kind, Uint8List carrier})>[
          (
            kind: ToolboxSteganographyMediaKind.audio,
            carrier: steganographyTestMakeWavCarrier(samples: 240000),
          ),
          (
            kind: ToolboxSteganographyMediaKind.video,
            carrier: steganographyTestMakeMp4Carrier(freePaddingBytes: 128000),
          ),
        ]) {
      final embedded = stripService.embedDualText(
        mediaKind: item.kind,
        carrierBytes: item.carrier,
        coverText: 'preserved media cover',
        hiddenText: 'preserved media hidden',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        coverCredential: createAutoDisposedNativeTestCredential(
          'preserved-media-cover-key',
        ),
        hiddenCredential: createAutoDisposedNativeTestCredential(
          'preserved-media-hidden-key',
        ),
        allowCarrierOverwrite: true,
      );

      final coverStripped = stripService.stripHiddenData(
        mediaKind: item.kind,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'preserved-media-cover-key',
        ),
      );
      expect(coverStripped.removed, isTrue, reason: '${item.kind} cover');
      expect(
        () => stripService.revealText(
          mediaKind: item.kind,
          carrierBytes: coverStripped.bytes,
          credential: createAutoDisposedNativeTestCredential(
            'preserved-media-cover-key',
          ),
        ),
        throwsA(isA<ToolboxSteganographyException>()),
        reason: '${item.kind} removed cover',
      );
      expect(
        stripService
            .revealText(
              mediaKind: item.kind,
              carrierBytes: coverStripped.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'preserved-media-hidden-key',
              ),
              hiddenLayer: true,
            )
            .text,
        'preserved media hidden',
        reason: '${item.kind} preserved hidden',
      );

      final hiddenStripped = stripService.stripHiddenData(
        mediaKind: item.kind,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'preserved-media-hidden-key',
        ),
        hiddenLayer: true,
      );
      expect(hiddenStripped.removed, isTrue, reason: '${item.kind} hidden');
      expect(
        () => stripService.revealText(
          mediaKind: item.kind,
          carrierBytes: hiddenStripped.bytes,
          credential: createAutoDisposedNativeTestCredential(
            'preserved-media-hidden-key',
          ),
          hiddenLayer: true,
        ),
        throwsA(isA<ToolboxSteganographyException>()),
        reason: '${item.kind} removed hidden',
      );
      expect(
        stripService
            .revealText(
              mediaKind: item.kind,
              carrierBytes: hiddenStripped.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'preserved-media-cover-key',
              ),
            )
            .text,
        'preserved media cover',
        reason: '${item.kind} preserved cover',
      );
    }
  });
}

void _registerStripsCurrentWAVPayloadWithoutChangingBytesOnFailure(
  ToolboxSteganographyService service,
) {
  test('strips current WAV payload without changing bytes on failure', () {
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: steganographyTestMakeWavCarrier(samples: 180000),
      text: 'strip bounded audio',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('audio-strip-key'),
      allowCarrierOverwrite: true,
    );
    final failed = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential(
        'wrong-audio-strip-key',
      ),
    );
    expect(failed.removed, isFalse);
    expect(failed.bytes, embedded.bytes);

    final stripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('audio-strip-key'),
    );
    expect(stripped.removed, isTrue);
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: stripped.bytes,
        credential: createAutoDisposedNativeTestCredential('audio-strip-key'),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

void _registerRequiresCredentialsForEveryCurrentImagePayloadWrite(
  ToolboxSteganographyService service,
) {
  test('requires credentials for every current image payload write', () {
    expect(
      () => service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(),
        text: 'protected image secret',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: null,
        sourceExtension: 'png',
        allowCarrierOverwrite: true,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

void _registerStripsHiddenImagePayloadOnlyWithTheCurrentCredential(
  ToolboxSteganographyService service,
) {
  test('strips hidden image payload only with the current credential', () {
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(),
      text: 'protected secret',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('locator-key-secure'),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha512,
      locatorStrength: ToolboxSteganographyLocatorStrength.strong,
      allowCarrierOverwrite: true,
    );

    final revealedWithSelectedLocator = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('locator-key-secure'),
      allowHighCostLocator: true,
    );
    expect(revealedWithSelectedLocator.text, 'protected secret');
    expect(
      steganographyTestReadSequentialLsbBytes(embedded.bytes, 6),
      isNot(ascii.encode('VSSGP2')),
    );

    final stripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('wrong-key-secure'),
      allowHighCostLocator: true,
    );
    expect(stripped.removed, isFalse);
    expect(stripped.bytes, embedded.bytes);
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'locator-key-secure',
            ),
            allowHighCostLocator: true,
          )
          .text,
      'protected secret',
    );
    final strippedWithKey = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('locator-key-secure'),
      allowHighCostLocator: true,
    );
    expect(strippedWithKey.removed, isTrue);
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: strippedWithKey.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'locator-key-secure',
        ),
        allowHighCostLocator: true,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

void _registerStripsDualLayerImagePayloadSlotsByMatchingCredential(
  ToolboxSteganographyService service,
) {
  test('strips dual-layer image payload slots by matching credential', () {
    final embedded = service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 180, height: 180),
      coverText: 'cover note',
      hiddenText: 'hidden note',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(
        'cover-strip-key',
      ),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        'hidden-strip-key',
      ),
      sourceExtension: 'png',
      allowCarrierOverwrite: true,
    );

    final coverStripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('cover-strip-key'),
    );
    expect(coverStripped.removed, isTrue);
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: coverStripped.bytes,
        credential: createAutoDisposedNativeTestCredential('cover-strip-key'),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.image,
            carrierBytes: coverStripped.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'hidden-strip-key',
            ),
            hiddenLayer: true,
          )
          .text,
      'hidden note',
    );

    final hiddenStripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: coverStripped.bytes,
      credential: createAutoDisposedNativeTestCredential('hidden-strip-key'),
      hiddenLayer: true,
    );
    expect(hiddenStripped.removed, isTrue);
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: hiddenStripped.bytes,
        credential: createAutoDisposedNativeTestCredential('hidden-strip-key'),
        hiddenLayer: true,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}
