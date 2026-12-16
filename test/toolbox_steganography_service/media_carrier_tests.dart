import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyMediaCarrierTests(
  ToolboxSteganographyService service,
) {
  _registerEmbedsAndRevealsTextInWAVPCMAudioCarriers(service);
  _registerEmbedsAndRevealsTextInExistingMP4FreePadding(service);
  _registerRejects128BoxMP4DecoysBeforeAnyLocatorKDF(service);
  _registerRejectsISOBMFFWithoutMoovBeforeAnyLocatorKDF(service);
  _registerRejectsISOBMFFWithoutMdatBeforeAnyLocatorKDF(service);
  _registerRejectsSounOnlyISOBMFFAsVideoBeforeAnyLocatorKDF(service);
  _registerRejectsVideOnlyISOBMFFAsAudioBeforeAnyLocatorKDF(service);
  _registerBoundsNestedISOBMFFBoxScansBeforeAnyLocatorKDF(service);
  _registerDerivesF4vOutputFromAnF4VVideoMajorBrand(service);
  _registerMapsASyntheticHeicVideoHandlerCarrierToMp4Output(service);
  _registerCapsLocatorKDFAttemptsForAForgedOrWrongMP4Credential(service);
  _registerPrefiltersA128MiBWAVAndRejectsTheNextByteBoundary(service);
  _registerBoundsAdversarialWAVChunkFanOutBeforeLocatorKDF(service);
  _registerEmbedsAndRevealsTextInISOBMFFAudioFreePadding(service);
  _registerISOBMFFAudioPayloadRejectsTheVideoCryptoDomain(service);
  _registerEmbedsAndRevealsTextInISOBMFFVideoVariants(service);
  _registerRejectsCompressedAudioFormatsWithoutBitstreamBackends(service);
  _registerRejectsComplexVideoContainersWithoutSafeParsers(service);
  _registerAudioAndVideoPayloadsFailAfterCarrierLSBTampering(service);
  _registerUsesDenseCapacityWhenVideoHasNoFreePadding(service);
  _registerDenseCapacityRejectsMissingConfirmation(service);
  _registerDenseCapacityIsBoundToSourceAndLayout(service);
}

void _registerEmbedsAndRevealsTextInWAVPCMAudioCarriers(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals text in WAV/PCM audio carriers', () {
    final carrier = steganographyTestMakeWavCarrier(samples: 160000);
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrier,
      text: 'audio payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('audio-key-secure'),
      sourceExtension: 'wav',
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'wav');
    expect(embedded.outputBytes, carrier.length);
    expect(embedded.capacityBytes, greaterThan(embedded.payloadBytes));

    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('audio-key-secure'),
    );
    expect(revealed.text, 'audio payload');
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('wrong-audio-key'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerEmbedsAndRevealsTextInExistingMP4FreePadding(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals text in existing MP4 free padding', () {
    final carrier = steganographyTestMakeMp4Carrier(freePaddingBytes: 64000);
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: carrier,
      text: 'video payload',
      encryption: ToolboxCryptoAlgorithm.xchacha20Poly1305,
      credential: createAutoDisposedNativeTestCredential('video-key-secure'),
      sourceExtension: 'mp4',
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'mp4');
    expect(embedded.outputBytes, carrier.length);
    expect(embedded.capacityBytes, greaterThan(embedded.payloadBytes));

    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('video-key-secure'),
    );
    expect(revealed.text, 'video payload');
  });
}

void _registerRejects128BoxMP4DecoysBeforeAnyLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('rejects 128-box MP4 decoys before any locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);
    final carrier = steganographyTestMakeMp4CarrierWithFreeBoxes(
      freeBoxCount: ToolboxSteganographyService.maxMp4TopLevelBoxes - 3,
    );

    expect(
      steganographyTestCountMp4TopLevelBoxes(carrier),
      ToolboxSteganographyService.maxMp4TopLevelBoxes,
    );
    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: carrier,
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(crypto.locatorStrengths, isEmpty);
    expect(ToolboxSteganographyService.maxMediaRevealCandidateRegions, 1);
  });
}

void _registerRejectsISOBMFFWithoutMoovBeforeAnyLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('rejects ISO BMFF without moov before any locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: steganographyTestMakeMp4Carrier(
          freePaddingBytes: 64000,
          includeMoov: false,
        ),
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerRejectsISOBMFFWithoutMdatBeforeAnyLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('rejects ISO BMFF without mdat before any locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: steganographyTestMakeMp4Carrier(
          freePaddingBytes: 64000,
          includeMdat: false,
        ),
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerRejectsSounOnlyISOBMFFAsVideoBeforeAnyLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('rejects soun-only ISO BMFF as video before any locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: steganographyTestMakeMp4Carrier(
          freePaddingBytes: 64000,
          handlerTypes: const <String>['soun'],
        ),
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerRejectsVideOnlyISOBMFFAsAudioBeforeAnyLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('rejects vide-only ISO BMFF as audio before any locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: steganographyTestMakeMp4Carrier(
          freePaddingBytes: 64000,
          handlerTypes: const <String>['vide'],
        ),
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerBoundsNestedISOBMFFBoxScansBeforeAnyLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('bounds nested ISO BMFF box scans before any locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);
    final carrier = steganographyTestMakeMp4Carrier(
      freePaddingBytes: 64000,
      handlerTypes: List<String>.filled(400, 'vide'),
    );

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: carrier,
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.resourceLimit,
        ),
      ),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerDerivesF4vOutputFromAnF4VVideoMajorBrand(
  ToolboxSteganographyService service,
) {
  test('derives f4v output from an F4V video major brand', () {
    final extensionService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final embedded = extensionService.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: steganographyTestMakeMp4Carrier(
        freePaddingBytes: 64000,
        majorBrand: 'F4V ',
        compatibleBrands: const <String>['F4V ', 'isom', 'mp42'],
        handlerTypes: const <String>['vide'],
      ),
      text: 'f4v handler payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'f4v-extension-passphrase',
      ),
      sourceExtension: 'avi',
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'f4v');
  });
}

void _registerMapsASyntheticHeicVideoHandlerCarrierToMp4Output(
  ToolboxSteganographyService service,
) {
  test('maps a synthetic heic video-handler carrier to mp4 output', () {
    final extensionService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final embedded = extensionService.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: steganographyTestMakeMp4Carrier(
        freePaddingBytes: 64000,
        majorBrand: 'heic',
        compatibleBrands: const <String>['heic', 'mif1'],
        handlerTypes: const <String>['vide'],
      ),
      text: 'synthetic heic video payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'heic-video-passphrase',
      ),
      sourceExtension: 'heic',
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'mp4');
  });
}

void _registerCapsLocatorKDFAttemptsForAForgedOrWrongMP4Credential(
  ToolboxSteganographyService service,
) {
  test('caps locator KDF attempts for a forged or wrong MP4 credential', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);
    final embedded = countingService.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: steganographyTestMakeMp4Carrier(freePaddingBytes: 64000),
      text: 'bounded locator work',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('correct-key-secure'),
      allowCarrierOverwrite: true,
    );
    crypto.locatorStrengths.clear();

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('wrong-key-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
    expect(crypto.locatorStrengths.length, 1);
    expect(
      crypto.locatorStrengths,
      everyElement(ToolboxCryptoStrength.standard),
    );
  });
}

void _registerPrefiltersA128MiBWAVAndRejectsTheNextByteBoundary(
  ToolboxSteganographyService service,
) {
  test('prefilters a 128 MiB WAV and rejects the next byte boundary', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);
    final storage = Uint8List(
      ToolboxSteganographyService.maxTailCarrierBytes + 1,
    );
    final carrier = Uint8List.sublistView(
      storage,
      0,
      ToolboxSteganographyService.maxTailCarrierBytes,
    );
    steganographyTestWriteMinimalWavHeader(carrier);

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(crypto.locatorStrengths, isEmpty);
    expect(
      ToolboxSteganographyService.maxMediaRevealScanBytes,
      ToolboxSteganographyService.maxTailCarrierBytes *
          ToolboxSteganographyService.maxMediaRevealScanMultiplier,
    );
    expect(
      ToolboxSteganographyService.maxMediaRevealPositionProbes,
      ToolboxSteganographyService.maxTailCarrierBytes * 4,
    );
    expect(
      ToolboxSteganographyService.maxMediaRevealWallWork,
      const Duration(seconds: 90),
    );

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: storage,
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Source media is too large.',
        ),
      ),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerBoundsAdversarialWAVChunkFanOutBeforeLocatorKDF(
  ToolboxSteganographyService service,
) {
  test('bounds adversarial WAV chunk fan-out before locator KDF', () {
    final crypto = SteganographyTestCountingToolboxCryptoService();
    final countingService = ToolboxSteganographyService(cryptoService: crypto);
    final carrier = steganographyTestMakeWavWithEmptyMetadataChunks(
      ToolboxSteganographyService.maxWavChunkScanCount + 1,
    );

    expect(
      () => countingService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        credential: createAutoDisposedNativeTestCredential(
          'attacker-controlled',
        ),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Audio carrier structure is too complex.',
        ),
      ),
    );
    expect(crypto.locatorStrengths, isEmpty);
  });
}

void _registerEmbedsAndRevealsTextInISOBMFFAudioFreePadding(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals text in ISO BMFF audio free padding', () {
    final carrier = steganographyTestMakeMp4Carrier(
      freePaddingBytes: 64000,
      majorBrand: 'M4A ',
      compatibleBrands: const <String>['M4A ', 'isom', 'mp42'],
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrier,
      text: 'm4a payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('m4a-key-secure'),
      sourceExtension: 'm4a',
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'm4a');
    expect(embedded.outputBytes, carrier.length);

    final revealed = service.revealText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('m4a-key-secure'),
    );
    expect(revealed.text, 'm4a payload');
  });
}

void _registerISOBMFFAudioPayloadRejectsTheVideoCryptoDomain(
  ToolboxSteganographyService service,
) {
  test('ISO BMFF audio payload rejects the video crypto domain', () {
    final domainService = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
    );
    final embedded = domainService.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: steganographyTestMakeMp4Carrier(
        freePaddingBytes: 64000,
        majorBrand: 'M4A ',
        compatibleBrands: const <String>['M4A ', 'isom', 'mp42'],
      ),
      text: 'audio domain payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('iso-domain-key'),
      allowCarrierOverwrite: true,
    );

    expect(
      domainService
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.audio,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'iso-domain-key',
            ),
          )
          .text,
      'audio domain payload',
    );
    expect(
      () => domainService.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential('iso-domain-key'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
    final wrongDomainStrip = domainService.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('iso-domain-key'),
    );
    expect(wrongDomainStrip.removed, isFalse);
    expect(wrongDomainStrip.bytes, embedded.bytes);
  });
}

void _registerEmbedsAndRevealsTextInISOBMFFVideoVariants(
  ToolboxSteganographyService service,
) {
  test('embeds and reveals text in ISO BMFF video variants', () {
    for (final item in <({String brand, String extension})>[
      (brand: 'M4V ', extension: 'm4v'),
      (brand: '3gp5', extension: '3gp'),
    ]) {
      final carrier = steganographyTestMakeMp4Carrier(
        freePaddingBytes: 64000,
        majorBrand: item.brand,
        compatibleBrands: <String>[item.brand, 'isom', 'mp42'],
      );
      final embedded = service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: carrier,
        text: '${item.extension} payload',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          '${item.extension}-secure-key',
        ),
        sourceExtension: item.extension,
        allowCarrierOverwrite: true,
      );

      expect(embedded.outputExtension, item.extension);
      expect(embedded.outputBytes, carrier.length);

      final revealed = service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          '${item.extension}-secure-key',
        ),
      );
      expect(revealed.text, '${item.extension} payload');
    }
  });
}

void _registerRejectsCompressedAudioFormatsWithoutBitstreamBackends(
  ToolboxSteganographyService service,
) {
  test('rejects compressed audio formats without bitstream backends', () {
    for (final carrier in <Uint8List>[
      Uint8List.fromList(<int>[...ascii.encode('ID3'), 4, 0, 0, 0, 0, 0, 0]),
      Uint8List.fromList(<int>[0xff, 0xfb, 0x90, 0x64, 0, 0, 0, 0]),
      Uint8List.fromList(<int>[...ascii.encode('fLaC'), 0, 0, 0, 0]),
      Uint8List.fromList(<int>[...ascii.encode('OggS'), 0, 2, 0, 0]),
    ]) {
      expect(
        () => service.embedText(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          carrierBytes: carrier,
          text: 'blocked audio',
          encryption: ToolboxCryptoAlgorithm.aesGcm,
          credential: createAutoDisposedNativeTestCredential(
            'blocked-audio-key',
          ),
          allowCarrierOverwrite: true,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.message,
            'message',
            contains('Compressed audio bitstreams cannot be written safely'),
          ),
        ),
      );
    }
  });
}

void _registerRejectsComplexVideoContainersWithoutSafeParsers(
  ToolboxSteganographyService service,
) {
  test('rejects complex video containers without safe parsers', () {
    for (final carrier in <Uint8List>[
      Uint8List.fromList(<int>[0x1a, 0x45, 0xdf, 0xa3, 0x93, 0x42, 0x82]),
      Uint8List.fromList(<int>[
        ...ascii.encode('RIFF'),
        0x24,
        0,
        0,
        0,
        ...ascii.encode('AVI '),
        0,
        0,
      ]),
      Uint8List.fromList(<int>[...ascii.encode('FLV'), 1, 5, 0, 0]),
    ]) {
      expect(
        () => service.embedText(
          mediaKind: ToolboxSteganographyMediaKind.video,
          carrierBytes: carrier,
          text: 'blocked video',
          encryption: ToolboxCryptoAlgorithm.aesGcm,
          credential: createAutoDisposedNativeTestCredential(
            'blocked-video-key',
          ),
          allowCarrierOverwrite: true,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.message,
            'message',
            contains(
              'Compressed or complex video containers cannot be written safely',
            ),
          ),
        ),
      );
    }
  });
}

void _registerAudioAndVideoPayloadsFailAfterCarrierLSBTampering(
  ToolboxSteganographyService service,
) {
  test('audio and video payloads fail after carrier LSB tampering', () {
    final audio = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: steganographyTestMakeWavCarrier(samples: 160000),
      text: 'tamper audio',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('tamper-key-secure'),
      allowCarrierOverwrite: true,
    );
    final tamperedAudio = Uint8List.fromList(audio.bytes);
    for (var offset = 44; offset < tamperedAudio.length; offset += 2) {
      tamperedAudio[offset] ^= 1;
    }
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: tamperedAudio,
        credential: createAutoDisposedNativeTestCredential('tamper-key-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );

    final videoCarrier = steganographyTestMakeMp4Carrier(
      freePaddingBytes: 64000,
    );
    final video = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: videoCarrier,
      text: 'tamper video',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('tamper-key-secure'),
      allowCarrierOverwrite: true,
    );
    final tamperedVideo = Uint8List.fromList(video.bytes);
    final freeRange = steganographyTestFirstMp4FreeDataRange(tamperedVideo);
    for (var offset = freeRange.start; offset < freeRange.end; offset += 1) {
      tamperedVideo[offset] ^= 1;
    }
    expect(
      () => service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: tamperedVideo,
        credential: createAutoDisposedNativeTestCredential('tamper-key-secure'),
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );
  });
}

void _registerUsesDenseCapacityWhenVideoHasNoFreePadding(
  ToolboxSteganographyService service,
) {
  test('uses dense capacity when video has no existing free padding', () {
    final carrier = steganographyTestMakeMp4Carrier();
    final capacity = service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: carrier,
      text: 'dense payload',
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );
    expect(
      capacity.embeddingChannel,
      ToolboxSteganographyEmbeddingChannel.capacity,
    );
    expect(capacity.requiresCapacityModeConfirmation, isTrue);
    expect(capacity.estimatedOutputBytes, greaterThan(carrier.length));

    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: carrier,
      text: 'dense payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('dense-key-secure'),
      allowCarrierOverwrite: true,
      capacityModeConfirmed: true,
    );
    expect(embedded.outputBytes, greaterThan(carrier.length));
    expect(embedded.bytes.sublist(0, carrier.length), carrier);
    expect(
      ascii.decode(
        embedded.bytes.sublist(carrier.length + 4, carrier.length + 8),
      ),
      'free',
    );
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.video,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'dense-key-secure',
            ),
          )
          .text,
      'dense payload',
    );
    final stripped = service.stripHiddenData(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: embedded.bytes,
      credential: createAutoDisposedNativeTestCredential('dense-key-secure'),
    );
    expect(stripped.removed, isTrue);
    expect(stripped.bytes, carrier);
  });
}

void _registerDenseCapacityRejectsMissingConfirmation(
  ToolboxSteganographyService service,
) {
  test('dense capacity rejects missing explicit confirmation', () {
    expect(
      () => service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: steganographyTestMakeMp4Carrier(),
        text: 'blocked dense payload',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential('blocked-dense-key'),
        allowCarrierOverwrite: true,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          contains('risk confirmation'),
        ),
      ),
    );
  });
}

void _registerDenseCapacityIsBoundToSourceAndLayout(
  ToolboxSteganographyService service,
) {
  test('dense capacity rejects box transplant and truncation', () {
    final carrier = steganographyTestMakeMp4Carrier();
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: carrier,
      text: 'bound dense payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential('dense-bound-key'),
      allowCarrierOverwrite: true,
      capacityModeConfirmed: true,
    );
    final otherSource = Uint8List.fromList(carrier)..[carrier.length - 1] ^= 1;
    final transplanted = Uint8List.fromList(<int>[
      ...otherSource,
      ...embedded.bytes.sublist(carrier.length),
    ]);
    final truncated = Uint8List.fromList(
      embedded.bytes.sublist(0, embedded.bytes.length - 1),
    );
    for (final damaged in <Uint8List>[transplanted, truncated]) {
      expect(
        () => service.revealText(
          mediaKind: ToolboxSteganographyMediaKind.video,
          carrierBytes: damaged,
          credential: createAutoDisposedNativeTestCredential('dense-bound-key'),
        ),
        throwsA(isA<ToolboxSteganographyException>()),
      );
    }
  });
}
