import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyMalformedResourceTests() {
  _registerRevealsAndStripsANearMinimumWAVWithoutProbeOvercharge();
  _registerRejectsDuplicateWAVChunksAndInvalidPCMAlignment();
  _registerRejectsMalformedPayloadUTF8JSONAndFloatingVersions();
  _registerDoesNotEnterALocatorKDFBeforeHighCostConfirmation();
  _registerUnguardedISOBMFFHeadersAreAmbiguousRatherThanStructural();
}

void _registerRevealsAndStripsANearMinimumWAVWithoutProbeOvercharge() {
  test('reveals and strips a near-minimum WAV without probe overcharge', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    const passphrase = 'minimum-wav-passphrase';
    const text = 'minimum WAV';
    final initial = service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 1,
        sampleFrames: 10000,
        includeMetadata: false,
      ),
      text: text,
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );
    final minimumBytes = initial.minimumCarrierBytes;
    expect(minimumBytes, isNotNull);
    final samples = ((minimumBytes! - 44 + 1) ~/ 2) + 16;
    final carrier = steganographyHardeningTestMakePcmWav(
      bitsPerSample: 16,
      channels: 1,
      sampleFrames: samples,
      includeMetadata: false,
    );

    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrier,
      text: text,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(passphrase),
      allowCarrierOverwrite: true,
    );
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.audio,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(passphrase),
          )
          .text,
      text,
    );
    expect(
      service
          .stripHiddenData(
            mediaKind: ToolboxSteganographyMediaKind.audio,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(passphrase),
          )
          .removed,
      isTrue,
    );
  });
}

void _registerRejectsDuplicateWAVChunksAndInvalidPCMAlignment() {
  test('rejects duplicate WAV chunks and invalid PCM alignment', () {
    final service = ToolboxSteganographyService();
    final carriers = <String, Uint8List>{
      'duplicate fmt': steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 2,
        sampleFrames: 1000,
        duplicateFmt: true,
      ),
      'duplicate data': steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 2,
        sampleFrames: 1000,
        duplicateData: true,
      ),
      'bad blockAlign': steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 2,
        sampleFrames: 1000,
        blockAlignOverride: 2,
      ),
      'misaligned data': steganographyHardeningTestMakePcmWav(
        bitsPerSample: 24,
        channels: 2,
        sampleFrames: 1000,
        truncateDataBytes: 1,
      ),
    };

    for (final entry in carriers.entries) {
      expect(
        () => service.checkTextWriteCapacity(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          carrierBytes: entry.value,
          text: 'malformed WAV',
          dualLayerEnabled: false,
          encryption: ToolboxCryptoAlgorithm.aesGcm,
        ),
        throwsA(isA<ToolboxSteganographyException>()),
        reason: entry.key,
      );
    }
  });
}

void _registerRejectsMalformedPayloadUTF8JSONAndFloatingVersions() {
  test('rejects tampered prepared payload envelopes', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    const passphrase = 'malformed-block-passphrase';
    final credential = createAutoDisposedNativeTestCredential(passphrase);
    final payload = service.prepareTextPayload(
      text: 'well-formed source',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: credential,
    );
    final locator = service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: credential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    ToolboxSteganographyLocatorReadPlan? plan;
    ToolboxSteganographyPreparedLocator? readLocator;
    ToolboxSteganographyPreparedReveal? prepared;
    try {
      final embedded = service.embedPreparedSingle(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyHardeningTestMakeRgbPng(),
        payload: payload,
        locator: locator,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        allowCarrierOverwrite: true,
      );
      plan = service.inspectRevealLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
      );
      readLocator = service.deriveRevealLocator(
        plan: plan,
        credential: credential,
        hiddenLayer: false,
      );
      prepared = service.extractPreparedRevealWithLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        plan: plan,
        locator: readLocator,
      );
      final originalEnvelope = Uint8List.fromList(prepared.cryptoEnvelopeBytes);
      for (final offset in <int>[
        0,
        originalEnvelope.length ~/ 2,
        originalEnvelope.length - 1,
      ]) {
        prepared.cryptoEnvelopeBytes.setAll(0, originalEnvelope);
        prepared.cryptoEnvelopeBytes[offset] ^= 0x80;
        expect(
          () => service.decryptPreparedText(
            prepared: prepared!,
            credential: credential,
          ),
          throwsA(isA<ToolboxSteganographyException>()),
          reason: 'offset $offset',
        );
      }
      originalEnvelope.fillRange(0, originalEnvelope.length, 0);
    } finally {
      prepared?.wipe();
      readLocator?.wipe();
      plan?.wipe();
      locator.wipe();
      payload.wipe();
    }
  });
}

void _registerDoesNotEnterALocatorKDFBeforeHighCostConfirmation() {
  test('does not enter a locator KDF before high-cost confirmation', () {
    final writer = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final carrier = writer.embedText(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyHardeningTestMakeRgbPng(),
      text: 'self-described high cost',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'high-cost-header-passphrase',
      ),
      locatorStrength: ToolboxSteganographyLocatorStrength.extreme,
      allowCarrierOverwrite: true,
    );
    final crypto = SteganographyHardeningTestCountingLocatorCryptoService();
    final reader = ToolboxSteganographyService(cryptoService: crypto);

    final plan = reader.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier.bytes,
    );
    try {
      expect(
        () => reader.deriveRevealLocator(
          plan: plan,
          credential: createAutoDisposedNativeTestCredential(
            'high-cost-header-passphrase',
          ),
          hiddenLayer: false,
        ),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.resourceLimit,
          ),
        ),
      );
    } finally {
      plan.wipe();
    }
    expect(crypto.locatorCalls, 0);

    expect(
      () => reader.revealText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: carrier.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'high-cost-header-passphrase',
        ),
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
              contains('explicit confirmation'),
            ),
      ),
    );
    expect(crypto.locatorCalls, 0);
  });
}

void _registerUnguardedISOBMFFHeadersAreAmbiguousRatherThanStructural() {
  test('unguarded ISO BMFF headers are ambiguous rather than structural', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: steganographyHardeningTestMakeMp4Carrier(
        freePaddingBytes: 64000,
      ),
      text: 'ambiguous media header',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'ambiguous-header-passphrase',
      ),
      allowCarrierOverwrite: true,
    );
    final plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: embedded.bytes,
    );
    try {
      expect(
        plan.headerConfidence,
        ToolboxSteganographyHeaderConfidence.ambiguous,
      );
    } finally {
      plan.wipe();
    }
  });
}
