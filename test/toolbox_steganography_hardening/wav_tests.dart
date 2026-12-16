import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyWavHardeningTests() {
  _registerRoundTripsAndStrips81624And32BitPCMWAVFiles();
  _registerRoundTripsBothLayersInA24BitPCMWAVCarrier();
  _registerWAVMinimumSizePreservesChunksAfterTheDataSection();
  _registerSupportsWAVEFORMATEXTENSIBLEPCMCarriers();
  _registerDerivesWAVOutputExtensionFromTheParsedCarrier();
}

void _registerRoundTripsAndStrips81624And32BitPCMWAVFiles() {
  test('round-trips and strips 8 16 24 and 32-bit PCM WAV files', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    for (final bitsPerSample in <int>[8, 16, 24, 32]) {
      final carrier = steganographyHardeningTestMakePcmWav(
        bitsPerSample: bitsPerSample,
        channels: 2,
        sampleFrames: 60000,
        includeMetadata: true,
      );
      expect(carrier.length, greaterThan(3 * 8192));
      final embedded = service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        text: 'pcm-$bitsPerSample round trip',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          'pcm-roundtrip-passphrase',
        ),
        allowCarrierOverwrite: true,
      );
      final plan = service.inspectRevealLocator(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: embedded.bytes,
      );
      try {
        expect(
          plan.headerConfidence,
          ToolboxSteganographyHeaderConfidence.ambiguous,
          reason: '$bitsPerSample-bit header',
        );
      } finally {
        plan.wipe();
      }
      final revealed = service.revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'pcm-roundtrip-passphrase',
        ),
      );
      expect(revealed.text, 'pcm-$bitsPerSample round trip');

      final stripped = service.stripHiddenData(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: embedded.bytes,
        credential: createAutoDisposedNativeTestCredential(
          'pcm-roundtrip-passphrase',
        ),
      );
      expect(stripped.removed, isTrue, reason: '$bitsPerSample-bit strip');
      expect(
        () => service.revealText(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          carrierBytes: stripped.bytes,
          credential: createAutoDisposedNativeTestCredential(
            'pcm-roundtrip-passphrase',
          ),
        ),
        throwsA(isA<ToolboxSteganographyException>()),
      );
    }
  });
}

void _registerRoundTripsBothLayersInA24BitPCMWAVCarrier() {
  test('round-trips both layers in a 24-bit PCM WAV carrier', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final embedded = service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: steganographyHardeningTestMakePcmWav(
        bitsPerSample: 24,
        channels: 2,
        sampleFrames: 120000,
        includeMetadata: true,
      ),
      coverText: '24-bit dual cover',
      hiddenText: '24-bit dual hidden',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(
        'dual-24-cover-passphrase',
      ),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        'dual-24-hidden-passphrase',
      ),
      allowCarrierOverwrite: true,
    );

    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.audio,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'dual-24-cover-passphrase',
            ),
          )
          .text,
      '24-bit dual cover',
    );
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.audio,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'dual-24-hidden-passphrase',
            ),
            hiddenLayer: true,
          )
          .text,
      '24-bit dual hidden',
    );
  });
}

void _registerWAVMinimumSizePreservesChunksAfterTheDataSection() {
  test('WAV minimum size preserves chunks after the data section', () {
    final service = ToolboxSteganographyService();
    ToolboxSteganographyCapacityCheck descriptor(Uint8List carrier) {
      return service.checkTextWriteCapacity(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        text: 'trailing chunk capacity',
        dualLayerEnabled: false,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      );
    }

    final withoutTrailing = descriptor(
      steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 2,
        sampleFrames: 20000,
      ),
    );
    final withTrailing = descriptor(
      steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 2,
        sampleFrames: 20000,
        trailingMetadataBytes: 101,
      ),
    );
    expect(
      withTrailing.minimumCarrierBytes! - withoutTrailing.minimumCarrierBytes!,
      110,
    );
  });
}

void _registerSupportsWAVEFORMATEXTENSIBLEPCMCarriers() {
  test('supports WAVE_FORMAT_EXTENSIBLE PCM carriers', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    for (final bitsPerSample in <int>[24, 32]) {
      final carrier = steganographyHardeningTestMakePcmWav(
        bitsPerSample: bitsPerSample,
        channels: 2,
        sampleFrames: 60000,
        extensible: true,
      );
      final embedded = service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        text: 'extensible-$bitsPerSample',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          'extensible-pcm-passphrase',
        ),
        allowCarrierOverwrite: true,
      );
      expect(
        service
            .revealText(
              mediaKind: ToolboxSteganographyMediaKind.audio,
              carrierBytes: embedded.bytes,
              credential: createAutoDisposedNativeTestCredential(
                'extensible-pcm-passphrase',
              ),
            )
            .text,
        'extensible-$bitsPerSample',
      );
    }
  });
}

void _registerDerivesWAVOutputExtensionFromTheParsedCarrier() {
  test('derives WAV output extension from the parsed carrier', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: steganographyHardeningTestMakePcmWav(
        bitsPerSample: 16,
        channels: 2,
        sampleFrames: 60000,
      ),
      text: 'trusted WAV extension',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'wav-extension-passphrase',
      ),
      sourceExtension: 'mp3',
      allowCarrierOverwrite: true,
    );

    expect(embedded.outputExtension, 'wav');
  });
}
