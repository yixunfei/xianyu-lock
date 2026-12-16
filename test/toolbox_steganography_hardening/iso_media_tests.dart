import '../toolbox_steganography_test_dependencies.dart';
import 'support.dart';

void registerSteganographyIsoMediaHardeningTests() {
  _registerDerivesISOBMFFOutputExtensionsFromParsedMajorBrands();
  _registerAcceptsAnExtendedSizeFtypBox();
  _registerMediaStripReplacesThePublicLocatorHeaderWithADecoy();
}

void _registerDerivesISOBMFFOutputExtensionsFromParsedMajorBrands() {
  test('derives ISO BMFF output extensions from parsed major brands', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final cases =
        <
          ({
            ToolboxSteganographyMediaKind kind,
            String majorBrand,
            String sourceExtension,
            String expectedExtension,
          })
        >[
          (
            kind: ToolboxSteganographyMediaKind.audio,
            majorBrand: 'M4B ',
            sourceExtension: 'mp3',
            expectedExtension: 'm4b',
          ),
          (
            kind: ToolboxSteganographyMediaKind.video,
            majorBrand: 'M4V ',
            sourceExtension: 'avi',
            expectedExtension: 'm4v',
          ),
          (
            kind: ToolboxSteganographyMediaKind.video,
            majorBrand: 'qt  ',
            sourceExtension: 'avi',
            expectedExtension: 'mov',
          ),
          (
            kind: ToolboxSteganographyMediaKind.audio,
            majorBrand: '3g2a',
            sourceExtension: 'aac',
            expectedExtension: '3g2',
          ),
          (
            kind: ToolboxSteganographyMediaKind.audio,
            majorBrand: 'isom',
            sourceExtension: 'm4a',
            expectedExtension: 'mp4',
          ),
        ];

    for (final item in cases) {
      final embedded = service.embedText(
        mediaKind: item.kind,
        carrierBytes: steganographyHardeningTestMakeMp4Carrier(
          freePaddingBytes: 64000,
          majorBrand: item.majorBrand,
        ),
        text: 'trusted ${item.expectedExtension} extension',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(
          '${item.expectedExtension}-extension-passphrase',
        ),
        sourceExtension: item.sourceExtension,
        allowCarrierOverwrite: true,
      );

      expect(
        embedded.outputExtension,
        item.expectedExtension,
        reason: item.majorBrand,
      );
    }
  });
}

void _registerAcceptsAnExtendedSizeFtypBox() {
  test('accepts an extended-size ftyp box', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    final embedded = service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: steganographyHardeningTestMakeMp4Carrier(
        freePaddingBytes: 64000,
        extendedFtyp: true,
      ),
      text: 'extended ftyp',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(
        'extended-ftyp-passphrase',
      ),
      allowCarrierOverwrite: true,
    );
    expect(embedded.outputExtension, 'mp4');
    expect(
      service
          .revealText(
            mediaKind: ToolboxSteganographyMediaKind.video,
            carrierBytes: embedded.bytes,
            credential: createAutoDisposedNativeTestCredential(
              'extended-ftyp-passphrase',
            ),
          )
          .text,
      'extended ftyp',
    );
  });
}

void _registerMediaStripReplacesThePublicLocatorHeaderWithADecoy() {
  test('media strip replaces the public locator header with a decoy', () {
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyHardeningTestFastLocatorCryptoService(),
    );
    _expectWavStripReplacesLocatorWithDecoy(service);
    _expectIsoStripReplacesLocatorWithDecoy(service);
  });
}

void _expectWavStripReplacesLocatorWithDecoy(
  ToolboxSteganographyService service,
) {
  const dataOffset = 44;
  const dataLength = 60000 * 2 * 2;
  final embedded = service.embedText(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    carrierBytes: steganographyHardeningTestMakePcmWav(
      bitsPerSample: 16,
      channels: 2,
      sampleFrames: 60000,
    ),
    text: 'WAV policy decoy',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: createAutoDisposedNativeTestCredential(
      'wav-policy-decoy-passphrase',
    ),
    allowCarrierOverwrite: true,
  );
  final stripped = service.stripHiddenData(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    carrierBytes: embedded.bytes,
    credential: createAutoDisposedNativeTestCredential(
      'wav-policy-decoy-passphrase',
    ),
  );
  expect(stripped.removed, isTrue);
  final policySamples = service.selectPositionsForTesting(
    total: dataLength ~/ 2,
    count: 23 * 8,
    seed: steganographyHardeningTestMediaPolicySeed(
      domain: 'cipher_vault_wav_locator_positions_v1',
      metadata: <int>[
        ...steganographyHardeningTestUint32Bytes(2),
        ...steganographyHardeningTestUint32Bytes(16),
        ...steganographyHardeningTestUint32Bytes(4),
        ...steganographyHardeningTestUint64Bytes(dataOffset),
        ...steganographyHardeningTestUint64Bytes(dataLength),
      ],
    ),
  );
  expect(
    policySamples.map((sample) => stripped.bytes[dataOffset + sample * 2] & 1),
    contains(1),
  );
  _expectAmbiguousMediaPlan(
    service,
    ToolboxSteganographyMediaKind.audio,
    stripped.bytes,
  );
}

void _expectIsoStripReplacesLocatorWithDecoy(
  ToolboxSteganographyService service,
) {
  const freeDataLength = 64000;
  final embedded = service.embedText(
    mediaKind: ToolboxSteganographyMediaKind.video,
    carrierBytes: steganographyHardeningTestMakeMp4Carrier(
      freePaddingBytes: freeDataLength,
    ),
    text: 'ISO BMFF policy decoy',
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: createAutoDisposedNativeTestCredential(
      'iso-policy-decoy-passphrase',
    ),
    allowCarrierOverwrite: true,
  );
  final stripped = service.stripHiddenData(
    mediaKind: ToolboxSteganographyMediaKind.video,
    carrierBytes: embedded.bytes,
    credential: createAutoDisposedNativeTestCredential(
      'iso-policy-decoy-passphrase',
    ),
  );
  expect(stripped.removed, isTrue);
  final freeRegion = steganographyHardeningTestFirstMp4FreeRegion(
    stripped.bytes,
  );
  expect(freeRegion.dataLength, freeDataLength);
  final policyPositions = service.selectPositionsForTesting(
    total: freeRegion.dataLength,
    count: 23 * 8,
    seed: steganographyHardeningTestMediaPolicySeed(
      domain: 'cipher_vault_mp4_locator_positions_v1',
      metadata: <int>[
        ...steganographyHardeningTestUint64Bytes(freeRegion.boxOffset),
        ...steganographyHardeningTestUint64Bytes(freeRegion.dataOffset),
        ...steganographyHardeningTestUint64Bytes(freeRegion.dataLength),
      ],
    ),
  );
  expect(
    policyPositions.map(
      (position) => stripped.bytes[freeRegion.dataOffset + position] & 1,
    ),
    contains(1),
  );
  _expectAmbiguousMediaPlan(
    service,
    ToolboxSteganographyMediaKind.video,
    stripped.bytes,
  );
}

void _expectAmbiguousMediaPlan(
  ToolboxSteganographyService service,
  ToolboxSteganographyMediaKind mediaKind,
  Uint8List carrierBytes,
) {
  final plan = service.inspectRevealLocator(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
  );
  try {
    expect(
      plan.headerConfidence,
      ToolboxSteganographyHeaderConfidence.ambiguous,
    );
  } finally {
    plan.wipe();
  }
}
