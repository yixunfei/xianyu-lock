@Tags(<String>['slow'])
library;

import '../../toolbox_steganography_service/support.dart';
import '../../toolbox_steganography_test_dependencies.dart';

void main() {
  _testSingleLayerRoundTrips();
  _testDualLayerRouting();
  _testProbeBindingAndUnavailableOperations();
  _testRevealDeadlinePropagation();
}

void _testSingleLayerRoundTrips() {
  test('all current codecs round-trip through operation ports', () async {
    const passphrase = 'operation-port-single-passphrase';
    final service = _service();
    final payload = service.prepareTextPayload(
      text: 'current carrier operation port payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(passphrase),
    );
    try {
      for (final fixture in _carrierFixtures()) {
        await _expectSingleRoundTrip(
          service: service,
          fixture: fixture,
          payload: payload,
          passphrase: passphrase,
        );
      }
    } finally {
      payload.wipe();
    }
  });

  test('all current codecs report independent dual-layer capacity', () async {
    final service = _service();
    for (final fixture in _carrierFixtures()) {
      final probe = await _probeMatch(service, fixture, fixture.carrier);
      if (probe.capabilities.maxPayloadLayers == 1) {
        expect(
          () => SteganographyCarrierCapacityRequest<Uint8List>(
            source: fixture.carrier,
            probe: probe,
            layout: SteganographyCarrierPayloadLayout.dual(
              coverBytes: 64,
              hiddenBytes: 64,
            ),
          ),
          throwsArgumentError,
        );
        continue;
      }
      final estimate = await service.estimatePreparedCarrierCapacity(
        SteganographyCarrierCapacityRequest<Uint8List>(
          source: fixture.carrier,
          probe: probe,
          layout: SteganographyCarrierPayloadLayout.dual(
            coverBytes: 64,
            hiddenBytes: 64,
          ),
        ),
      );

      expect(estimate.codecId, fixture.codecId, reason: fixture.name);
      expect(estimate.hiddenCapacityBytes, isNotNull, reason: fixture.name);
      expect(estimate.fits, isTrue, reason: fixture.name);
      expect(
        estimate.totalCapacityBytes,
        estimate.primaryCapacityBytes + estimate.hiddenCapacityBytes!,
        reason: fixture.name,
      );
    }
  });
}

void _testDualLayerRouting() {
  test(
    'dual raster embed and both reveal slots use the probed backend',
    () async {
      const coverPassphrase = 'operation-port-cover-passphrase';
      const hiddenPassphrase = 'operation-port-hidden-passphrase';
      final service = _service();
      final coverPayload = _textPayload(
        service,
        'operation port cover payload',
        coverPassphrase,
      );
      final hiddenPayload = _textPayload(
        service,
        'operation port hidden payload',
        hiddenPassphrase,
      );
      final fixture = _carrierFixtures().first;
      ToolboxSteganographyPreparedLocator? writeCover;
      ToolboxSteganographyPreparedLocator? writeHidden;
      ToolboxSteganographyLocatorReadPlan? plan;
      ToolboxSteganographyPreparedLocator? readCover;
      ToolboxSteganographyPreparedLocator? readHidden;
      ToolboxSteganographyPreparedReveal? preparedCover;
      ToolboxSteganographyPreparedReveal? preparedHidden;
      try {
        writeCover = _writeLocator(service, fixture.kind, coverPassphrase);
        writeHidden = _writeLocator(
          service,
          fixture.kind,
          hiddenPassphrase,
          coverLocator: writeCover,
          hiddenLayer: true,
        );
        final probe = await _probeMatch(service, fixture, fixture.carrier);
        final embedded = await service.embedPreparedWithCarrierBackend(
          SteganographyCarrierEmbedRequest<Uint8List>.dual(
            source: fixture.carrier,
            probe: probe,
            coverPayload: coverPayload,
            coverLocator: writeCover,
            hiddenPayload: hiddenPayload,
            hiddenLocator: writeHidden,
            protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
            allowCarrierOverwrite: true,
          ),
        );
        final outputProbe = await _probeMatch(
          service,
          fixture,
          embedded.output,
        );
        plan = service.inspectRevealLocator(
          mediaKind: fixture.kind,
          carrierBytes: embedded.output,
        );
        readCover = _readLocator(service, plan, coverPassphrase, false);
        preparedCover = (await service.extractPreparedWithCarrierBackend(
          SteganographyCarrierRevealRequest<Uint8List>(
            source: embedded.output,
            probe: outputProbe,
            plan: plan,
            locator: readCover,
          ),
        )).prepared;
        readHidden = _readLocator(service, plan, hiddenPassphrase, true);
        preparedHidden = (await service.extractPreparedWithCarrierBackend(
          SteganographyCarrierRevealRequest<Uint8List>(
            source: embedded.output,
            probe: outputProbe,
            plan: plan,
            locator: readHidden,
          ),
        )).prepared;
        expect(
          _decryptText(service, preparedCover, coverPassphrase),
          'operation port cover payload',
        );
        expect(
          _decryptText(service, preparedHidden, hiddenPassphrase),
          'operation port hidden payload',
        );
      } finally {
        preparedHidden?.wipe();
        preparedCover?.wipe();
        readHidden?.wipe();
        readCover?.wipe();
        plan?.wipe();
        writeHidden?.wipe();
        writeCover?.wipe();
        hiddenPayload.wipe();
        coverPayload.wipe();
      }
    },
  );
}

void _testProbeBindingAndUnavailableOperations() {
  test('rejects a stale same-length source after probing', () async {
    final service = _service();
    final fixture = _carrierFixtures().first;
    final probe = await _probeMatch(service, fixture, fixture.carrier);
    final stale = Uint8List.fromList(fixture.carrier)..[0] ^= 0xff;
    final request = SteganographyCarrierCapacityRequest<Uint8List>(
      source: stale,
      probe: probe,
      layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 1),
    );

    await expectLater(
      service.estimatePreparedCarrierCapacity(request),
      throwsA(anything),
    );
  });

  test(
    'rejects operation requests for ISO BMFF without free padding',
    () async {
      final carrier = steganographyTestMakeMp4Carrier();
      final routing =
          await ToolboxSteganographyService.probeCarrierCapabilities(
            mediaKind: ToolboxSteganographyMediaKind.video,
            carrierBytes: carrier,
          );
      final probe = (routing as SteganographyCarrierRoutingMatch).match;

      expect(
        () => SteganographyCarrierCapacityRequest<Uint8List>(
          source: carrier,
          probe: probe,
          layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 1),
        ),
        throwsArgumentError,
      );
    },
  );
}

void _testRevealDeadlinePropagation() {
  test('operation revealer preserves the staged deadline boundary', () async {
    const passphrase = 'operation-port-deadline-passphrase';
    var clockMicros = 1000000;
    final service = ToolboxSteganographyService(
      cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
      revealClockMicros: () => clockMicros,
    );
    final fixture = _carrierFixtures().first;
    final payload = _textPayload(service, 'deadline payload', passphrase);
    ToolboxSteganographyPreparedLocator? writeLocator;
    ToolboxSteganographyLocatorReadPlan? plan;
    ToolboxSteganographyPreparedLocator? readLocator;
    try {
      writeLocator = _writeLocator(service, fixture.kind, passphrase);
      final probe = await _probeMatch(service, fixture, fixture.carrier);
      final embedded = await service.embedPreparedWithCarrierBackend(
        SteganographyCarrierEmbedRequest<Uint8List>.single(
          source: fixture.carrier,
          probe: probe,
          payload: payload,
          locator: writeLocator,
          protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
          allowCarrierOverwrite: true,
        ),
      );
      final outputProbe = await _probeMatch(service, fixture, embedded.output);
      plan = service.inspectRevealLocator(
        mediaKind: fixture.kind,
        carrierBytes: embedded.output,
      );
      readLocator = _readLocator(service, plan, passphrase, false);
      clockMicros +=
          ToolboxSteganographyService.maxMediaRevealWallWork.inMicroseconds + 1;

      await expectLater(
        service.extractPreparedWithCarrierBackend(
          SteganographyCarrierRevealRequest<Uint8List>(
            source: embedded.output,
            probe: outputProbe,
            plan: plan,
            locator: readLocator,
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
    } finally {
      readLocator?.wipe();
      plan?.wipe();
      writeLocator?.wipe();
      payload.wipe();
    }
  });
}

Future<void> _expectSingleRoundTrip({
  required ToolboxSteganographyService service,
  required _CarrierFixture fixture,
  required ToolboxSteganographyPreparedPayload payload,
  required String passphrase,
}) async {
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? readLocator;
  ToolboxSteganographyPreparedReveal? prepared;
  try {
    final probe = await _probeMatch(service, fixture, fixture.carrier);
    final capacity = await service.estimatePreparedCarrierCapacity(
      SteganographyCarrierCapacityRequest<Uint8List>(
        source: fixture.carrier,
        probe: probe,
        layout: SteganographyCarrierPayloadLayout.single(
          primaryBytes: payload.byteLength,
        ),
      ),
    );
    expect(capacity.fits, isTrue, reason: fixture.name);
    writeLocator = _writeLocator(service, fixture.kind, passphrase);
    final payloadSnapshot = Uint8List.fromList(payload.blockBytes);
    final locatorSnapshot = Uint8List.fromList(writeLocator.bindingSha256);
    final embedded = await service.embedPreparedWithCarrierBackend(
      SteganographyCarrierEmbedRequest<Uint8List>.single(
        source: fixture.carrier,
        probe: probe,
        payload: payload,
        locator: writeLocator,
        protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
        allowCarrierOverwrite: true,
      ),
    );
    expect(embedded.report.codecId, fixture.codecId, reason: fixture.name);
    expect(payload.blockBytes, payloadSnapshot, reason: fixture.name);
    expect(writeLocator.bindingSha256, locatorSnapshot, reason: fixture.name);
    expect(writeLocator.locatorKey.handleForNativePlatformUse, isNonZero);
    final outputProbe = await _probeMatch(service, fixture, embedded.output);
    plan = service.inspectRevealLocator(
      mediaKind: fixture.kind,
      carrierBytes: embedded.output,
    );
    readLocator = _readLocator(service, plan, passphrase, false);
    prepared = (await service.extractPreparedWithCarrierBackend(
      SteganographyCarrierRevealRequest<Uint8List>(
        source: embedded.output,
        probe: outputProbe,
        plan: plan,
        locator: readLocator,
      ),
    )).prepared;
    expect(
      _decryptText(service, prepared, passphrase),
      'current carrier operation port payload',
    );
    if (outputProbe.capabilities.supports(
      SteganographyCarrierOperation.sanitize,
    )) {
      final sanitizeRequest = SteganographyCarrierSanitizeRequest<Uint8List>(
        source: embedded.output,
        probe: outputProbe,
        plan: plan,
        locator: readLocator,
      );
      final sanitized = await service.sanitizePreparedWithCarrierBackend(
        sanitizeRequest,
      );
      expect(sanitized.removed, isTrue, reason: fixture.name);
      expect(sanitized.codecId, fixture.codecId, reason: fixture.name);
    } else {
      expect(
        () => SteganographyCarrierSanitizeRequest<Uint8List>(
          source: embedded.output,
          probe: outputProbe,
          plan: plan!,
          locator: readLocator!,
        ),
        throwsArgumentError,
      );
    }
    expect(readLocator.locatorKey.handleForNativePlatformUse, isNonZero);
  } finally {
    prepared?.wipe();
    readLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
  }
}

ToolboxSteganographyService _service() {
  return ToolboxSteganographyService(
    cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
  );
}

ToolboxSteganographyPreparedPayload _textPayload(
  ToolboxSteganographyService service,
  String text,
  String passphrase,
) {
  return service.prepareTextPayload(
    text: text,
    encryption: ToolboxCryptoAlgorithm.aesGcm,
    credential: createAutoDisposedNativeTestCredential(passphrase),
  );
}

ToolboxSteganographyPreparedLocator _writeLocator(
  ToolboxSteganographyService service,
  ToolboxSteganographyMediaKind mediaKind,
  String passphrase, {
  ToolboxSteganographyPreparedLocator? coverLocator,
  bool hiddenLayer = false,
}) {
  return service.deriveWriteLocator(
    mediaKind: mediaKind,
    credential: createAutoDisposedNativeTestCredential(passphrase),
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    coverLocator: coverLocator,
    hiddenLayer: hiddenLayer,
  );
}

ToolboxSteganographyPreparedLocator _readLocator(
  ToolboxSteganographyService service,
  ToolboxSteganographyLocatorReadPlan plan,
  String passphrase,
  bool hiddenLayer,
) {
  return service.deriveRevealLocator(
    plan: plan,
    credential: createAutoDisposedNativeTestCredential(passphrase),
    hiddenLayer: hiddenLayer,
  );
}

String _decryptText(
  ToolboxSteganographyService service,
  ToolboxSteganographyPreparedReveal prepared,
  String passphrase,
) {
  return service
      .decryptPreparedText(
        prepared: prepared,
        credential: createAutoDisposedNativeTestCredential(passphrase),
      )
      .text;
}

Future<SteganographyCarrierProbeMatch> _probeMatch(
  ToolboxSteganographyService service,
  _CarrierFixture fixture,
  Uint8List source,
) async {
  final routing = await ToolboxSteganographyService.probeCarrierCapabilities(
    mediaKind: fixture.kind,
    carrierBytes: source,
    extensionHint: fixture.extension,
  );
  final match = (routing as SteganographyCarrierRoutingMatch).match;
  expect(match.codecId, fixture.codecId, reason: fixture.name);
  return match;
}

typedef _CarrierFixture = ({
  String name,
  ToolboxSteganographyMediaKind kind,
  String extension,
  SteganographyCarrierCodecId codecId,
  Uint8List carrier,
});

List<_CarrierFixture> _carrierFixtures() {
  return <_CarrierFixture>[
    (
      name: 'raster PNG',
      kind: ToolboxSteganographyMediaKind.image,
      extension: 'png',
      codecId: SteganographyCarrierCodecId.rasterLsbV1,
      carrier: steganographyTestMakePngCarrier(width: 180, height: 180),
    ),
    (
      name: 'JPEG DCT',
      kind: ToolboxSteganographyMediaKind.image,
      extension: 'jpg',
      codecId: SteganographyCarrierCodecId.jpegDctMatrixV1,
      carrier: steganographyTestMakeJpegCarrier(),
    ),
    (
      name: 'PCM WAV',
      kind: ToolboxSteganographyMediaKind.audio,
      extension: 'wav',
      codecId: SteganographyCarrierCodecId.pcmWavLsbV1,
      carrier: steganographyTestMakeWavCarrier(samples: 160000),
    ),
    (
      name: 'ISO BMFF audio',
      kind: ToolboxSteganographyMediaKind.audio,
      extension: 'm4a',
      codecId: SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1,
      carrier: steganographyTestMakeMp4Carrier(
        freePaddingBytes: 64000,
        majorBrand: 'M4A ',
      ),
    ),
    (
      name: 'ISO BMFF video',
      kind: ToolboxSteganographyMediaKind.video,
      extension: 'mp4',
      codecId: SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1,
      carrier: steganographyTestMakeMp4Carrier(freePaddingBytes: 64000),
    ),
  ];
}
