@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_wav_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_input_inspector.dart';

import '../../support/steganography_float_wav_test_support.dart';
import '../../toolbox_steganography_service/support.dart';
import '../../toolbox_steganography_test_dependencies.dart';

void main() {
  _testSynchronousFloatVariants();
  _testSynchronousDualLayer();
  _testOperationPortRoundTrip();
  _testStaleFloatProbeRejection();
}

void _testSynchronousFloatVariants() {
  test('float32 float64 and extensible WAV normalize and round-trip', () {
    final service = _service();
    for (final variant in _variants) {
      final carrier = steganographyTestMakeFloatWav(
        bitsPerSample: variant.bitsPerSample,
        channels: variant.channels,
        sampleRate: variant.sampleRate,
        sampleFrames: variant.frames,
        extensible: variant.extensible,
        includeMetadata: true,
        includeSpecialValues: true,
      );
      final capacity = service.checkTextWriteCapacity(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        text: variant.name,
        dualLayerEnabled: false,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
      );

      expect(capacity.fits, isTrue, reason: variant.name);
      expect(capacity.carrierLabel, contains('normalized from wav-ieee-float'));
      final embedded = service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        text: variant.name,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(_singlePassphrase),
        sourceExtension: 'flac',
        allowCarrierOverwrite: true,
      );

      expect(embedded.outputExtension, 'wav', reason: variant.name);
      expect(embedded.sourceBytes, carrier.length, reason: variant.name);
      expect(embedded.outputBytes, embedded.bytes.length, reason: variant.name);
      expect(
        embedded.carrierDetail,
        contains('normalized from wav-ieee-float'),
        reason: variant.name,
      );
      _expectCanonicalOutput(embedded.bytes, variant);
      expect(
        service
            .revealText(
              mediaKind: ToolboxSteganographyMediaKind.audio,
              carrierBytes: embedded.bytes,
              credential: createAutoDisposedNativeTestCredential(
                _singlePassphrase,
              ),
            )
            .text,
        variant.name,
      );
    }
  });
}

void _testSynchronousDualLayer() {
  test('float64 WAV normalizes once and round-trips both layers', () {
    final service = _service();
    final carrier = steganographyTestMakeFloatWav(
      bitsPerSample: 64,
      channels: 2,
      sampleRate: 48000,
      sampleFrames: 120000,
      includeMetadata: true,
    );
    final embedded = service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrier,
      coverText: 'float dual cover',
      hiddenText: 'float dual hidden',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(_coverPassphrase),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        _hiddenPassphrase,
      ),
      allowCarrierOverwrite: true,
    );

    expect(embedded.sourceBytes, carrier.length);
    _expectCanonicalOutput(embedded.bytes, const (
      name: 'dual',
      bitsPerSample: 64,
      channels: 2,
      sampleRate: 48000,
      frames: 120000,
      extensible: false,
    ));
    expect(
      _revealText(service, embedded.bytes, _coverPassphrase),
      'float dual cover',
    );
    expect(
      _revealText(service, embedded.bytes, _hiddenPassphrase, hidden: true),
      'float dual hidden',
    );
  });
}

void _testOperationPortRoundTrip() {
  test(
    'operation port normalizes float source and reveals PCM16 output',
    _runOperationPortRoundTrip,
  );
}

Future<void> _runOperationPortRoundTrip() async {
  final service = _service();
  final carrier = steganographyTestMakeFloatWav(
    bitsPerSample: _operationVariant.bitsPerSample,
    channels: _operationVariant.channels,
    sampleRate: _operationVariant.sampleRate,
    sampleFrames: _operationVariant.frames,
    extensible: _operationVariant.extensible,
    includeMetadata: true,
    includeSpecialValues: true,
  );
  final probe = await _probe(carrier);
  final payload = _payload(
    service,
    'operation float payload',
    _singlePassphrase,
  );
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? readLocator;
  ToolboxSteganographyPreparedReveal? revealed;
  try {
    _expectFloatWriteCapabilities(probe);
    final estimate = await service.estimatePreparedCarrierCapacity(
      SteganographyCarrierCapacityRequest<Uint8List>(
        source: carrier,
        probe: probe,
        layout: SteganographyCarrierPayloadLayout.single(
          primaryBytes: payload.byteLength,
        ),
      ),
    );
    _expectFloatResourceEstimate(estimate, carrier, _operationVariant);
    writeLocator = _writeLocator(service, _singlePassphrase);
    final embedded = await service.embedPreparedWithCarrierBackend(
      SteganographyCarrierEmbedRequest<Uint8List>.single(
        source: carrier,
        probe: probe,
        payload: payload,
        locator: writeLocator,
        protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
        allowCarrierOverwrite: true,
      ),
    );
    _expectFloatOperationReport(embedded, carrier.length);
    _expectCanonicalOutput(embedded.output, _operationVariant);
    final outputProbe = await _probe(embedded.output);
    _expectCanonicalProbe(outputProbe);
    plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.output,
    );
    readLocator = _readLocator(service, plan, _singlePassphrase, false);
    _expectOriginalFloatReadOperationsRejected(
      carrier,
      probe,
      plan,
      readLocator,
    );
    revealed = await _extract(
      service,
      embedded.output,
      outputProbe,
      plan,
      readLocator,
    );
    expect(
      _decrypt(service, revealed, _singlePassphrase),
      'operation float payload',
    );
  } finally {
    revealed?.wipe();
    readLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
    payload.wipe();
  }
}

void _testStaleFloatProbeRejection() {
  test(
    'operation adapter rejects a same-length float probe with changed codec',
    () async {
      final service = _service();
      final carrier = steganographyTestMakeFloatWav(
        bitsPerSample: 32,
        sampleFrames: 60000,
      );
      final probe = await _probe(carrier);
      final changedCodec = Uint8List.fromList(carrier)
        ..[20] = 1
        ..[21] = 0;

      await expectLater(
        service.estimatePreparedCarrierCapacity(
          SteganographyCarrierCapacityRequest<Uint8List>(
            source: changedCodec,
            probe: probe,
            layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 1),
          ),
        ),
        throwsA(isA<StateError>()),
      );
    },
  );
}

void _expectCanonicalOutput(Uint8List output, _FloatVariant variant) {
  final descriptor = const SteganographyWavInputInspector().inspect(output);
  expect(descriptor.codecId, SteganographyWavCodecId.pcm, reason: variant.name);
  expect(descriptor.bitsPerSample, 16, reason: variant.name);
  expect(descriptor.channels, variant.channels, reason: variant.name);
  expect(descriptor.sampleRate, variant.sampleRate, reason: variant.name);
  expect(descriptor.decodedFrames, variant.frames, reason: variant.name);
  expect(descriptor.dataOffset, 44, reason: variant.name);
  expect(descriptor.chunkCount, 2, reason: variant.name);
  expect(
    output.length,
    44 + (variant.frames * variant.channels * 2),
    reason: variant.name,
  );
}

void _expectFloatWriteCapabilities(SteganographyCarrierProbeMatch probe) {
  expect(probe.metadata.audioCodec!.value, 'wav-ieee-float');
  expect(
    probe.capabilities.supports(SteganographyCarrierOperation.capacity),
    isTrue,
  );
  expect(
    probe.capabilities.supports(SteganographyCarrierOperation.embed),
    isTrue,
  );
  expect(
    probe.capabilities.supports(SteganographyCarrierOperation.reveal),
    isFalse,
  );
  expect(
    probe.capabilities.supports(SteganographyCarrierOperation.sanitize),
    isFalse,
  );
}

void _expectFloatResourceEstimate(
  SteganographyCarrierCapacityEstimate estimate,
  Uint8List source,
  _FloatVariant variant,
) {
  expect(estimate.fits, isTrue);
  expect(estimate.quality.requiresReencode, isTrue);
  expect(estimate.resources.fullDecodeRequired, isTrue);
  expect(estimate.resources.fullEncodeRequired, isTrue);
  final canonicalBytes = 44 + (variant.frames * variant.channels * 2);
  expect(
    estimate.resources.peakMemoryBytes,
    greaterThanOrEqualTo(source.length + (canonicalBytes * 2)),
  );
}

void _expectFloatOperationReport(
  SteganographyCarrierEmbedOutcome<Uint8List> embedded,
  int sourceBytes,
) {
  expect(embedded.report.sourceBytes, sourceBytes);
  expect(embedded.report.outputBytes, embedded.output.length);
  expect(embedded.report.outputProfile.normalizesInput, isTrue);
  expect(embedded.report.outputProfile.lossy, isTrue);
}

void _expectCanonicalProbe(SteganographyCarrierProbeMatch probe) {
  expect(probe.metadata.audioCodec!.value, 'wav-pcm');
  expect(probe.metadata.bitsPerSample, 16);
  expect(
    SteganographyCarrierOperation.values.every(probe.capabilities.supports),
    isTrue,
  );
}

void _expectOriginalFloatReadOperationsRejected(
  Uint8List source,
  SteganographyCarrierProbeMatch probe,
  ToolboxSteganographyLocatorReadPlan plan,
  ToolboxSteganographyPreparedLocator locator,
) {
  expect(
    () => SteganographyCarrierRevealRequest<Uint8List>(
      source: source,
      probe: probe,
      plan: plan,
      locator: locator,
    ),
    throwsArgumentError,
  );
  expect(
    () => SteganographyCarrierSanitizeRequest<Uint8List>(
      source: source,
      probe: probe,
      plan: plan,
      locator: locator,
    ),
    throwsArgumentError,
  );
}

Future<SteganographyCarrierProbeMatch> _probe(Uint8List source) async {
  final result = await ToolboxSteganographyService.probeCarrierCapabilities(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    carrierBytes: source,
    extensionHint: 'wav',
  );
  return (result as SteganographyCarrierRoutingMatch).match;
}

Future<ToolboxSteganographyPreparedReveal> _extract(
  ToolboxSteganographyService service,
  Uint8List source,
  SteganographyCarrierProbeMatch probe,
  ToolboxSteganographyLocatorReadPlan plan,
  ToolboxSteganographyPreparedLocator locator,
) async {
  return (await service.extractPreparedWithCarrierBackend(
    SteganographyCarrierRevealRequest<Uint8List>(
      source: source,
      probe: probe,
      plan: plan,
      locator: locator,
    ),
  )).prepared;
}

ToolboxSteganographyService _service() => ToolboxSteganographyService(
  cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
);

ToolboxSteganographyPreparedPayload _payload(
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
  String passphrase, {
  ToolboxSteganographyPreparedLocator? cover,
  bool hidden = false,
}) {
  return service.deriveWriteLocator(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    credential: createAutoDisposedNativeTestCredential(passphrase),
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    coverLocator: cover,
    hiddenLayer: hidden,
  );
}

ToolboxSteganographyPreparedLocator _readLocator(
  ToolboxSteganographyService service,
  ToolboxSteganographyLocatorReadPlan plan,
  String passphrase,
  bool hidden,
) {
  return service.deriveRevealLocator(
    plan: plan,
    credential: createAutoDisposedNativeTestCredential(passphrase),
    hiddenLayer: hidden,
  );
}

String _decrypt(
  ToolboxSteganographyService service,
  ToolboxSteganographyPreparedReveal revealed,
  String passphrase,
) {
  return service
      .decryptPreparedText(
        prepared: revealed,
        credential: createAutoDisposedNativeTestCredential(passphrase),
      )
      .text;
}

String _revealText(
  ToolboxSteganographyService service,
  Uint8List carrier,
  String passphrase, {
  bool hidden = false,
}) {
  return service
      .revealText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        credential: createAutoDisposedNativeTestCredential(passphrase),
        hiddenLayer: hidden,
      )
      .text;
}

typedef _FloatVariant = ({
  String name,
  int bitsPerSample,
  int channels,
  int sampleRate,
  int frames,
  bool extensible,
});

const List<_FloatVariant> _variants = <_FloatVariant>[
  (
    name: 'float32 standard',
    bitsPerSample: 32,
    channels: 2,
    sampleRate: 44100,
    frames: 60000,
    extensible: false,
  ),
  (
    name: 'float64 standard',
    bitsPerSample: 64,
    channels: 1,
    sampleRate: 48000,
    frames: 120000,
    extensible: false,
  ),
  (
    name: 'float32 extensible',
    bitsPerSample: 32,
    channels: 2,
    sampleRate: 96000,
    frames: 60000,
    extensible: true,
  ),
];

const _FloatVariant _operationVariant = (
  name: 'operation-port-float',
  bitsPerSample: 32,
  channels: 2,
  sampleRate: 44100,
  frames: 120000,
  extensible: true,
);

const String _singlePassphrase = 'float-single-passphrase';
const String _coverPassphrase = 'float-cover-passphrase';
const String _hiddenPassphrase = 'float-hidden-passphrase';
