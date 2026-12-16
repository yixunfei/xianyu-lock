import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_wav_ms_adpcm_normalizer.dart';

import '../../support/steganography_ms_adpcm_wav_test_support.dart';
import '../../support/steganography_normalized_wav_integration_test_support.dart';
import '../../toolbox_steganography_test_dependencies.dart';

void main() {
  _testSynchronousMsAdpcmRoundTrips();
  _testMsAdpcmOperationPort();
}

void _testSynchronousMsAdpcmRoundTrips() {
  test('Microsoft ADPCM normalizes once and round-trips both layouts', () {
    final harness = SteganographyNormalizedWavTestHarness();
    final singleCarrier = steganographyTestMakeMsAdpcmWav(
      sampleFrames: 60000,
      includeMetadata: true,
      extensible: true,
    );
    expect(singleCarrier.extensible, isTrue);
    final capacity = harness.service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: singleCarrier.bytes,
      text: 'Microsoft ADPCM single',
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );
    expect(capacity.fits, isTrue);
    expect(capacity.carrierLabel, contains('normalized from wav-ms-adpcm'));
    final single = harness.service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: singleCarrier.bytes,
      text: 'Microsoft ADPCM payload',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(_passphrase),
      allowCarrierOverwrite: true,
    );
    expect(single.sourceBytes, singleCarrier.bytes.length);
    harness.expectCanonicalOutput(
      single.bytes,
      channels: singleCarrier.channels,
      sampleRate: singleCarrier.sampleRate,
      frames: singleCarrier.factFrames,
    );
    expect(
      harness.revealText(single.bytes, _passphrase),
      'Microsoft ADPCM payload',
    );

    final dualCarrier = steganographyTestMakeMsAdpcmWav(
      sampleFrames: 120000,
      includeMetadata: true,
    );
    final dual = harness.service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: dualCarrier.bytes,
      coverText: 'MS ADPCM cover',
      hiddenText: 'MS ADPCM hidden',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(_coverPassphrase),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        _hiddenPassphrase,
      ),
      allowCarrierOverwrite: true,
    );
    harness.expectCanonicalOutput(
      dual.bytes,
      channels: dualCarrier.channels,
      sampleRate: dualCarrier.sampleRate,
      frames: dualCarrier.factFrames,
    );
    expect(harness.revealText(dual.bytes, _coverPassphrase), 'MS ADPCM cover');
    expect(
      harness.revealText(dual.bytes, _hiddenPassphrase, hidden: true),
      'MS ADPCM hidden',
    );
  });
}

void _testMsAdpcmOperationPort() {
  test(
    'Microsoft ADPCM operation port reports bounded normalization',
    _runMsAdpcmOperationPort,
  );
}

Future<void> _runMsAdpcmOperationPort() async {
  final harness = SteganographyNormalizedWavTestHarness();
  final carrier = steganographyTestMakeMsAdpcmWav(
    sampleRate: 44100,
    sampleFrames: 120000,
    includeMetadata: true,
    extensible: true,
  );
  final inputProbe = await harness.probe(carrier.bytes);
  final payload = harness.preparePayload(
    'Microsoft ADPCM operation payload',
    _passphrase,
  );
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? readLocator;
  ToolboxSteganographyPreparedReveal? revealed;
  try {
    harness.expectNormalizedInputProbe(inputProbe, 'wav-ms-adpcm');
    final estimate = await harness.service.estimatePreparedCarrierCapacity(
      SteganographyCarrierCapacityRequest<Uint8List>(
        source: carrier.bytes,
        probe: inputProbe,
        layout: SteganographyCarrierPayloadLayout.single(
          primaryBytes: payload.byteLength,
        ),
      ),
    );
    final canonicalBytes = 44 + (carrier.factFrames * carrier.channels * 2);
    expect(estimate.fits, isTrue);
    expect(estimate.quality.requiresReencode, isTrue);
    expect(
      estimate.resources.peakMemoryBytes,
      greaterThanOrEqualTo(
        carrier.bytes.length +
            canonicalBytes +
            CryptoNativeWavMsAdpcmNormalizer.nativeScratchBytes,
      ),
    );
    writeLocator = harness.prepareWriteLocator(_passphrase);
    final embedded = await harness.service.embedPreparedWithCarrierBackend(
      SteganographyCarrierEmbedRequest<Uint8List>.single(
        source: carrier.bytes,
        probe: inputProbe,
        payload: payload,
        locator: writeLocator,
        protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
        allowCarrierOverwrite: true,
      ),
    );
    expect(embedded.report.sourceBytes, carrier.bytes.length);
    harness.expectCanonicalOutput(
      embedded.output,
      channels: carrier.channels,
      sampleRate: carrier.sampleRate,
      frames: carrier.factFrames,
    );
    final outputProbe = await harness.probe(embedded.output);
    expect(
      SteganographyCarrierOperation.values.every(
        outputProbe.capabilities.supports,
      ),
      isTrue,
    );
    plan = harness.service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.output,
    );
    readLocator = harness.prepareReadLocator(plan, _passphrase);
    harness.expectOriginalReadOperationsRejected(
      carrier.bytes,
      inputProbe,
      plan,
      readLocator,
    );
    revealed = await harness.extract(
      embedded.output,
      outputProbe,
      plan,
      readLocator,
    );
    expect(
      harness.decrypt(revealed, _passphrase),
      'Microsoft ADPCM operation payload',
    );
  } finally {
    revealed?.wipe();
    readLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
    payload.wipe();
  }
}

const String _passphrase = 'ms-adpcm-single-passphrase';
const String _coverPassphrase = 'ms-adpcm-cover-passphrase';
const String _hiddenPassphrase = 'ms-adpcm-hidden-passphrase';
