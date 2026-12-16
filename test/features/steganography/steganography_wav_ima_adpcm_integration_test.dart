import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_wav_ima_adpcm_normalizer.dart';

import '../../support/steganography_ima_adpcm_wav_test_support.dart';
import '../../support/steganography_normalized_wav_integration_test_support.dart';
import '../../toolbox_steganography_test_dependencies.dart';

void main() {
  _testSynchronousImaAdpcmRoundTrips();
  _testImaAdpcmOperationPort();
}

void _testSynchronousImaAdpcmRoundTrips() {
  test('IMA ADPCM WAV normalizes once and round-trips both layouts', () {
    final harness = SteganographyNormalizedWavTestHarness();
    final singleCarrier = steganographyTestMakeImaAdpcmWav(
      sampleFrames: 60000,
      includeMetadata: true,
      extensible: true,
    );
    expect(singleCarrier.extensible, isTrue);
    final capacity = harness.service.checkTextWriteCapacity(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: singleCarrier.bytes,
      text: 'IMA ADPCM single',
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );
    expect(capacity.fits, isTrue);
    expect(capacity.carrierLabel, contains('normalized from wav-ima-adpcm'));
    final single = harness.service.embedText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: singleCarrier.bytes,
      text: 'IMA ADPCM payload',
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
    expect(harness.revealText(single.bytes, _passphrase), 'IMA ADPCM payload');

    final dualCarrier = steganographyTestMakeImaAdpcmWav(
      sampleFrames: 120000,
      includeMetadata: true,
    );
    final dual = harness.service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: dualCarrier.bytes,
      coverText: 'IMA cover',
      hiddenText: 'IMA hidden',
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
    expect(harness.revealText(dual.bytes, _coverPassphrase), 'IMA cover');
    expect(
      harness.revealText(dual.bytes, _hiddenPassphrase, hidden: true),
      'IMA hidden',
    );
  });
}

void _testImaAdpcmOperationPort() {
  test(
    'IMA operation port reports bounded normalization and output operations',
    _runImaAdpcmOperationPort,
  );
}

Future<void> _runImaAdpcmOperationPort() async {
  final harness = SteganographyNormalizedWavTestHarness();
  final carrier = steganographyTestMakeImaAdpcmWav(
    sampleRate: 44100,
    sampleFrames: 120000,
    includeMetadata: true,
    extensible: true,
  );
  final inputProbe = await harness.probe(carrier.bytes);
  final payload = harness.preparePayload('IMA operation payload', _passphrase);
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? readLocator;
  ToolboxSteganographyPreparedReveal? revealed;
  try {
    harness.expectNormalizedInputProbe(inputProbe, 'wav-ima-adpcm');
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
            CryptoNativeWavImaAdpcmNormalizer.nativeScratchBytes,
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
    expect(harness.decrypt(revealed, _passphrase), 'IMA operation payload');
  } finally {
    revealed?.wipe();
    readLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
    payload.wipe();
  }
}

const String _passphrase = 'ima-adpcm-single-passphrase';
const String _coverPassphrase = 'ima-adpcm-cover-passphrase';
const String _hiddenPassphrase = 'ima-adpcm-hidden-passphrase';
