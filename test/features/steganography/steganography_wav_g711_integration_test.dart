@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/core/encoding/plaintext_utf8.dart';

import '../../support/steganography_g711_wav_test_support.dart';
import '../../support/steganography_normalized_wav_integration_test_support.dart';
import '../../toolbox_steganography_test_dependencies.dart';

void main() {
  test('WAV preserves all leading U+FEFF bytes in text payloads', () {
    final harness = SteganographyNormalizedWavTestHarness();
    final carrier = steganographyTestMakeG711Wav(
      codec: SteganographyTestG711Codec.aLaw,
      channels: 2,
      sampleFrames: 60000,
    );
    for (final text in ['正文', '\ufeff正文', '\ufeff\ufeff正文', '\ufeff']) {
      final embedded = harness.service.embedText(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        text: text,
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: createAutoDisposedNativeTestCredential(_passphrase),
        allowCarrierOverwrite: true,
      );
      final result = harness.revealText(embedded.bytes, _passphrase);
      expect(utf8.encode(result), orderedEquals(utf8.encode(text)));
    }
  });
  test('text decoder still rejects malformed UTF-8 after leading U+FEFF', () {
    expect(
      () => decodePlaintextUtf8([0xef, 0xbb, 0xbf, 0xff]),
      throwsFormatException,
    );
  });
  _testSynchronousG711RoundTrips();
  _testSynchronousG711DualLayer();
  _testG711OperationPort();
}

void _testSynchronousG711RoundTrips() {
  test('A-law and mu-law WAV normalize to PCM16 and round-trip', () {
    final harness = SteganographyNormalizedWavTestHarness();
    final service = harness.service;
    for (final codec in SteganographyTestG711Codec.values) {
      for (final extensible in <bool>[false, true]) {
        final variant = '${codec.name}-${extensible ? 'extensible' : 'wfx'}';
        final carrier = steganographyTestMakeG711Wav(
          codec: codec,
          channels: 2,
          sampleRate: 48000,
          sampleFrames: 60000,
          includeMetadata: true,
          extensible: extensible,
        );
        final capacity = service.checkTextWriteCapacity(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          carrierBytes: carrier,
          text: variant,
          dualLayerEnabled: false,
          encryption: ToolboxCryptoAlgorithm.aesGcm,
        );
        expect(capacity.fits, isTrue, reason: variant);
        expect(capacity.carrierLabel, contains('normalized from wav-'));

        final embedded = service.embedText(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          carrierBytes: carrier,
          text: '$variant payload',
          encryption: ToolboxCryptoAlgorithm.aesGcm,
          credential: createAutoDisposedNativeTestCredential(_passphrase),
          allowCarrierOverwrite: true,
        );
        expect(embedded.sourceBytes, carrier.length, reason: variant);
        expect(embedded.outputExtension, 'wav', reason: variant);
        harness.expectCanonicalOutput(
          embedded.bytes,
          channels: 2,
          sampleRate: 48000,
          frames: 60000,
        );
        expect(
          harness.revealText(embedded.bytes, _passphrase),
          '$variant payload',
        );
      }
    }
  });
}

void _testSynchronousG711DualLayer() {
  test('mu-law WAV normalizes once and round-trips both layers', () {
    final harness = SteganographyNormalizedWavTestHarness();
    final service = harness.service;
    final carrier = steganographyTestMakeG711Wav(
      codec: SteganographyTestG711Codec.muLaw,
      channels: 2,
      sampleFrames: 120000,
      includeMetadata: true,
      extensible: true,
    );
    final embedded = service.embedDualText(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrier,
      coverText: 'mu-law cover',
      hiddenText: 'mu-law hidden',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      coverCredential: createAutoDisposedNativeTestCredential(_coverPassphrase),
      hiddenCredential: createAutoDisposedNativeTestCredential(
        _hiddenPassphrase,
      ),
      allowCarrierOverwrite: true,
    );

    expect(embedded.sourceBytes, carrier.length);
    harness.expectCanonicalOutput(
      embedded.bytes,
      channels: 2,
      sampleRate: 48000,
      frames: 120000,
    );
    expect(
      harness.revealText(embedded.bytes, _coverPassphrase),
      'mu-law cover',
    );
    expect(
      harness.revealText(embedded.bytes, _hiddenPassphrase, hidden: true),
      'mu-law hidden',
    );
  });
}

void _testG711OperationPort() {
  test(
    'operation port writes A-law and exposes all operations only on output',
    _runG711OperationPort,
  );
}

Future<void> _runG711OperationPort() async {
  final harness = SteganographyNormalizedWavTestHarness();
  final service = harness.service;
  final carrier = steganographyTestMakeG711Wav(
    codec: SteganographyTestG711Codec.aLaw,
    channels: 2,
    sampleRate: 44100,
    sampleFrames: 120000,
    includeMetadata: true,
    extensible: true,
  );
  final inputProbe = await harness.probe(carrier);
  final payload = harness.preparePayload(
    'A-law operation payload',
    _passphrase,
  );
  ToolboxSteganographyPreparedLocator? writeLocator;
  ToolboxSteganographyLocatorReadPlan? plan;
  ToolboxSteganographyPreparedLocator? readLocator;
  ToolboxSteganographyPreparedReveal? revealed;
  try {
    harness.expectNormalizedInputProbe(inputProbe, 'wav-a-law');
    final estimate = await service.estimatePreparedCarrierCapacity(
      SteganographyCarrierCapacityRequest<Uint8List>(
        source: carrier,
        probe: inputProbe,
        layout: SteganographyCarrierPayloadLayout.single(
          primaryBytes: payload.byteLength,
        ),
      ),
    );
    expect(estimate.fits, isTrue);
    expect(estimate.quality.requiresReencode, isTrue);
    final canonicalBytes = 44 + (120000 * 2 * 2);
    expect(
      estimate.resources.peakMemoryBytes,
      greaterThanOrEqualTo(carrier.length + (canonicalBytes * 2)),
    );
    writeLocator = harness.prepareWriteLocator(_passphrase);
    final embedded = await service.embedPreparedWithCarrierBackend(
      SteganographyCarrierEmbedRequest<Uint8List>.single(
        source: carrier,
        probe: inputProbe,
        payload: payload,
        locator: writeLocator,
        protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
        allowCarrierOverwrite: true,
      ),
    );
    expect(embedded.report.sourceBytes, carrier.length);
    expect(embedded.report.outputProfile.normalizesInput, isTrue);
    harness.expectCanonicalOutput(
      embedded.output,
      channels: 2,
      sampleRate: 44100,
      frames: 120000,
    );
    final outputProbe = await harness.probe(embedded.output);
    expect(
      SteganographyCarrierOperation.values.every(
        outputProbe.capabilities.supports,
      ),
      isTrue,
    );
    plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: embedded.output,
    );
    readLocator = harness.prepareReadLocator(plan, _passphrase);
    harness.expectOriginalReadOperationsRejected(
      carrier,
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
    expect(harness.decrypt(revealed, _passphrase), 'A-law operation payload');
  } finally {
    revealed?.wipe();
    readLocator?.wipe();
    plan?.wipe();
    writeLocator?.wipe();
    payload.wipe();
  }
}

const String _passphrase = 'g711-single-passphrase';
const String _coverPassphrase = 'g711-cover-passphrase';
const String _hiddenPassphrase = 'g711-hidden-passphrase';
