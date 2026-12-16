import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_wav_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_input_inspector.dart';

import '../toolbox_steganography_service/support.dart';
import '../toolbox_steganography_test_dependencies.dart';

final class SteganographyNormalizedWavTestHarness {
  SteganographyNormalizedWavTestHarness()
    : service = ToolboxSteganographyService(
        cryptoService: SteganographyTestFastLocatorToolboxCryptoService(),
      );

  final ToolboxSteganographyService service;

  Future<SteganographyCarrierProbeMatch> probe(Uint8List source) async {
    final result = await ToolboxSteganographyService.probeCarrierCapabilities(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: source,
      extensionHint: 'wav',
    );
    return (result as SteganographyCarrierRoutingMatch).match;
  }

  ToolboxSteganographyPreparedPayload preparePayload(
    String text,
    String passphrase,
  ) {
    return service.prepareTextPayload(
      text: text,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: createAutoDisposedNativeTestCredential(passphrase),
    );
  }

  ToolboxSteganographyPreparedLocator prepareWriteLocator(String passphrase) {
    return service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      credential: createAutoDisposedNativeTestCredential(passphrase),
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    );
  }

  ToolboxSteganographyPreparedLocator prepareReadLocator(
    ToolboxSteganographyLocatorReadPlan plan,
    String passphrase,
  ) {
    return service.deriveRevealLocator(
      plan: plan,
      credential: createAutoDisposedNativeTestCredential(passphrase),
      hiddenLayer: false,
    );
  }

  Future<ToolboxSteganographyPreparedReveal> extract(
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

  String decrypt(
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

  String revealText(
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

  void expectCanonicalOutput(
    Uint8List output, {
    required int channels,
    required int sampleRate,
    required int frames,
  }) {
    final descriptor = const SteganographyWavInputInspector().inspect(output);
    expect(descriptor.codecId, SteganographyWavCodecId.pcm);
    expect(descriptor.bitsPerSample, 16);
    expect(descriptor.channels, channels);
    expect(descriptor.sampleRate, sampleRate);
    expect(descriptor.decodedFrames, frames);
    expect(descriptor.dataOffset, 44);
    expect(descriptor.chunkCount, 2);
    expect(output.length, 44 + (frames * channels * 2));
  }

  void expectNormalizedInputProbe(
    SteganographyCarrierProbeMatch probe,
    String codec,
  ) {
    expect(probe.metadata.audioCodec!.value, codec);
    expect(probe.capabilities.outputProfile!.normalizesInput, isTrue);
    expect(probe.capabilities.outputProfile!.lossy, isTrue);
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

  void expectOriginalReadOperationsRejected(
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
}
