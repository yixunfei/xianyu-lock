import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/steganography_float_wav_test_support.dart';
import '../../support/steganography_g711_wav_test_support.dart';
import '../../support/steganography_ima_adpcm_wav_test_support.dart';
import '../../support/steganography_ms_adpcm_wav_test_support.dart';
import '../../support/steganography_wav_container_test_support.dart';

void main() {
  final service = ToolboxSteganographyService();

  test('PCM capacity facts preserve admitted layout and byte size', () {
    for (final extensible in <bool>[false, true]) {
      for (final bits in <int>[8, 16, 24, 32]) {
        final source = steganographyTestMakePcmWav(
          bitsPerSample: bits,
          sampleFrames: 6000,
          extensible: extensible,
          includeMetadata: true,
        );
        final facts = _capacityFacts(service, source);

        expect(facts.sourceCodecId, 'wav-pcm');
        expect(facts.outputCodecId, 'wav-pcm');
        expect(facts.sourceBitsPerSample, bits);
        expect(facts.outputBitsPerSample, bits);
        expect(facts.sourceBytes, source.length);
        expect(facts.estimatedOutputBytes, source.length);
        expect(facts.sourceExtensible, extensible);
        expect(facts.normalizesInput, isFalse);
        expect(facts.lossy, isFalse);
      }
    }
  });

  test('converted WAV capacity facts expose exact canonical PCM16 output', () {
    for (final variant in _convertedVariants()) {
      final facts = _capacityFacts(service, variant.bytes);

      expect(facts.sourceCodecId, variant.codecId, reason: variant.name);
      expect(facts.outputCodecId, 'wav-pcm', reason: variant.name);
      expect(
        facts.sourceBitsPerSample,
        variant.sourceBits,
        reason: variant.name,
      );
      expect(facts.outputBitsPerSample, 16, reason: variant.name);
      expect(facts.sourceBytes, variant.bytes.length, reason: variant.name);
      expect(
        facts.estimatedOutputBytes,
        44 + (variant.frames * variant.channels * 2),
        reason: variant.name,
      );
      expect(facts.channelCount, variant.channels, reason: variant.name);
      expect(facts.sampleRate, variant.sampleRate, reason: variant.name);
      expect(facts.sourceExtensible, variant.extensible, reason: variant.name);
      expect(facts.normalizesInput, isTrue, reason: variant.name);
      expect(facts.lossy, isTrue, reason: variant.name);
    }
  });

  test('dual-layer WAV capacity carries the same output contract', () {
    final source = steganographyTestMakeG711Wav(
      codec: SteganographyTestG711Codec.muLaw,
      sampleFrames: 12000,
      extensible: true,
    );
    final check = service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: source,
      textUtf8Bytes: 6,
      coverTextUtf8Bytes: 5,
      dualLayerEnabled: true,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    );

    expect(check.dualLayer, isTrue);
    expect(check.wavOutputFacts, isNotNull);
    expect(check.wavOutputFacts!.sourceCodecId, 'wav-mu-law');
    expect(check.wavOutputFacts!.estimatedOutputBytes, 44 + (12000 * 2 * 2));
  });

  test('WAV output facts reject inconsistent normalization claims', () {
    expect(
      () => ToolboxSteganographyWavOutputFacts(
        sourceCodecId: 'wav-a-law',
        outputCodecId: 'wav-pcm',
        sourceBytes: 1024,
        estimatedOutputBytes: 2048,
        sourceBitsPerSample: 8,
        outputBitsPerSample: 24,
        channelCount: 2,
        sampleRate: 48000,
        sourceExtensible: false,
        normalizesInput: true,
        lossy: true,
      ),
      throwsArgumentError,
    );
  });
}

ToolboxSteganographyWavOutputFacts _capacityFacts(
  ToolboxSteganographyService service,
  Uint8List source,
) {
  final check = service.checkTextWriteCapacityFromUtf8Lengths(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    carrierBytes: source,
    textUtf8Bytes: 17,
    dualLayerEnabled: false,
    encryption: ToolboxCryptoAlgorithm.aesGcm,
  );
  expect(check.wavOutputFacts, isNotNull);
  return check.wavOutputFacts!;
}

List<
  ({
    String name,
    Uint8List bytes,
    String codecId,
    int sourceBits,
    int channels,
    int sampleRate,
    int frames,
    bool extensible,
  })
>
_convertedVariants() {
  const frames = 6000;
  const channels = 2;
  const sampleRate = 48000;
  return <
    ({
      String name,
      Uint8List bytes,
      String codecId,
      int sourceBits,
      int channels,
      int sampleRate,
      int frames,
      bool extensible,
    })
  >[
    for (final extensible in <bool>[false, true]) ...<
      ({
        String name,
        Uint8List bytes,
        String codecId,
        int sourceBits,
        int channels,
        int sampleRate,
        int frames,
        bool extensible,
      })
    >[
      (
        name: 'float32-$extensible',
        bytes: steganographyTestMakeFloatWav(
          bitsPerSample: 32,
          sampleFrames: frames,
          extensible: extensible,
        ),
        codecId: 'wav-ieee-float',
        sourceBits: 32,
        channels: channels,
        sampleRate: sampleRate,
        frames: frames,
        extensible: extensible,
      ),
      (
        name: 'a-law-$extensible',
        bytes: steganographyTestMakeG711Wav(
          codec: SteganographyTestG711Codec.aLaw,
          sampleFrames: frames,
          extensible: extensible,
        ),
        codecId: 'wav-a-law',
        sourceBits: 8,
        channels: channels,
        sampleRate: sampleRate,
        frames: frames,
        extensible: extensible,
      ),
      (
        name: 'ima-$extensible',
        bytes: steganographyTestMakeImaAdpcmWav(
          sampleFrames: frames,
          extensible: extensible,
        ).bytes,
        codecId: 'wav-ima-adpcm',
        sourceBits: 4,
        channels: channels,
        sampleRate: sampleRate,
        frames: frames,
        extensible: extensible,
      ),
      (
        name: 'ms-$extensible',
        bytes: steganographyTestMakeMsAdpcmWav(
          sampleFrames: frames,
          extensible: extensible,
        ).bytes,
        codecId: 'wav-ms-adpcm',
        sourceBits: 4,
        channels: channels,
        sampleRate: sampleRate,
        frames: frames,
        extensible: extensible,
      ),
    ],
  ];
}
