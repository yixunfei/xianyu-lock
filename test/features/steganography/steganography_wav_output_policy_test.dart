import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_wav_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_input_inspector.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_output_policy.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_pcm16_normalizer.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/steganography_float_wav_test_support.dart';
import '../../support/steganography_g711_wav_test_support.dart';
import '../../support/steganography_ima_adpcm_wav_test_support.dart';
import '../../support/steganography_ms_adpcm_wav_test_support.dart';
import '../../support/steganography_wav_container_test_support.dart';

void main() {
  _testPcmBitDepthPreservation();
  _testConvertedInputPolicy();
  _testCanonicalOutputPostconditions();
}

void _testPcmBitDepthPreservation() {
  test('integer PCM output policy preserves every admitted bit depth', () {
    for (final extensible in <bool>[false, true]) {
      for (final bits in <int>[8, 16, 24, 32]) {
        final descriptor = _inspect(
          steganographyTestMakePcmWav(
            bitsPerSample: bits,
            extensible: extensible,
          ),
        );
        final policy = SteganographyWavOutputPolicy.fromDescriptor(descriptor);

        expect(policy.normalizesInput, isFalse);
        expect(policy.lossy, isFalse);
        expect(policy.outputBitsPerSample, bits);
        expect(policy.encodingLabel, 'WAV/PCM$bits');
        expect(policy.carrierLabel, 'WAV/PCM $bits-bit');
      }
    }
  });
}

void _testConvertedInputPolicy() {
  test('all admitted converted codecs have one PCM16 lossy output policy', () {
    final sources = <Uint8List>[
      steganographyTestMakeFloatWav(bitsPerSample: 32, sampleFrames: 16),
      steganographyTestMakeFloatWav(
        bitsPerSample: 64,
        sampleFrames: 16,
        extensible: true,
      ),
      steganographyTestMakeG711Wav(
        codec: SteganographyTestG711Codec.aLaw,
        sampleFrames: 16,
      ),
      steganographyTestMakeG711Wav(
        codec: SteganographyTestG711Codec.muLaw,
        sampleFrames: 16,
        extensible: true,
      ),
      steganographyTestMakeImaAdpcmWav(sampleFrames: 300).bytes,
      steganographyTestMakeImaAdpcmWav(
        sampleFrames: 300,
        extensible: true,
      ).bytes,
      steganographyTestMakeMsAdpcmWav(sampleFrames: 300).bytes,
      steganographyTestMakeMsAdpcmWav(
        sampleFrames: 300,
        extensible: true,
      ).bytes,
    ];

    for (final source in sources) {
      final descriptor = _inspect(source);
      final policy = SteganographyWavOutputPolicy.fromDescriptor(descriptor);

      expect(policy.normalizesInput, isTrue);
      expect(policy.lossy, isTrue);
      expect(policy.outputBitsPerSample, 16);
      expect(
        policy.encodingLabel,
        'WAV/PCM16 from ${descriptor.codecId.value}',
      );
    }
  });
}

void _testCanonicalOutputPostconditions() {
  test('converted codec policies match only canonical PCM16 output', () {
    final sources = <Uint8List>[
      steganographyTestMakeFloatWav(
        bitsPerSample: 32,
        sampleFrames: 16,
        extensible: true,
      ),
      steganographyTestMakeG711Wav(
        codec: SteganographyTestG711Codec.aLaw,
        sampleFrames: 16,
        extensible: true,
      ),
      steganographyTestMakeImaAdpcmWav(
        sampleFrames: 300,
        extensible: true,
      ).bytes,
      steganographyTestMakeMsAdpcmWav(
        sampleFrames: 300,
        extensible: true,
      ).bytes,
    ];

    for (final source in sources) {
      final result = _normalizer.normalize(source);
      final policy = SteganographyWavOutputPolicy.fromDescriptor(result.source);

      expect(
        policy.matchesCanonicalNormalizedOutput(
          source: result.source,
          output: result.output,
        ),
        isTrue,
      );
      expect(result.output.bitsPerSample, policy.outputBitsPerSample);
      expect(result.bytes.length, 44 + result.source.decodedPcm16Bytes);
    }
  });
}

SteganographyWavInputDescriptor _inspect(Uint8List bytes) {
  return const SteganographyWavInputInspector().inspect(bytes);
}

final SteganographyWavPcm16Normalizer _normalizer =
    SteganographyWavPcm16Normalizer();
