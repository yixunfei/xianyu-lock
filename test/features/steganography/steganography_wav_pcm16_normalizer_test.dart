import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_wav_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_pcm16_normalizer.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_write_input.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_wav_g711_normalizer.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_wav_ima_adpcm_normalizer.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_wav_ms_adpcm_normalizer.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_wav_normalizer.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/steganography_float_wav_test_support.dart';
import '../../support/steganography_g711_wav_test_support.dart';
import '../../support/steganography_ima_adpcm_wav_test_support.dart';
import '../../support/steganography_ms_adpcm_wav_test_support.dart';
import '../../support/steganography_wav_container_test_support.dart';

void main() {
  _testFloat32PolicyAndCanonicalOutput();
  _testFloat64AndExtensibleInputs();
  _testG711Inputs();
  _testImaAdpcmInputs();
  _testMicrosoftAdpcmInputs();
  _testExtensibleCompressedEquivalence();
  _testChunkedNativeConversion();
  _testBudgetsAndRegistrationFailures();
  _testWriteInputOwnership();
  _testNativeRangeValidation();
}

void _testExtensibleCompressedEquivalence() {
  test('extensible compressed formats decode identically to WAVEFORMATEX', () {
    final pairs = <(Uint8List, Uint8List)>[
      (
        steganographyTestMakeG711Wav(
          codec: SteganographyTestG711Codec.aLaw,
          sampleFrames: 64,
        ),
        steganographyTestMakeG711Wav(
          codec: SteganographyTestG711Codec.aLaw,
          sampleFrames: 64,
          extensible: true,
        ),
      ),
      (
        steganographyTestMakeImaAdpcmWav(sampleFrames: 500).bytes,
        steganographyTestMakeImaAdpcmWav(
          sampleFrames: 500,
          extensible: true,
        ).bytes,
      ),
      (
        steganographyTestMakeMsAdpcmWav(sampleFrames: 500).bytes,
        steganographyTestMakeMsAdpcmWav(
          sampleFrames: 500,
          extensible: true,
        ).bytes,
      ),
    ];

    for (final pair in pairs) {
      final waveFormatEx = _normalizer.normalize(pair.$1);
      final extensible = _normalizer.normalize(pair.$2);

      expect(extensible.source.extensible, isTrue);
      expect(extensible.source.channelMask, 0);
      expect(extensible.bytes, waveFormatEx.bytes);
    }
  });
}

void _testFloat32PolicyAndCanonicalOutput() {
  group('IEEE float32 WAV normalization', () {
    test('maps clipping and non-finite values to canonical PCM16', () {
      final source = steganographyTestMakeFloatWavFromValues(
        bitsPerSample: 32,
        channels: 1,
        values: <double>[
          -2,
          -1,
          -0.5,
          -0.0,
          0,
          0.5,
          1,
          2,
          double.nan,
          double.infinity,
          double.negativeInfinity,
        ],
        includeMetadata: true,
      );

      final result = _normalizer.normalize(source);

      expect(result.source.codecId, SteganographyWavCodecId.ieeeFloat);
      expect(result.output.codecId, SteganographyWavCodecId.pcm);
      expect(result.output.bitsPerSample, 16);
      expect(result.output.dataOffset, 44);
      expect(result.output.chunkCount, 2);
      expect(result.bytes.length, 44 + (11 * 2));
      expect(_readAllPcm16(result.bytes), <int>[
        -32768,
        -32768,
        -16384,
        0,
        0,
        16384,
        32767,
        32767,
        0,
        32767,
        -32768,
      ]);
      expect(result.decodeReport.convertedSamples, 11);
      expect(result.decodeReport.nonFiniteSamples, 3);
      expect(result.decodeReport.clippedSamples, 4);
    });

    test('reports native capability through the registered decoder', () {
      expect(CryptoNativeWavNormalizer.isSupported, isTrue);
      expect(
        _normalizer.canNormalize(SteganographyWavCodecId.ieeeFloat),
        isTrue,
      );
      expect(_normalizer.supportedCodecIds, <SteganographyWavCodecId>{
        SteganographyWavCodecId.ieeeFloat,
        SteganographyWavCodecId.aLaw,
        SteganographyWavCodecId.muLaw,
        SteganographyWavCodecId.imaAdpcm,
        SteganographyWavCodecId.microsoftAdpcm,
      });
    });
  });
}

void _testMicrosoftAdpcmInputs() {
  group('Microsoft ADPCM WAV normalization', () {
    test('decodes stereo nibbles and truncates only by fact frames', () {
      expect(CryptoNativeWavMsAdpcmNormalizer.isSupported, isTrue);
      final blocks = <Uint8List>[
        steganographyTestMsAdpcmBlock(
          predictors: <int>[0, 0],
          deltas: <int>[16, 16],
          sample1: <int>[1000, -1000],
          sample2: <int>[900, -900],
          payload: Uint8List.fromList(<int>[0x1f, 0x28]),
        ),
        steganographyTestMsAdpcmBlock(
          predictors: <int>[0, 0],
          deltas: <int>[16, 16],
          sample1: <int>[2000, -2000],
          sample2: <int>[1900, -1900],
          payload: Uint8List.fromList(<int>[0x10, 0x10]),
        ),
      ];
      final source = steganographyTestMakeMsAdpcmWavFromBlocks(
        blocks: blocks,
        channels: 2,
        sampleRate: 22050,
        factFrames: 5,
        includeMetadata: true,
      );

      final result = _normalizer.normalize(source.bytes);

      expect(result.source.codecId, SteganographyWavCodecId.microsoftAdpcm);
      expect(result.source.samplesPerBlock, 4);
      expect(result.source.coefficientCount, 7);
      expect(result.output.decodedFrames, 5);
      expect(result.output.chunkCount, 2);
      expect(result.decodeReport.convertedSamples, 10);
      expect(_readAllPcm16(result.bytes), <int>[
        900,
        -900,
        1000,
        -1000,
        1016,
        -1016,
        1048,
        -1144,
        1900,
        -1900,
      ]);
    });

    test('crosses the 512-KiB block bridge without frame drift', () {
      const channels = 2;
      const blockAlign = 256;
      final samplesPerBlock = steganographyTestMsAdpcmSamplesPerBlock(
        channels: channels,
        blockAlign: blockAlign,
      );
      const blockCount = 2050;
      final source = steganographyTestMakeMsAdpcmWav(
        channels: channels,
        blockAlign: blockAlign,
        sampleFrames: blockCount * samplesPerBlock,
      );

      final result = _normalizer.normalize(source.bytes);

      expect(
        result.bytes.length,
        44 + (blockCount * samplesPerBlock * channels * 2),
      );
      for (final block in <int>[0, 2047, 2048, 2049]) {
        final firstSample = block * samplesPerBlock * channels;
        expect(
          _readPcm16(result.bytes, firstSample),
          steganographyTestMsAdpcmInitialSample(block, 0),
        );
        expect(
          _readPcm16(result.bytes, firstSample + 1),
          steganographyTestMsAdpcmInitialSample(block, 1),
        );
      }
    });
  });
}

void _testImaAdpcmInputs() {
  group('IMA ADPCM WAV normalization', () {
    test('decodes stereo channel groups and truncates only by fact frames', () {
      expect(CryptoNativeWavImaAdpcmNormalizer.isSupported, isTrue);
      final left = Uint8List.fromList(<int>[0x10, 0x32, 0x54, 0x76]);
      final right = Uint8List.fromList(<int>[0x98, 0xba, 0xdc, 0xfe]);
      final blocks = <Uint8List>[
        steganographyTestImaAdpcmBlock(
          predictors: <int>[1000, -1000],
          stepIndexes: <int>[0, 0],
          channelData: <Uint8List>[left, right],
        ),
        steganographyTestImaAdpcmBlock(
          predictors: <int>[2000, -2000],
          stepIndexes: <int>[0, 0],
          channelData: <Uint8List>[left, right],
        ),
      ];
      final source = steganographyTestMakeImaAdpcmWavFromBlocks(
        blocks: blocks,
        channels: 2,
        sampleRate: 22050,
        factFrames: 12,
        includeMetadata: true,
      );

      final result = _normalizer.normalize(source.bytes);

      expect(result.source.codecId, SteganographyWavCodecId.imaAdpcm);
      expect(result.source.samplesPerBlock, 9);
      expect(result.output.decodedFrames, 12);
      expect(result.output.chunkCount, 2);
      expect(result.decodeReport.convertedSamples, 24);
      expect(_readAllPcm16(result.bytes), <int>[
        1000,
        -1000,
        1000,
        -1000,
        1001,
        -1001,
        1004,
        -1004,
        1008,
        -1008,
        1015,
        -1015,
        1027,
        -1027,
        1047,
        -1047,
        1088,
        -1088,
        2000,
        -2000,
        2000,
        -2000,
        2001,
        -2001,
      ]);
    });

    test('crosses the 512-KiB block bridge boundary without frame drift', () {
      const channels = 2;
      const blockAlign = 256;
      final samplesPerBlock = steganographyTestImaSamplesPerBlock(
        channels: channels,
        blockAlign: blockAlign,
      );
      const blockCount = 2050;
      final source = steganographyTestMakeImaAdpcmWav(
        channels: channels,
        blockAlign: blockAlign,
        sampleFrames: blockCount * samplesPerBlock,
      );

      final result = _normalizer.normalize(source.bytes);

      expect(
        result.bytes.length,
        44 + (blockCount * samplesPerBlock * channels * 2),
      );
      for (final block in <int>[0, 2047, 2048, 2049]) {
        final firstSample = block * samplesPerBlock * channels;
        expect(
          _readPcm16(result.bytes, firstSample),
          steganographyTestImaPredictor(block, 0),
        );
        expect(
          _readPcm16(result.bytes, firstSample + 1),
          steganographyTestImaPredictor(block, 1),
        );
      }
    });
  });
}

void _testG711Inputs() {
  group('G.711 WAV normalization', () {
    test('maps A-law and mu-law standard boundary vectors', () {
      expect(CryptoNativeWavG711Normalizer.isSupported, isTrue);
      final aLaw = _normalizer.normalize(
        _fixedWav(
          formatTag: 0x0006,
          bitsPerSample: 8,
          sampleData: Uint8List.fromList(<int>[
            0xd5,
            0x55,
            0xd4,
            0x54,
            0xaa,
            0x2a,
          ]),
          factFrames: 6,
        ),
      );
      final muLaw = _normalizer.normalize(
        _fixedWav(
          formatTag: 0x0007,
          bitsPerSample: 8,
          sampleData: Uint8List.fromList(<int>[
            0xff,
            0x7f,
            0xfe,
            0x7e,
            0x80,
            0x00,
          ]),
          factFrames: 6,
        ),
      );

      expect(_readAllPcm16(aLaw.bytes), <int>[8, -8, 24, -24, 32256, -32256]);
      expect(_readAllPcm16(muLaw.bytes), <int>[0, 0, 8, -8, 32124, -32124]);
      expect(aLaw.output.chunkCount, 2);
      expect(muLaw.output.chunkCount, 2);
      expect(aLaw.decodeReport.convertedSamples, 6);
      expect(muLaw.decodeReport.convertedSamples, 6);
      expect(aLaw.decodeReport.nonFiniteSamples, 0);
      expect(muLaw.decodeReport.clippedSamples, 0);
    });

    test('crosses the 512-KiB G.711 bridge boundary without sample drift', () {
      const sampleCount = 600000;
      final encoded = Uint8List.fromList(<int>[
        for (var index = 0; index < sampleCount; index += 1)
          index.isEven ? 0xaa : 0x2a,
      ]);
      final result = _normalizer.normalize(
        _fixedWav(
          formatTag: 0x0006,
          bitsPerSample: 8,
          sampleData: encoded,
          factFrames: sampleCount,
        ),
      );

      expect(result.bytes.length, 44 + (sampleCount * 2));
      for (final index in <int>[0, 1, 524287, 524288, 524289, 599999]) {
        expect(_readPcm16(result.bytes, index), index.isEven ? 32256 : -32256);
      }
    });
  });
}

void _testFloat64AndExtensibleInputs() {
  group('IEEE float64 and extensible WAV normalization', () {
    test('rounds float64 samples deterministically', () {
      final result = _normalizer.normalize(
        steganographyTestMakeFloatWavFromValues(
          bitsPerSample: 64,
          channels: 1,
          values: <double>[-0.25, 0.25, 1 / 32768, -1 / 32768],
        ),
      );

      expect(_readAllPcm16(result.bytes), <int>[-8192, 8192, 1, -1]);
      expect(result.decodeReport.nonFiniteSamples, 0);
      expect(result.decodeReport.clippedSamples, 0);
    });

    test('preserves extensible source channels, rate, and frame order', () {
      final result = _normalizer.normalize(
        steganographyTestMakeFloatWavFromValues(
          bitsPerSample: 32,
          channels: 2,
          sampleRate: 48000,
          values: <double>[-0.5, 0.5, -1, 1],
          extensible: true,
        ),
      );

      expect(result.source.extensible, isTrue);
      expect(result.output.extensible, isFalse);
      expect(result.output.channels, 2);
      expect(result.output.sampleRate, 48000);
      expect(result.output.decodedFrames, 2);
      expect(_readAllPcm16(result.bytes), <int>[-16384, 16384, -32768, 32767]);
    });
  });
}

void _testChunkedNativeConversion() {
  group('chunked native WAV conversion', () {
    test('crosses the one-MiB bridge boundary without sample drift', () {
      const sampleCount = 300000;
      final data = ByteData(sampleCount * 4);
      for (var index = 0; index < sampleCount; index += 1) {
        data.setFloat32(index * 4, ((index % 5) - 2) / 2, Endian.little);
      }
      final source = steganographyTestMakeFloatWavFromData(
        bitsPerSample: 32,
        channels: 1,
        sampleRate: 44100,
        sampleData: data.buffer.asUint8List(),
      );

      final result = _normalizer.normalize(source);

      expect(result.decodeReport.convertedSamples, sampleCount);
      expect(result.bytes.length, 44 + (sampleCount * 2));
      for (final index in <int>[0, 1, 262143, 262144, 262145, 299999]) {
        expect(
          _readPcm16(result.bytes, index),
          _expectedPatternSample(index),
          reason: 'sample $index',
        );
      }
    });
  });
}

void _testBudgetsAndRegistrationFailures() {
  group('WAV normalizer admission boundaries', () {
    test('counts the canonical header in the output budget', () {
      final source = steganographyTestMakeFloatWavFromValues(
        bitsPerSample: 32,
        channels: 1,
        values: <double>[0, 0.25, -0.25, 1],
      );

      expect(
        _normalizer.normalize(source, maxOutputBytes: 52).bytes.length,
        52,
      );
      expect(
        () => _normalizer.normalize(source, maxOutputBytes: 51),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.resourceLimit,
          ),
        ),
      );
    });

    test('rejects unregistered codecs and duplicate decoder identities', () {
      final aLaw = _fixedWav(
        formatTag: 0x0006,
        bitsPerSample: 8,
        sampleData: Uint8List.fromList(<int>[0, 1, 2, 3]),
        factFrames: 4,
      );
      final floatOnly = SteganographyWavPcm16Normalizer(
        decoders: const <SteganographyWavPcm16SampleDecoder>[
          SteganographyIeeeFloatWavDecoder(),
        ],
      );

      expect(
        () => floatOnly.normalize(aLaw),
        throwsA(
          isA<ToolboxSteganographyException>().having(
            (error) => error.code,
            'code',
            ToolboxSteganographyErrorCode.invalidFormat,
          ),
        ),
      );
      expect(
        () => SteganographyWavPcm16Normalizer(
          decoders: const <SteganographyWavPcm16SampleDecoder>[
            SteganographyIeeeFloatWavDecoder(),
            SteganographyIeeeFloatWavDecoder(),
          ],
        ),
        throwsArgumentError,
      );
    });
  });
}

void _testNativeRangeValidation() {
  group('native WAV bridge validation', () {
    test('rejects invalid source and output ranges before FFI', () {
      final source = Uint8List(8);
      final output = Uint8List(4);

      expect(
        () => CryptoNativeWavNormalizer.convertFloatToPcm16(
          source: source,
          sourceOffset: 0,
          sourceLength: 7,
          bitsPerSample: 32,
          output: output,
          outputOffset: 0,
        ),
        throwsRangeError,
      );
      expect(
        () => CryptoNativeWavNormalizer.convertFloatToPcm16(
          source: source,
          sourceOffset: 0,
          sourceLength: 8,
          bitsPerSample: 32,
          output: Uint8List(3),
          outputOffset: 0,
        ),
        throwsRangeError,
      );
      expect(
        () => CryptoNativeWavNormalizer.convertFloatToPcm16(
          source: source,
          sourceOffset: 0,
          sourceLength: 8,
          bitsPerSample: 16,
          output: output,
          outputOffset: 0,
        ),
        throwsArgumentError,
      );
      expect(
        () => CryptoNativeWavG711Normalizer.convertToPcm16(
          source: source,
          sourceOffset: 0,
          sourceLength: 5,
          codec: CryptoNativeWavG711Codec.aLaw,
          output: output,
          outputOffset: 0,
        ),
        throwsRangeError,
      );
      expect(
        () => CryptoNativeWavImaAdpcmNormalizer.convertToPcm16(
          source: Uint8List(16),
          sourceOffset: 0,
          sourceLength: 16,
          channels: 2,
          blockAlign: 16,
          samplesPerBlock: 9,
          decodedFrames: 10,
          output: Uint8List(36),
          outputOffset: 0,
        ),
        throwsRangeError,
      );
      expect(
        () => CryptoNativeWavMsAdpcmNormalizer.convertToPcm16(
          source: Uint8List(16),
          sourceOffset: 0,
          sourceLength: 16,
          channels: 3,
          blockAlign: 16,
          samplesPerBlock: 4,
          decodedFrames: 4,
          coefficients: <int>[256, 0],
          output: Uint8List(24),
          outputOffset: 0,
        ),
        throwsRangeError,
      );
    });
  });
}

void _testWriteInputOwnership() {
  group('WAV write input ownership', () {
    test('wipes owned normalized bytes without wiping borrowed PCM input', () {
      final adapter = SteganographyWavWriteInputAdapter();
      final floatSource = steganographyTestMakeFloatWavFromValues(
        bitsPerSample: 32,
        channels: 1,
        values: <double>[0.75, -0.5, 0.25, -1],
      );
      final normalized = adapter.prepare(floatSource);
      final ownedBytes = normalized.bytes;

      expect(normalized.normalized, isTrue);
      expect(ownedBytes.any((byte) => byte != 0), isTrue);
      normalized.dispose();
      normalized.dispose();
      expect(ownedBytes.every((byte) => byte == 0), isTrue);

      final pcmSource = _fixedWav(
        formatTag: 0x0001,
        bitsPerSample: 16,
        sampleData: Uint8List.fromList(<int>[1, 2, 3, 4]),
      );
      final snapshot = Uint8List.fromList(pcmSource);
      final borrowed = adapter.prepare(pcmSource);

      expect(borrowed.normalized, isFalse);
      expect(identical(borrowed.bytes, pcmSource), isTrue);
      borrowed.dispose();
      expect(pcmSource, snapshot);
    });
  });
}

Uint8List _fixedWav({
  required int formatTag,
  required int bitsPerSample,
  required Uint8List sampleData,
  int? factFrames,
}) {
  const channels = 1;
  const sampleRate = 8000;
  final blockAlign = bitsPerSample ~/ 8;
  return steganographyTestBuildRiffWav(
    formatPayload: steganographyTestWavFormatPayload(
      formatTag: formatTag,
      channels: channels,
      sampleRate: sampleRate,
      blockAlign: blockAlign,
      bitsPerSample: bitsPerSample,
      extension: Uint8List(0),
    ),
    sampleData: sampleData,
    factFrames: factFrames,
  );
}

List<int> _readAllPcm16(Uint8List wav) {
  return <int>[
    for (var index = 0; index < (wav.length - 44) ~/ 2; index += 1)
      _readPcm16(wav, index),
  ];
}

int _readPcm16(Uint8List wav, int sampleIndex) {
  return ByteData.sublistView(wav)
      .getInt16(44 + (sampleIndex * 2), Endian.little);
}

int _expectedPatternSample(int index) {
  return switch (index % 5) {
    0 => -32768,
    1 => -16384,
    2 => 0,
    3 => 16384,
    _ => 32767,
  };
}

final SteganographyWavPcm16Normalizer _normalizer =
    SteganographyWavPcm16Normalizer();
