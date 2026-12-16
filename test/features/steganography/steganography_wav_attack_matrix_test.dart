import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_wav_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_input_inspector.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_pcm16_normalizer.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/steganography_float_wav_test_support.dart';
import '../../support/steganography_g711_wav_test_support.dart';
import '../../support/steganography_ima_adpcm_wav_test_support.dart';
import '../../support/steganography_ms_adpcm_wav_test_support.dart';
import '../../support/steganography_wav_container_test_support.dart';

void main() {
  _testTruncatedAdpcmBlocks();
  _testMicrosoftPredictorBoundary();
  _testChunkFanOutBoundary();
  _testExpansionBombBoundaries();
  _testMultichannelBoundaries();
}

void _testTruncatedAdpcmBlocks() {
  test('truncated ordinary and extensible ADPCM blocks fail closed', () {
    final sources = <Uint8List>[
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
      _expectInspectError(
        _declareLastDataByteAsPadding(source),
        ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  });
}

void _testMicrosoftPredictorBoundary() {
  test('extensible Microsoft ADPCM scans predictor bounds in every block', () {
    final fixture = steganographyTestMakeMsAdpcmWav(
      sampleFrames: 500,
      extensible: true,
    );
    final descriptor = _inspector.inspect(fixture.bytes);
    final predictorOffset =
        descriptor.dataOffset +
        ((fixture.blockCount - 1) * fixture.blockAlign) +
        1;
    final highestStandardPredictor = Uint8List.fromList(fixture.bytes)
      ..[predictorOffset] = 6;
    final unknownPredictor = Uint8List.fromList(fixture.bytes)
      ..[predictorOffset] = 7;

    expect(_inspector.inspect(highestStandardPredictor).coefficientCount, 7);
    expect(
      _normalizer.normalize(highestStandardPredictor).output.channels,
      fixture.channels,
    );
    _expectInspectError(
      unknownPredictor,
      ToolboxSteganographyErrorCode.invalidFormat,
    );
  });
}

void _testChunkFanOutBoundary() {
  test('chunk scanning admits the global limit and rejects one more', () {
    const mandatoryChunks = 2;
    final atLimit = _pcmWithUnknownChunks(
      SteganographyLimits.maxWavChunkScanCount - mandatoryChunks,
    );
    final overLimit = _pcmWithUnknownChunks(
      SteganographyLimits.maxWavChunkScanCount - mandatoryChunks + 1,
    );

    expect(
      _inspector.inspect(atLimit).chunkCount,
      SteganographyLimits.maxWavChunkScanCount,
    );
    _expectInspectError(overLimit, ToolboxSteganographyErrorCode.resourceLimit);
  });
}

void _testExpansionBombBoundaries() {
  test(
    'every converted codec enforces exact decoded and output budgets',
    () async {
      final sources = <Uint8List>[
        steganographyTestMakeFloatWav(bitsPerSample: 64, sampleFrames: 9),
        steganographyTestMakeG711Wav(
          codec: SteganographyTestG711Codec.muLaw,
          sampleFrames: 9,
          extensible: true,
        ),
        steganographyTestMakeImaAdpcmWav(sampleFrames: 9).bytes,
        steganographyTestMakeMsAdpcmWav(
          sampleFrames: 9,
          extensible: true,
        ).bytes,
      ];

      for (final source in sources) {
        final descriptor = _inspector.inspect(source);
        final decodedBytes = descriptor.decodedPcm16Bytes;
        final exactOutputBytes =
            SteganographyWavPcm16Normalizer.pcm16HeaderBytes + decodedBytes;

        expect(
          _inspector.inspect(source, maxDecodedBytes: decodedBytes),
          isA<SteganographyWavInputDescriptor>(),
        );
        _expectInspectError(
          source,
          ToolboxSteganographyErrorCode.resourceLimit,
          maxDecodedBytes: decodedBytes - 1,
        );
        expect(
          await _probe(source, exactOutputBytes),
          isA<SteganographyCarrierProbeMatch>(),
        );
        final rejected = await _probe(source, exactOutputBytes - 1);
        expect(rejected, isA<SteganographyCarrierProbeRejection>());
        expect(
          (rejected as SteganographyCarrierProbeRejection).reason,
          SteganographyCarrierUnavailableReason.resourceLimit,
        );
      }
    },
  );
}

void _testMultichannelBoundaries() {
  test('32-channel codecs decode while Microsoft ADPCM rejects 3 channels', () {
    final pcm = steganographyTestMakePcmWav(
      bitsPerSample: 16,
      channels: 32,
      sampleFrames: 2,
      extensible: true,
    );
    final converted = <Uint8List>[
      steganographyTestMakeFloatWav(
        bitsPerSample: 32,
        channels: 32,
        sampleFrames: 2,
        extensible: true,
      ),
      steganographyTestMakeG711Wav(
        codec: SteganographyTestG711Codec.aLaw,
        channels: 32,
        sampleFrames: 2,
        extensible: true,
      ),
      steganographyTestMakeImaAdpcmWav(
        channels: 32,
        blockAlign: 256,
        sampleFrames: 9,
        extensible: true,
      ).bytes,
    ];

    expect(_inspector.inspect(pcm).channels, 32);
    for (final source in converted) {
      final result = _normalizer.normalize(source);
      expect(result.source.channels, 32);
      expect(result.output.channels, 32);
      expect(
        result.bytes.length,
        SteganographyWavPcm16Normalizer.pcm16HeaderBytes +
            result.source.decodedPcm16Bytes,
      );
    }
    _expectInspectError(
      _threeChannelMicrosoftAdpcm(),
      ToolboxSteganographyErrorCode.invalidFormat,
    );
  });
}

Uint8List _declareLastDataByteAsPadding(Uint8List source) {
  final descriptor = _inspector.inspect(source);
  if (descriptor.dataLength <= 1 || descriptor.dataLength.isOdd) {
    throw StateError('ADPCM attack fixture requires an even data payload.');
  }
  final output = Uint8List.fromList(source);
  ByteData.sublistView(output).setUint32(
    descriptor.dataOffset - 4,
    descriptor.dataLength - 1,
    Endian.little,
  );
  return output;
}

Uint8List _pcmWithUnknownChunks(int unknownChunks) {
  return steganographyTestBuildRiffWav(
    formatPayload: steganographyTestWavFormatPayload(
      formatTag: 0x0001,
      channels: 1,
      sampleRate: 8000,
      blockAlign: 1,
      bitsPerSample: 8,
      extension: Uint8List(0),
    ),
    sampleData: Uint8List.fromList(<int>[128]),
    additionalUnknownChunks: unknownChunks,
  );
}

Uint8List _threeChannelMicrosoftAdpcm() {
  const channels = 3;
  const blockAlign = 24;
  const samplesPerBlock = 4;
  const sampleRate = 48000;
  final extension =
      ByteData(4 + (steganographyTestStandardMsCoefficients.length * 4))
        ..setUint16(0, samplesPerBlock, Endian.little)
        ..setUint16(
          2,
          steganographyTestStandardMsCoefficients.length,
          Endian.little,
        );
  for (
    var index = 0;
    index < steganographyTestStandardMsCoefficients.length;
    index += 1
  ) {
    final pair = steganographyTestStandardMsCoefficients[index];
    extension
      ..setInt16(4 + (index * 4), pair.$1, Endian.little)
      ..setInt16(6 + (index * 4), pair.$2, Endian.little);
  }
  return steganographyTestBuildRiffWav(
    formatPayload: steganographyTestWavFormatPayload(
      formatTag: 0x0002,
      channels: channels,
      sampleRate: sampleRate,
      blockAlign: blockAlign,
      bitsPerSample: 4,
      extension: extension.buffer.asUint8List(),
      byteRate: (sampleRate * blockAlign) ~/ samplesPerBlock,
    ),
    sampleData: Uint8List(blockAlign),
    factFrames: samplesPerBlock,
  );
}

Future<SteganographyCarrierProbeResult> _probe(
  Uint8List source,
  int maxExpandedBytes,
) {
  return const SteganographyPcmWavCarrierProbe().probe(
    SteganographyCarrierProbeRequest<Uint8List>(
      source: source,
      budget: SteganographyCarrierProbeBudget(
        maxBytesToInspect: source.length,
        maxStructureEntries: SteganographyLimits.maxWavChunkScanCount,
        maxExpandedBytes: maxExpandedBytes,
      ),
    ),
  );
}

void _expectInspectError(
  Uint8List source,
  ToolboxSteganographyErrorCode code, {
  int maxDecodedBytes = SteganographyLimits.maxTailCarrierBytes,
}) {
  expect(
    () => _inspector.inspect(source, maxDecodedBytes: maxDecodedBytes),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        code,
      ),
    ),
  );
}

const SteganographyWavInputInspector _inspector =
    SteganographyWavInputInspector();
final SteganographyWavPcm16Normalizer _normalizer =
    SteganographyWavPcm16Normalizer();
