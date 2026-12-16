import 'dart:typed_data';

import 'steganography_wav_container_test_support.dart';

final class SteganographyTestMsAdpcmWav {
  const SteganographyTestMsAdpcmWav({
    required this.bytes,
    required this.channels,
    required this.sampleRate,
    required this.blockAlign,
    required this.samplesPerBlock,
    required this.factFrames,
    required this.blockCount,
    required this.extensible,
  });

  final Uint8List bytes;
  final int channels;
  final int sampleRate;
  final int blockAlign;
  final int samplesPerBlock;
  final int factFrames;
  final int blockCount;
  final bool extensible;
}

SteganographyTestMsAdpcmWav steganographyTestMakeMsAdpcmWav({
  int channels = 2,
  int sampleRate = 48000,
  int blockAlign = 256,
  int sampleFrames = 60000,
  bool includeMetadata = false,
  bool extensible = false,
}) {
  final samplesPerBlock = steganographyTestMsAdpcmSamplesPerBlock(
    channels: channels,
    blockAlign: blockAlign,
  );
  if (sampleRate <= 0 || sampleFrames <= 0) {
    throw ArgumentError('Microsoft ADPCM WAV dimensions must be positive.');
  }
  final blockCount = (sampleFrames + samplesPerBlock - 1) ~/ samplesPerBlock;
  final blocks = <Uint8List>[
    for (var block = 0; block < blockCount; block += 1)
      _patternBlock(channels, blockAlign, block),
  ];
  return steganographyTestMakeMsAdpcmWavFromBlocks(
    blocks: blocks,
    channels: channels,
    sampleRate: sampleRate,
    factFrames: sampleFrames,
    includeMetadata: includeMetadata,
    extensible: extensible,
  );
}

SteganographyTestMsAdpcmWav steganographyTestMakeMsAdpcmWavFromBlocks({
  required List<Uint8List> blocks,
  required int channels,
  required int sampleRate,
  required int factFrames,
  List<(int, int)> coefficients = steganographyTestStandardMsCoefficients,
  bool includeMetadata = false,
  bool extensible = false,
}) {
  if (blocks.isEmpty ||
      channels <= 0 ||
      channels > 2 ||
      sampleRate <= 0 ||
      factFrames <= 0 ||
      coefficients.isEmpty ||
      coefficients.length > 32) {
    throw ArgumentError('Microsoft ADPCM WAV fixture values are invalid.');
  }
  if (extensible && !_usesStandardCoefficients(coefficients)) {
    throw ArgumentError(
      'Extensible Microsoft ADPCM uses the standard coefficient table.',
    );
  }
  final blockAlign = blocks.first.length;
  if (blocks.any((block) => block.length != blockAlign)) {
    throw ArgumentError('Microsoft ADPCM blocks must have one alignment.');
  }
  final samplesPerBlock = steganographyTestMsAdpcmSamplesPerBlock(
    channels: channels,
    blockAlign: blockAlign,
  );
  final minimumFrames = ((blocks.length - 1) * samplesPerBlock) + 1;
  final maximumFrames = blocks.length * samplesPerBlock;
  if (factFrames < minimumFrames || factFrames > maximumFrames) {
    throw ArgumentError(
      'Microsoft ADPCM fact frames are outside block bounds.',
    );
  }
  final sampleData = Uint8List(blockAlign * blocks.length);
  for (var index = 0; index < blocks.length; index += 1) {
    sampleData.setRange(
      index * blockAlign,
      (index + 1) * blockAlign,
      blocks[index],
    );
  }
  final byteRate = (sampleRate * blockAlign) ~/ samplesPerBlock;
  return SteganographyTestMsAdpcmWav(
    bytes: steganographyTestBuildRiffWav(
      formatPayload: extensible
          ? steganographyTestWavExtensibleFormatPayload(
              subformatTag: 0x0002,
              channels: channels,
              sampleRate: sampleRate,
              blockAlign: blockAlign,
              bitsPerSample: 4,
              unionValue: samplesPerBlock,
              byteRate: byteRate,
            )
          : steganographyTestWavFormatPayload(
              formatTag: 0x0002,
              channels: channels,
              sampleRate: sampleRate,
              blockAlign: blockAlign,
              bitsPerSample: 4,
              extension: _formatExtension(samplesPerBlock, coefficients),
              byteRate: byteRate,
            ),
      sampleData: sampleData,
      factFrames: factFrames,
      includeMetadata: includeMetadata,
    ),
    channels: channels,
    sampleRate: sampleRate,
    blockAlign: blockAlign,
    samplesPerBlock: samplesPerBlock,
    factFrames: factFrames,
    blockCount: blocks.length,
    extensible: extensible,
  );
}

Uint8List steganographyTestMsAdpcmBlock({
  required List<int> predictors,
  required List<int> deltas,
  required List<int> sample1,
  required List<int> sample2,
  required Uint8List payload,
}) {
  final channels = predictors.length;
  if (channels == 0 ||
      channels > 2 ||
      deltas.length != channels ||
      sample1.length != channels ||
      sample2.length != channels ||
      predictors.any((value) => value < 0 || value > 255) ||
      deltas.any((value) => value <= 0 || value > 0xffff) ||
      payload.isEmpty) {
    throw ArgumentError('Microsoft ADPCM block fixture is invalid.');
  }
  final data = ByteData((channels * 7) + payload.length);
  for (var channel = 0; channel < channels; channel += 1) {
    data.setUint8(channel, predictors[channel]);
    data.setUint16(channels + (channel * 2), deltas[channel], Endian.little);
    data.setInt16(
      (channels * 3) + (channel * 2),
      sample1[channel],
      Endian.little,
    );
    data.setInt16(
      (channels * 5) + (channel * 2),
      sample2[channel],
      Endian.little,
    );
  }
  final bytes = data.buffer.asUint8List();
  bytes.setRange(channels * 7, bytes.length, payload);
  return bytes;
}

int steganographyTestMsAdpcmSamplesPerBlock({
  required int channels,
  required int blockAlign,
}) {
  final payloadBytes = blockAlign - (channels * 7);
  if (channels <= 0 ||
      channels > 2 ||
      payloadBytes <= 0 ||
      (payloadBytes * 2) % channels != 0) {
    throw ArgumentError('Microsoft ADPCM block alignment is invalid.');
  }
  return 2 + ((payloadBytes * 2) ~/ channels);
}

int steganographyTestMsAdpcmInitialSample(int block, int channel) {
  final magnitude = 1200 + ((block % 64) * 8);
  return channel.isEven ? magnitude : -magnitude;
}

Uint8List _formatExtension(int samplesPerBlock, List<(int, int)> coefficients) {
  final data = ByteData(4 + (coefficients.length * 4))
    ..setUint16(0, samplesPerBlock, Endian.little)
    ..setUint16(2, coefficients.length, Endian.little);
  for (var index = 0; index < coefficients.length; index += 1) {
    data.setInt16(4 + (index * 4), coefficients[index].$1, Endian.little);
    data.setInt16(6 + (index * 4), coefficients[index].$2, Endian.little);
  }
  return data.buffer.asUint8List();
}

Uint8List _patternBlock(int channels, int blockAlign, int block) {
  final initial = <int>[
    for (var channel = 0; channel < channels; channel += 1)
      steganographyTestMsAdpcmInitialSample(block, channel),
  ];
  return steganographyTestMsAdpcmBlock(
    predictors: List<int>.filled(channels, 0),
    deltas: List<int>.filled(channels, 32),
    sample1: initial,
    sample2: initial,
    payload: Uint8List(blockAlign - (channels * 7)),
  );
}

bool _usesStandardCoefficients(List<(int, int)> coefficients) {
  if (coefficients.length != steganographyTestStandardMsCoefficients.length) {
    return false;
  }
  for (var index = 0; index < coefficients.length; index += 1) {
    if (coefficients[index] != steganographyTestStandardMsCoefficients[index]) {
      return false;
    }
  }
  return true;
}

const List<(int, int)> steganographyTestStandardMsCoefficients = <(int, int)>[
  (256, 0),
  (512, -256),
  (0, 0),
  (192, 64),
  (240, 0),
  (460, -208),
  (392, -232),
];
