import 'dart:typed_data';

import 'steganography_wav_container_test_support.dart';

final class SteganographyTestImaAdpcmWav {
  const SteganographyTestImaAdpcmWav({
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

SteganographyTestImaAdpcmWav steganographyTestMakeImaAdpcmWav({
  int channels = 2,
  int sampleRate = 48000,
  int blockAlign = 256,
  int sampleFrames = 60000,
  bool includeMetadata = false,
  bool extensible = false,
}) {
  final samplesPerBlock = steganographyTestImaSamplesPerBlock(
    channels: channels,
    blockAlign: blockAlign,
  );
  if (sampleRate <= 0 || sampleFrames <= 0) {
    throw ArgumentError('IMA ADPCM WAV dimensions must be positive.');
  }
  final blockCount = (sampleFrames + samplesPerBlock - 1) ~/ samplesPerBlock;
  final blocks = <Uint8List>[
    for (var block = 0; block < blockCount; block += 1)
      _patternBlock(channels, blockAlign, block),
  ];
  return steganographyTestMakeImaAdpcmWavFromBlocks(
    blocks: blocks,
    channels: channels,
    sampleRate: sampleRate,
    factFrames: sampleFrames,
    includeMetadata: includeMetadata,
    extensible: extensible,
  );
}

SteganographyTestImaAdpcmWav steganographyTestMakeImaAdpcmWavFromBlocks({
  required List<Uint8List> blocks,
  required int channels,
  required int sampleRate,
  required int factFrames,
  bool includeMetadata = false,
  bool extensible = false,
}) {
  if (blocks.isEmpty || channels <= 0 || sampleRate <= 0 || factFrames <= 0) {
    throw ArgumentError('IMA ADPCM WAV fixture values are invalid.');
  }
  final blockAlign = blocks.first.length;
  if (blocks.any((block) => block.length != blockAlign)) {
    throw ArgumentError('IMA ADPCM blocks must have one alignment.');
  }
  final samplesPerBlock = steganographyTestImaSamplesPerBlock(
    channels: channels,
    blockAlign: blockAlign,
  );
  final minimumFrames = ((blocks.length - 1) * samplesPerBlock) + 1;
  final maximumFrames = blocks.length * samplesPerBlock;
  if (factFrames < minimumFrames || factFrames > maximumFrames) {
    throw ArgumentError('IMA ADPCM fact frames are outside block bounds.');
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
  return SteganographyTestImaAdpcmWav(
    bytes: steganographyTestBuildRiffWav(
      formatPayload: extensible
          ? steganographyTestWavExtensibleFormatPayload(
              subformatTag: 0x0011,
              channels: channels,
              sampleRate: sampleRate,
              blockAlign: blockAlign,
              bitsPerSample: 4,
              unionValue: samplesPerBlock,
              byteRate: byteRate,
            )
          : steganographyTestWavFormatPayload(
              formatTag: 0x0011,
              channels: channels,
              sampleRate: sampleRate,
              blockAlign: blockAlign,
              bitsPerSample: 4,
              extension:
                  (ByteData(2)..setUint16(0, samplesPerBlock, Endian.little))
                      .buffer
                      .asUint8List(),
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

Uint8List steganographyTestImaAdpcmBlock({
  required List<int> predictors,
  required List<int> stepIndexes,
  required List<Uint8List> channelData,
  int reserved = 0,
}) {
  final channels = predictors.length;
  if (channels == 0 ||
      stepIndexes.length != channels ||
      channelData.length != channels ||
      channelData.any(
        (data) =>
            data.isEmpty ||
            data.length % 4 != 0 ||
            data.length != channelData.first.length,
      )) {
    throw ArgumentError('IMA ADPCM channel fixture layout is invalid.');
  }
  final output = ByteData(
    (channels * 4) + (channels * channelData.first.length),
  );
  for (var channel = 0; channel < channels; channel += 1) {
    final offset = channel * 4;
    output
      ..setInt16(offset, predictors[channel], Endian.little)
      ..setUint8(offset + 2, stepIndexes[channel])
      ..setUint8(offset + 3, reserved);
  }
  final bytes = output.buffer.asUint8List();
  final groupCount = channelData.first.length ~/ 4;
  for (var group = 0; group < groupCount; group += 1) {
    for (var channel = 0; channel < channels; channel += 1) {
      final target = (channels * 4) + ((group * channels + channel) * 4);
      bytes.setRange(target, target + 4, channelData[channel], group * 4);
    }
  }
  return bytes;
}

int steganographyTestImaSamplesPerBlock({
  required int channels,
  required int blockAlign,
}) {
  final headerBytes = channels * 4;
  final payloadBytes = blockAlign - headerBytes;
  if (channels <= 0 ||
      channels > 32 ||
      payloadBytes <= 0 ||
      payloadBytes % (channels * 4) != 0) {
    throw ArgumentError('IMA ADPCM block alignment is invalid.');
  }
  return 1 + ((payloadBytes * 2) ~/ channels);
}

int steganographyTestImaPredictor(int block, int channel) {
  final magnitude = 4096 + (((block % 5) - 2) * 128);
  return channel.isEven ? magnitude : -magnitude;
}

Uint8List _patternBlock(int channels, int blockAlign, int block) {
  final channelBytes = (blockAlign - (channels * 4)) ~/ channels;
  return steganographyTestImaAdpcmBlock(
    predictors: <int>[
      for (var channel = 0; channel < channels; channel += 1)
        steganographyTestImaPredictor(block, channel),
    ],
    stepIndexes: List<int>.filled(channels, 24),
    channelData: <Uint8List>[
      for (var channel = 0; channel < channels; channel += 1)
        Uint8List.fromList(
          List<int>.filled(channelBytes, channel.isEven ? 0x11 : 0x99),
        ),
    ],
  );
}
