import 'dart:typed_data';

import 'steganography_wav_container_test_support.dart';

enum SteganographyTestG711Codec {
  aLaw(formatTag: 0x0006, positiveCode: 0xaa, negativeCode: 0x2a),
  muLaw(formatTag: 0x0007, positiveCode: 0x80, negativeCode: 0x00);

  const SteganographyTestG711Codec({
    required this.formatTag,
    required this.positiveCode,
    required this.negativeCode,
  });

  final int formatTag;
  final int positiveCode;
  final int negativeCode;
}

Uint8List steganographyTestMakeG711Wav({
  required SteganographyTestG711Codec codec,
  int channels = 2,
  int sampleRate = 48000,
  int sampleFrames = 60000,
  bool includeMetadata = false,
  bool extensible = false,
}) {
  if (channels <= 0 || sampleRate <= 0 || sampleFrames <= 0) {
    throw ArgumentError('G.711 WAV dimensions must be positive.');
  }
  final sampleCount = channels * sampleFrames;
  final sampleData = Uint8List.fromList(<int>[
    for (var index = 0; index < sampleCount; index += 1)
      index.isEven ? codec.positiveCode : codec.negativeCode,
  ]);
  return steganographyTestBuildRiffWav(
    formatPayload: extensible
        ? steganographyTestWavExtensibleFormatPayload(
            subformatTag: codec.formatTag,
            channels: channels,
            sampleRate: sampleRate,
            blockAlign: channels,
            bitsPerSample: 8,
            unionValue: 1,
          )
        : steganographyTestWavFormatPayload(
            formatTag: codec.formatTag,
            channels: channels,
            sampleRate: sampleRate,
            blockAlign: channels,
            bitsPerSample: 8,
            extension: Uint8List(0),
          ),
    sampleData: sampleData,
    factFrames: sampleFrames,
    includeMetadata: includeMetadata,
  );
}
