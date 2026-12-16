import 'dart:typed_data';

import 'steganography_wav_container_test_support.dart';

Uint8List steganographyTestMakeFloatWav({
  required int bitsPerSample,
  int channels = 2,
  int sampleRate = 48000,
  int sampleFrames = 60000,
  bool extensible = false,
  bool includeMetadata = false,
  bool includeSpecialValues = false,
}) {
  if (sampleFrames <= 0) {
    throw ArgumentError.value(sampleFrames, 'sampleFrames');
  }
  final sampleCount = sampleFrames * channels;
  return steganographyTestMakeFloatWavFromValues(
    bitsPerSample: bitsPerSample,
    channels: channels,
    sampleRate: sampleRate,
    values: <double>[
      for (var index = 0; index < sampleCount; index += 1)
        _testSample(index, includeSpecialValues),
    ],
    extensible: extensible,
    includeMetadata: includeMetadata,
  );
}

Uint8List steganographyTestMakeFloatWavFromValues({
  required int bitsPerSample,
  required int channels,
  required List<double> values,
  int sampleRate = 44100,
  bool extensible = false,
  bool includeMetadata = false,
}) {
  _validateFormat(bitsPerSample, channels, sampleRate);
  if (values.isEmpty || values.length % channels != 0) {
    throw ArgumentError('Float WAV values must contain complete frames.');
  }
  final bytesPerSample = bitsPerSample ~/ 8;
  final data = ByteData(values.length * bytesPerSample);
  for (var index = 0; index < values.length; index += 1) {
    if (bitsPerSample == 32) {
      data.setFloat32(index * 4, values[index], Endian.little);
    } else {
      data.setFloat64(index * 8, values[index], Endian.little);
    }
  }
  return steganographyTestMakeFloatWavFromData(
    bitsPerSample: bitsPerSample,
    channels: channels,
    sampleRate: sampleRate,
    sampleData: data.buffer.asUint8List(),
    extensible: extensible,
    includeMetadata: includeMetadata,
  );
}

Uint8List steganographyTestMakeFloatWavFromData({
  required int bitsPerSample,
  required int channels,
  required int sampleRate,
  required Uint8List sampleData,
  bool extensible = false,
  bool includeMetadata = false,
}) {
  _validateFormat(bitsPerSample, channels, sampleRate);
  final bytesPerSample = bitsPerSample ~/ 8;
  final blockAlign = channels * bytesPerSample;
  if (sampleData.isEmpty || sampleData.length % blockAlign != 0) {
    throw ArgumentError('Float WAV data must contain complete frames.');
  }
  final frames = sampleData.length ~/ blockAlign;
  final format = extensible
      ? _extensibleFloatFormat(bitsPerSample, channels, sampleRate)
      : steganographyTestWavFormatPayload(
          formatTag: 0x0003,
          channels: channels,
          sampleRate: sampleRate,
          blockAlign: blockAlign,
          bitsPerSample: bitsPerSample,
          extension: Uint8List(0),
        );
  return steganographyTestBuildRiffWav(
    formatPayload: format,
    sampleData: sampleData,
    factFrames: includeMetadata ? frames : null,
    includeMetadata: includeMetadata,
  );
}

double _testSample(int index, bool includeSpecialValues) {
  if (includeSpecialValues) {
    switch (index) {
      case 0:
        return double.nan;
      case 1:
        return double.infinity;
      case 2:
        return double.negativeInfinity;
      case 3:
        return 1.25;
      case 4:
        return -1.25;
    }
  }
  return switch (index % 8) {
    0 => 0.75,
    1 => -0.5,
    2 => 0.625,
    3 => -0.875,
    4 => 0.25,
    5 => -0.25,
    6 => 1,
    _ => -1,
  };
}

void _validateFormat(int bitsPerSample, int channels, int sampleRate) {
  if (bitsPerSample != 32 && bitsPerSample != 64) {
    throw ArgumentError.value(bitsPerSample, 'bitsPerSample');
  }
  if (channels <= 0) {
    throw ArgumentError.value(channels, 'channels');
  }
  if (sampleRate <= 0) {
    throw ArgumentError.value(sampleRate, 'sampleRate');
  }
}

Uint8List _extensibleFloatFormat(
  int bitsPerSample,
  int channels,
  int sampleRate,
) {
  final blockAlign = channels * (bitsPerSample ~/ 8);
  return steganographyTestWavExtensibleFormatPayload(
    subformatTag: 0x0003,
    channels: channels,
    sampleRate: sampleRate,
    blockAlign: blockAlign,
    bitsPerSample: bitsPerSample,
    unionValue: bitsPerSample,
  );
}
