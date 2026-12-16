import 'dart:convert';
import 'dart:typed_data';

Uint8List steganographyTestBuildRiffWav({
  required Uint8List formatPayload,
  required Uint8List sampleData,
  int? factFrames,
  bool includeMetadata = false,
  int additionalUnknownChunks = 0,
}) {
  if (additionalUnknownChunks < 0) {
    throw ArgumentError.value(
      additionalUnknownChunks,
      'additionalUnknownChunks',
    );
  }
  final chunks = <Uint8List>[_chunk('fmt ', formatPayload)];
  if (includeMetadata) {
    chunks.add(_chunk('JUNK', Uint8List.fromList(<int>[1, 2, 3])));
  }
  for (var index = 0; index < additionalUnknownChunks; index += 1) {
    chunks.add(_chunk('JUNK', Uint8List(0)));
  }
  if (factFrames != null) {
    chunks.add(_chunk('fact', _uint32(factFrames)));
  }
  chunks.add(_chunk('data', sampleData));
  final body = BytesBuilder(copy: false)..add(ascii.encode('WAVE'));
  for (final chunk in chunks) {
    body.add(chunk);
  }
  final bodyBytes = body.takeBytes();
  return (BytesBuilder(copy: false)
        ..add(ascii.encode('RIFF'))
        ..add(_uint32(bodyBytes.length))
        ..add(bodyBytes))
      .takeBytes();
}

Uint8List steganographyTestMakePcmWav({
  required int bitsPerSample,
  int channels = 2,
  int sampleRate = 48000,
  int sampleFrames = 64,
  bool extensible = false,
  bool includeMetadata = false,
}) {
  if (!<int>{8, 16, 24, 32}.contains(bitsPerSample) ||
      channels <= 0 ||
      sampleRate <= 0 ||
      sampleFrames <= 0) {
    throw ArgumentError('PCM WAV fixture values are invalid.');
  }
  final blockAlign = channels * (bitsPerSample ~/ 8);
  final format = extensible
      ? steganographyTestWavExtensibleFormatPayload(
          subformatTag: 0x0001,
          channels: channels,
          sampleRate: sampleRate,
          blockAlign: blockAlign,
          bitsPerSample: bitsPerSample,
          unionValue: bitsPerSample,
        )
      : _pcmFormatPayload(
          channels: channels,
          sampleRate: sampleRate,
          blockAlign: blockAlign,
          bitsPerSample: bitsPerSample,
        );
  return steganographyTestBuildRiffWav(
    formatPayload: format,
    sampleData: Uint8List.fromList(
      List<int>.filled(sampleFrames * blockAlign, 0x55),
    ),
    includeMetadata: includeMetadata,
  );
}

Uint8List steganographyTestWavFormatPayload({
  required int formatTag,
  required int channels,
  required int sampleRate,
  required int blockAlign,
  required int bitsPerSample,
  required Uint8List extension,
  int? byteRate,
}) {
  final data = ByteData(18 + extension.length)
    ..setUint16(0, formatTag, Endian.little)
    ..setUint16(2, channels, Endian.little)
    ..setUint32(4, sampleRate, Endian.little)
    ..setUint32(8, byteRate ?? sampleRate * blockAlign, Endian.little)
    ..setUint16(12, blockAlign, Endian.little)
    ..setUint16(14, bitsPerSample, Endian.little)
    ..setUint16(16, extension.length, Endian.little);
  data.buffer.asUint8List().setRange(18, 18 + extension.length, extension);
  return data.buffer.asUint8List();
}

Uint8List steganographyTestWavExtensibleFormatPayload({
  required int subformatTag,
  required int channels,
  required int sampleRate,
  required int blockAlign,
  required int bitsPerSample,
  required int unionValue,
  int channelMask = 0,
  int? byteRate,
}) {
  if (subformatTag < 0 || subformatTag > 0xffff) {
    throw ArgumentError.value(subformatTag, 'subformatTag');
  }
  final extension = ByteData(22)
    ..setUint16(0, unionValue, Endian.little)
    ..setUint32(2, channelMask, Endian.little)
    ..setUint32(6, subformatTag, Endian.little);
  extension.buffer.asUint8List().setRange(10, 22, _waveSubformatTail);
  return steganographyTestWavFormatPayload(
    formatTag: 0xfffe,
    channels: channels,
    sampleRate: sampleRate,
    blockAlign: blockAlign,
    bitsPerSample: bitsPerSample,
    extension: extension.buffer.asUint8List(),
    byteRate: byteRate,
  );
}

Uint8List _chunk(String id, Uint8List data) {
  final builder = BytesBuilder(copy: false)
    ..add(ascii.encode(id))
    ..add(_uint32(data.length))
    ..add(data);
  if (data.length.isOdd) {
    builder.addByte(0);
  }
  return builder.takeBytes();
}

Uint8List _pcmFormatPayload({
  required int channels,
  required int sampleRate,
  required int blockAlign,
  required int bitsPerSample,
}) {
  final data = ByteData(16)
    ..setUint16(0, 0x0001, Endian.little)
    ..setUint16(2, channels, Endian.little)
    ..setUint32(4, sampleRate, Endian.little)
    ..setUint32(8, sampleRate * blockAlign, Endian.little)
    ..setUint16(12, blockAlign, Endian.little)
    ..setUint16(14, bitsPerSample, Endian.little);
  return data.buffer.asUint8List();
}

Uint8List _uint32(int value) {
  final data = ByteData(4)..setUint32(0, value, Endian.little);
  return data.buffer.asUint8List();
}

const List<int> _waveSubformatTail = <int>[
  0x00,
  0x00,
  0x10,
  0x00,
  0x80,
  0x00,
  0x00,
  0xaa,
  0x00,
  0x38,
  0x9b,
  0x71,
];
