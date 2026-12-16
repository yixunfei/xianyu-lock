import 'package:image/image.dart' as img;

import '../toolbox_steganography_test_dependencies.dart';

Uint8List steganographyHardeningTestMakeRgbPng({
  int width = 180,
  int height = 180,
}) {
  final image = img.Image(width: width, height: height, numChannels: 3);
  for (var y = 0; y < height; y += 1) {
    for (var x = 0; x < width; x += 1) {
      image.setPixelRgb(x, y, (x * 7) & 0xff, (y * 11) & 0xff, 173);
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyHardeningTestMakeGrayscalePng() {
  final image = img.Image(width: 180, height: 180, numChannels: 1);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelIndex(x, y, (x * 5 + y * 3) & 0xff);
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyHardeningTestMakePalettePng() {
  final image = img.Image(
    width: 180,
    height: 180,
    numChannels: 3,
    withPalette: true,
  );
  for (var index = 0; index < 256; index += 1) {
    image.palette!.setRgb(index, index, 255 - index, (index * 37) & 0xff);
  }
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelIndex(x, y, (x + y * 3) & 0xff);
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyHardeningTestMakeUint16Png() {
  final image = img.Image(
    width: 180,
    height: 180,
    format: img.Format.uint16,
    numChannels: 3,
  );
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelRgb(
        x,
        y,
        (x * 257) & 0xffff,
        (y * 331) & 0xffff,
        ((x + y) * 197) & 0xffff,
      );
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyHardeningTestMakeAnimatedImage({required bool gif}) {
  final image = img.Image(width: 24, height: 24, numChannels: 3)
    ..frameDuration = 100;
  image.clear(img.ColorRgb8(20, 40, 60));
  final second = img.Image(width: 24, height: 24, numChannels: 3)
    ..frameDuration = 100;
  second.clear(img.ColorRgb8(180, 80, 30));
  image.addFrame(second);
  return Uint8List.fromList(gif ? img.encodeGif(image) : img.encodePng(image));
}

Uint8List steganographyHardeningTestMakeAnimatedWebp() {
  final vp8x = steganographyHardeningTestWebpChunk(
    'VP8X',
    Uint8List.fromList(<int>[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
  );
  final output = Uint8List(12 + vp8x.length);
  output.setRange(0, 4, ascii.encode('RIFF'));
  steganographyHardeningTestWriteUint32Little(output, 4, output.length - 8);
  output.setRange(8, 12, ascii.encode('WEBP'));
  output.setRange(12, output.length, vp8x);
  return output;
}

Uint8List steganographyHardeningTestMakePngWithCompressedIcc() {
  return steganographyHardeningTestInsertPngChunk(
    steganographyHardeningTestMakeRgbPng(),
    'iCCP',
    Uint8List.fromList(const <int>[0, 0, 0]),
  );
}

Uint8List steganographyHardeningTestMakePngWithOversizedText() {
  return steganographyHardeningTestInsertPngChunk(
    steganographyHardeningTestMakeRgbPng(),
    'tEXt',
    Uint8List(ToolboxSteganographyService.maxImageMetadataChunkBytes + 1),
  );
}

Uint8List steganographyHardeningTestMakeWebpWithOversizedExif() {
  final exif = steganographyHardeningTestWebpChunk(
    'EXIF',
    Uint8List(ToolboxSteganographyService.maxImageMetadataChunkBytes + 1),
  );
  final output = Uint8List(12 + exif.length);
  output.setRange(0, 4, ascii.encode('RIFF'));
  steganographyHardeningTestWriteUint32Little(output, 4, output.length - 8);
  output.setRange(8, 12, ascii.encode('WEBP'));
  output.setRange(12, output.length, exif);
  return output;
}

Uint8List steganographyHardeningTestInsertPngChunk(
  Uint8List png,
  String type,
  Uint8List data,
) {
  final iendOffset = png.length - 12;
  final output = Uint8List(png.length + 12 + data.length);
  output.setRange(0, iendOffset, png);
  steganographyHardeningTestWriteUint32(output, iendOffset, data.length);
  output.setRange(iendOffset + 4, iendOffset + 8, ascii.encode(type));
  output.setRange(iendOffset + 8, iendOffset + 8 + data.length, data);
  output.setRange(
    iendOffset + 12 + data.length,
    output.length,
    png,
    iendOffset,
  );
  return output;
}

Uint8List steganographyHardeningTestWebpChunk(String type, Uint8List data) {
  final output = Uint8List(8 + data.length + (data.length.isOdd ? 1 : 0));
  output.setRange(0, 4, ascii.encode(type));
  steganographyHardeningTestWriteUint32Little(output, 4, data.length);
  output.setRange(8, 8 + data.length, data);
  return output;
}

Uint8List steganographyHardeningTestMakeOrientedJpeg({int orientation = 6}) {
  final image = img.Image(width: 160, height: 96, numChannels: 3);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelRgb(x, y, x & 0xff, y & 0xff, (x + y) & 0xff);
    }
  }
  final exif = img.ExifData()..imageIfd.orientation = orientation;
  return img.injectJpgExif(Uint8List.fromList(img.encodeJpg(image)), exif)!;
}

Uint8List steganographyHardeningTestMakeOrientedWebp({int orientation = 6}) {
  return steganographyHardeningTestMakeWebpWithOrientation(
    orientation: orientation,
  );
}

Uint8List steganographyHardeningTestMakeWebpWithOrientation({
  int orientation = 6,
  bool exifPrefix = false,
}) {
  final image = img.Image(width: 160, height: 96, numChannels: 3);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelRgb(x, y, x & 0xff, y & 0xff, (x + y) & 0xff);
    }
  }
  final base = Uint8List.fromList(img.encodeWebP(image));
  final exif = img.ExifData()..imageIfd.orientation = orientation;
  final exifBuffer = img.OutputBuffer();
  exif.write(exifBuffer);
  final exifBytes = exifBuffer.getBytes();
  final exifPayload = exifPrefix
      ? Uint8List.fromList(<int>[
          ...ascii.encode('Exif\u0000\u0000'),
          ...exifBytes,
        ])
      : exifBytes;
  final exifChunk = steganographyHardeningTestWebpChunk('EXIF', exifPayload);
  final output = Uint8List(base.length + exifChunk.length);
  output.setRange(0, base.length, base);
  output.setRange(base.length, output.length, exifChunk);
  steganographyHardeningTestWriteUint32Little(output, 4, output.length - 8);
  return output;
}

Uint8List steganographyHardeningTestMakeOrientedPng({int orientation = 6}) {
  final png = steganographyHardeningTestMakeRgbPng(width: 160, height: 96);
  final exif = img.ExifData()..imageIfd.orientation = orientation;
  final exifBuffer = img.OutputBuffer();
  exif.write(exifBuffer);
  return steganographyHardeningTestInsertPngChunk(
    png,
    'eXIf',
    exifBuffer.getBytes(),
  );
}

Uint8List steganographyHardeningTestDuplicateJpegExifSegment(Uint8List jpeg) {
  var offset = 2;
  while (offset + 4 <= jpeg.length && jpeg[offset] == 0xff) {
    final marker = jpeg[offset + 1];
    if (marker == 0xda || marker == 0xd9) {
      break;
    }
    final segmentLength = (jpeg[offset + 2] << 8) | jpeg[offset + 3];
    final segmentEnd = offset + 2 + segmentLength;
    if (segmentLength < 2 || segmentEnd > jpeg.length) {
      break;
    }
    final isExif =
        marker == 0xe1 &&
        segmentLength >= 8 &&
        ascii.decode(jpeg.sublist(offset + 4, offset + 8)) == 'Exif' &&
        jpeg[offset + 8] == 0 &&
        jpeg[offset + 9] == 0;
    if (isExif) {
      final output = Uint8List(jpeg.length + (segmentEnd - offset));
      output.setRange(0, segmentEnd, jpeg);
      output.setRange(
        segmentEnd,
        segmentEnd + (segmentEnd - offset),
        jpeg,
        offset,
      );
      output.setRange(
        segmentEnd + (segmentEnd - offset),
        output.length,
        jpeg,
        segmentEnd,
      );
      return output;
    }
    offset = segmentEnd;
  }
  throw StateError('JPEG EXIF segment was not found.');
}

Uint8List steganographyHardeningTestMakeMetadataPng() {
  final image = img.decodePng(steganographyHardeningTestMakeRgbPng())!;
  image.textData = <String, String>{
    'Author': 'local-user@example.invalid',
    'XML:com.adobe.xmp': '<xmp>correlation-id</xmp>',
  };
  image.extraChannels = <String, img.ImageData>{};
  image.backgroundColor = img.ColorRgb8(1, 2, 3);
  return Uint8List.fromList(img.encodePng(image));
}

void steganographyHardeningTestExpectSanitizedPng(Uint8List bytes) {
  final image = img.decodePng(bytes);
  expect(image, isNotNull);
  expect(image!.numFrames, 1);
  expect(image.textData == null || image.textData!.isEmpty, isTrue);
  expect(image.iccProfile, isNull);
  expect(image.exif.isEmpty, isTrue);
  expect(image.extraChannels == null || image.extraChannels!.isEmpty, isTrue);
  final chunks = steganographyHardeningTestPngChunkTypes(bytes);
  expect(chunks, isNot(contains('tEXt')));
  expect(chunks, isNot(contains('zTXt')));
  expect(chunks, isNot(contains('iTXt')));
  expect(chunks, isNot(contains('iCCP')));
  expect(chunks, isNot(contains('eXIf')));
}

List<String> steganographyHardeningTestPngChunkTypes(Uint8List bytes) {
  final chunks = <String>[];
  var offset = 8;
  while (offset + 12 <= bytes.length) {
    final length = steganographyHardeningTestReadUint32(bytes, offset);
    final type = ascii.decode(bytes.sublist(offset + 4, offset + 8));
    chunks.add(type);
    offset += 12 + length;
    if (type == 'IEND') {
      break;
    }
  }
  return chunks;
}

Uint8List steganographyHardeningTestMakePcmWav({
  required int bitsPerSample,
  required int channels,
  required int sampleFrames,
  bool includeMetadata = false,
  bool duplicateFmt = false,
  bool duplicateData = false,
  int? blockAlignOverride,
  int truncateDataBytes = 0,
  bool extensible = false,
  int trailingMetadataBytes = 0,
}) {
  final bytesPerSample = bitsPerSample ~/ 8;
  final blockAlign = channels * bytesPerSample;
  final fmt = _buildPcmFormatBlock(
    bitsPerSample: bitsPerSample,
    channels: channels,
    blockAlign: blockAlign,
    blockAlignOverride: blockAlignOverride,
    extensible: extensible,
  );
  final data = _buildPcmSampleData(
    bitsPerSample: bitsPerSample,
    channels: channels,
    sampleFrames: sampleFrames,
    bytesPerSample: bytesPerSample,
    truncateDataBytes: truncateDataBytes,
  );
  final bodyBytes = _buildPcmWavBody(
    fmt: fmt,
    data: data,
    includeMetadata: includeMetadata,
    duplicateFmt: duplicateFmt,
    duplicateData: duplicateData,
    trailingMetadataBytes: trailingMetadataBytes,
  );
  final output = Uint8List(12 + bodyBytes.length);
  output.setRange(0, 4, ascii.encode('RIFF'));
  steganographyHardeningTestWriteUint32Little(output, 4, output.length - 8);
  output.setRange(8, 12, ascii.encode('WAVE'));
  output.setRange(12, output.length, bodyBytes);
  return output;
}

Uint8List _buildPcmFormatBlock({
  required int bitsPerSample,
  required int channels,
  required int blockAlign,
  required int? blockAlignOverride,
  required bool extensible,
}) {
  final fmt = Uint8List(extensible ? 40 : 16);
  steganographyHardeningTestWriteUint16Little(fmt, 0, extensible ? 0xfffe : 1);
  steganographyHardeningTestWriteUint16Little(fmt, 2, channels);
  steganographyHardeningTestWriteUint32Little(fmt, 4, 44100);
  steganographyHardeningTestWriteUint32Little(fmt, 8, 44100 * blockAlign);
  steganographyHardeningTestWriteUint16Little(
    fmt,
    12,
    blockAlignOverride ?? blockAlign,
  );
  steganographyHardeningTestWriteUint16Little(fmt, 14, bitsPerSample);
  if (extensible) {
    steganographyHardeningTestWriteUint16Little(fmt, 16, 22);
    steganographyHardeningTestWriteUint16Little(fmt, 18, bitsPerSample);
    fmt.setRange(24, 40, const <int>[
      0x01,
      0x00,
      0x00,
      0x00,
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
    ]);
  }
  return fmt;
}

Uint8List _buildPcmSampleData({
  required int bitsPerSample,
  required int channels,
  required int sampleFrames,
  required int bytesPerSample,
  required int truncateDataBytes,
}) {
  final sampleCount = sampleFrames * channels;
  final data = Uint8List(sampleCount * bytesPerSample - truncateDataBytes);
  final amplitude = switch (bitsPerSample) {
    8 => 48,
    16 => 12000,
    24 => 2000000,
    32 => 500000000,
    _ => throw ArgumentError.value(bitsPerSample),
  };
  for (var sample = 0; sample < sampleCount; sample += 1) {
    final offset = sample * bytesPerSample;
    if (offset + bytesPerSample > data.length) {
      break;
    }
    if (bitsPerSample == 8) {
      data[offset] = 128 + (sample.isEven ? amplitude : -amplitude);
      continue;
    }
    final signed = sample.isEven ? amplitude : -amplitude;
    final unsigned = signed & ((1 << bitsPerSample) - 1);
    for (var byte = 0; byte < bytesPerSample; byte += 1) {
      data[offset + byte] = (unsigned >> (byte * 8)) & 0xff;
    }
  }
  return data;
}

Uint8List _buildPcmWavBody({
  required Uint8List fmt,
  required Uint8List data,
  required bool includeMetadata,
  required bool duplicateFmt,
  required bool duplicateData,
  required int trailingMetadataBytes,
}) {
  final body = BytesBuilder(copy: false);
  if (includeMetadata) {
    body.add(
      steganographyHardeningTestWavChunk(
        'JUNK',
        Uint8List.fromList(const <int>[1, 2, 3, 4, 5]),
      ),
    );
  }
  body.add(steganographyHardeningTestWavChunk('fmt ', fmt));
  if (duplicateFmt) {
    body.add(steganographyHardeningTestWavChunk('fmt ', fmt));
  }
  if (includeMetadata) {
    body.add(
      steganographyHardeningTestWavChunk(
        'LIST',
        Uint8List.fromList(ascii.encode('INFO')),
      ),
    );
  }
  body.add(steganographyHardeningTestWavChunk('data', data));
  if (trailingMetadataBytes > 0) {
    body.add(
      steganographyHardeningTestWavChunk(
        'JUNK',
        Uint8List(trailingMetadataBytes),
      ),
    );
  }
  if (duplicateData) {
    body.add(
      steganographyHardeningTestWavChunk('data', Uint8List.fromList(data)),
    );
  }
  return body.takeBytes();
}

Uint8List steganographyHardeningTestWavChunk(String type, Uint8List data) {
  final output = Uint8List(8 + data.length + (data.length.isOdd ? 1 : 0));
  output.setRange(0, 4, ascii.encode(type));
  steganographyHardeningTestWriteUint32Little(output, 4, data.length);
  output.setRange(8, 8 + data.length, data);
  return output;
}

Uint8List steganographyHardeningTestMakeMp4Carrier({
  required int freePaddingBytes,
  String majorBrand = 'isom',
  bool extendedFtyp = false,
  List<String> handlerTypes = const <String>['soun', 'vide'],
  bool includeMoov = true,
  bool includeMdat = true,
}) {
  if (majorBrand.length != 4) {
    throw ArgumentError.value(majorBrand, 'majorBrand');
  }
  final ftypPayload = <int>[
    ...ascii.encode(majorBrand),
    0,
    0,
    2,
    0,
    ...ascii.encode('isom'),
    ...ascii.encode('mp42'),
  ];
  final ftyp = extendedFtyp
      ? steganographyHardeningTestMp4ExtendedBox('ftyp', ftypPayload)
      : steganographyHardeningTestMp4Box('ftyp', ftypPayload);
  final free = steganographyHardeningTestMp4Box(
    'free',
    List<int>.generate(freePaddingBytes, (index) => (index * 13 + 9) & 0xff),
  );
  final mdat = steganographyHardeningTestMp4Box(
    'mdat',
    List<int>.generate(2048, (index) => (index * 31) & 0xff),
  );
  return Uint8List.fromList(<int>[
    ...ftyp,
    if (includeMoov) ...steganographyHardeningTestMp4MovieBox(handlerTypes),
    ...free,
    if (includeMdat) ...mdat,
  ]);
}

List<ToolboxSteganographyCapacityCheck Function()>
steganographyHardeningTestCapacityPreviewAttempts({
  required ToolboxSteganographyService service,
  required Uint8List carrierBytes,
}) {
  return <ToolboxSteganographyCapacityCheck Function()>[
    () => service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrierBytes,
      textUtf8Bytes: 19,
      dualLayerEnabled: false,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    ),
    () => service.checkFileWriteCapacityFromLengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrierBytes,
      fileBytesLength: 6,
      fileName: 'single.bin',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    ),
    () => service.checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrierBytes,
      textUtf8Bytes: 19,
      coverTextUtf8Bytes: 18,
      dualLayerEnabled: true,
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    ),
    () => service.checkFileWriteCapacityFromLengths(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrierBytes,
      fileBytesLength: 6,
      coverFileBytesLength: 6,
      dualLayerEnabled: true,
      coverFileName: 'cover.bin',
      fileName: 'hidden.bin',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
    ),
  ];
}

List<int> steganographyHardeningTestMp4Box(String type, List<int> payload) {
  final size = payload.length + 8;
  return <int>[
    ...steganographyHardeningTestUint32Bytes(size),
    ...ascii.encode(type),
    ...payload,
  ];
}

List<int> steganographyHardeningTestMp4MovieBox(List<String> handlerTypes) {
  for (final handlerType in handlerTypes) {
    if (handlerType.length != 4) {
      throw ArgumentError.value(handlerType, 'handlerTypes');
    }
  }
  return steganographyHardeningTestMp4Box('moov', <int>[
    for (final handlerType in handlerTypes)
      ...steganographyHardeningTestMp4Box(
        'trak',
        steganographyHardeningTestMp4Box(
          'mdia',
          steganographyHardeningTestMp4Box('hdlr', <int>[
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            ...ascii.encode(handlerType),
          ]),
        ),
      ),
  ]);
}

List<int> steganographyHardeningTestMp4ExtendedBox(
  String type,
  List<int> payload,
) {
  final size = payload.length + 16;
  return <int>[
    ...steganographyHardeningTestUint32Bytes(1),
    ...ascii.encode(type),
    ...steganographyHardeningTestUint64Bytes(size),
    ...payload,
  ];
}

({int boxOffset, int dataOffset, int dataLength})
steganographyHardeningTestFirstMp4FreeRegion(Uint8List bytes) {
  var offset = 0;
  while (offset < bytes.length) {
    if (bytes.length - offset < 8) {
      throw StateError('Invalid MP4 test carrier.');
    }
    final size32 = steganographyHardeningTestReadUint32(bytes, offset);
    final type = ascii.decode(bytes.sublist(offset + 4, offset + 8));
    var headerLength = 8;
    var size = size32;
    if (size32 == 1) {
      if (bytes.length - offset < 16) {
        throw StateError('Invalid extended MP4 test box.');
      }
      headerLength = 16;
      size = steganographyHardeningTestReadUint64(bytes, offset + 8);
    } else if (size32 == 0) {
      size = bytes.length - offset;
    }
    if (size < headerLength || size > bytes.length - offset) {
      throw StateError('Invalid MP4 test box size.');
    }
    if (type == 'free') {
      return (
        boxOffset: offset,
        dataOffset: offset + headerLength,
        dataLength: size - headerLength,
      );
    }
    offset += size;
  }
  throw StateError('No free box in test carrier.');
}

Uint8List steganographyHardeningTestReadImageBytes(
  img.Image image,
  int byteCount,
  List<int> positions,
) {
  final output = Uint8List(byteCount);
  for (var bitIndex = 0; bitIndex < byteCount * 8; bitIndex += 1) {
    final position = positions[bitIndex];
    final pixelIndex = position ~/ 3;
    final pixel = image.getPixel(
      pixelIndex % image.width,
      pixelIndex ~/ image.width,
    );
    final value = switch (position % 3) {
      0 => pixel.r.toInt(),
      1 => pixel.g.toInt(),
      _ => pixel.b.toInt(),
    };
    output[bitIndex >> 3] |= (value & 1) << (7 - (bitIndex & 7));
  }
  return output;
}

void steganographyHardeningTestWriteImageBytes(
  img.Image image,
  Uint8List bytes,
  List<int> positions,
) {
  for (var bitIndex = 0; bitIndex < bytes.length * 8; bitIndex += 1) {
    final position = positions[bitIndex];
    final pixelIndex = position ~/ 3;
    final x = pixelIndex % image.width;
    final y = pixelIndex ~/ image.width;
    final pixel = image.getPixel(x, y);
    final bit = (bytes[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
    image.setPixelRgba(
      x,
      y,
      position % 3 == 0 ? (pixel.r.toInt() & 0xfe) | bit : pixel.r,
      position % 3 == 1 ? (pixel.g.toInt() & 0xfe) | bit : pixel.g,
      position % 3 == 2 ? (pixel.b.toInt() & 0xfe) | bit : pixel.b,
      pixel.a,
    );
  }
}

int steganographyHardeningTestReadUint32(Uint8List bytes, int offset) {
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}

int steganographyHardeningTestReadUint64(Uint8List bytes, int offset) {
  var value = 0;
  for (var index = 0; index < 8; index += 1) {
    value = (value << 8) | bytes[offset + index];
  }
  return value;
}

List<int> steganographyHardeningTestUint32Bytes(int value) => <int>[
  (value >> 24) & 0xff,
  (value >> 16) & 0xff,
  (value >> 8) & 0xff,
  value & 0xff,
];

List<int> steganographyHardeningTestUint64Bytes(int value) =>
    List<int>.generate(8, (index) => (value >> ((7 - index) * 8)) & 0xff);

Uint8List steganographyHardeningTestMediaPolicySeed({
  required String domain,
  required List<int> metadata,
}) {
  return Uint8List.fromList(
    sha256.convert(<int>[...utf8.encode(domain), 0, ...metadata]).bytes,
  );
}

void steganographyHardeningTestWriteUint16Little(
  Uint8List bytes,
  int offset,
  int value,
) {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
}

void steganographyHardeningTestWriteUint32Little(
  Uint8List bytes,
  int offset,
  int value,
) {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
  bytes[offset + 2] = (value >> 16) & 0xff;
  bytes[offset + 3] = (value >> 24) & 0xff;
}

void steganographyHardeningTestWriteUint32(
  Uint8List bytes,
  int offset,
  int value,
) {
  bytes[offset] = (value >> 24) & 0xff;
  bytes[offset + 1] = (value >> 16) & 0xff;
  bytes[offset + 2] = (value >> 8) & 0xff;
  bytes[offset + 3] = value & 0xff;
}

class SteganographyHardeningTestFastLocatorCryptoService
    extends ToolboxCryptoService {
  @override
  CryptoNativeArgon2idKeyResult deriveSteganographyLocatorKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required ToolboxCryptoStrength strength,
    String purpose = 'cipher-vault/steganography/locator/root/v1',
    int length = 64,
  }) {
    return deriveFastNativeTestSteganographyLocatorKey(
      credential: credential,
      keyFileBytes: keyFileBytes,
      salt: salt,
      strength: strength,
      purpose: purpose,
      length: length,
    );
  }
}

class SteganographyHardeningTestCountingLocatorCryptoService
    extends ToolboxCryptoService {
  var locatorCalls = 0;

  @override
  CryptoNativeArgon2idKeyResult deriveSteganographyLocatorKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required ToolboxCryptoStrength strength,
    String purpose = 'cipher-vault/steganography/locator/root/v1',
    int length = 64,
  }) {
    locatorCalls += 1;
    return super.deriveSteganographyLocatorKey(
      credential: credential,
      keyFileBytes: keyFileBytes,
      salt: salt,
      strength: strength,
      purpose: purpose,
      length: length,
    );
  }
}
