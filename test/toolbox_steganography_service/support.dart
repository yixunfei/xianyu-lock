import 'package:image/image.dart' as img;
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/position_sequences.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_protocol_suite.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_wire_format.dart';

import '../toolbox_steganography_test_dependencies.dart';

Uint8List steganographyTestMakePngCarrier({int width = 96, int height = 96}) {
  final image = img.Image(width: width, height: height);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelRgb(x, y, (x * 3) & 255, (y * 5) & 255, 180);
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyTestMakeJpegCarrier({
  int width = 768,
  int height = 768,
  int quality = 82,
}) {
  final image = img.Image(width: width, height: height, numChannels: 3);
  var state = 0x6d2b79f5;
  int nextByte() {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    state &= 0xffffffff;
    return state & 0xff;
  }

  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelRgb(x, y, nextByte(), nextByte(), nextByte());
    }
  }
  return Uint8List.fromList(img.encodeJpg(image, quality: quality));
}

Uint8List steganographyTestAddJpegApp1Metadata(
  Uint8List jpeg,
  Uint8List payload,
) {
  if (jpeg.length < 2 || jpeg[0] != 0xff || jpeg[1] != 0xd8) {
    throw ArgumentError.value(jpeg, 'jpeg', 'Expected a JPEG SOI marker.');
  }
  final segmentLength = payload.length + 2;
  if (segmentLength > 0xffff) {
    throw ArgumentError.value(payload.length, 'payload', 'APP1 is too large.');
  }
  return Uint8List.fromList(<int>[
    0xff,
    0xd8,
    0xff,
    0xe1,
    segmentLength >> 8,
    segmentLength & 0xff,
    ...payload,
    ...jpeg.sublist(2),
  ]);
}

Uint8List steganographyTestRewriteSingleImagePayloadBlock({
  required Uint8List embeddedPng,
  required CryptoNativeKeyHandle locatorKey,
  required Uint8List replacementBlock,
}) {
  const imageMagicLength = 16;
  const imageNonceLength = 16;
  const imageHeaderLength = imageMagicLength + imageNonceLength + 4;
  final image = img.decodeImage(embeddedPng)!;
  final policyPositions = steganographyTestImagePolicyPositions(image);
  final protocol = SteganographyImageProtocolSuite(
    randomBytesSource: Uint8List.new,
    randomBoolSource: () => false,
  );
  final headerPositions = _steganographyTestImagePositions(
    image: image,
    protocol: protocol,
    locatorKey: locatorKey,
    purpose: 'image-header',
    count: imageHeaderLength * 8,
    excluded: Set<int>.from(policyPositions),
  );
  final header = steganographyTestReadImageLsbBytesAtPositions(
    image,
    imageHeaderLength,
    headerPositions,
  );
  final nonce = Uint8List.fromList(
    header.sublist(imageMagicLength, imageMagicLength + imageNonceLength),
  );
  steganographyTestWriteUint32(
    header,
    imageMagicLength + imageNonceLength,
    replacementBlock.length ^
        protocol.lengthMask(
          locatorSecret: locatorKey,
          nonce: nonce,
          width: image.width,
          height: image.height,
          locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        ),
  );
  steganographyTestWriteLsbBytesAtPositions(image, header, headerPositions);
  final payloadPositions = _steganographyTestImagePositions(
    image: image,
    protocol: protocol,
    locatorKey: locatorKey,
    purpose: 'image-payload',
    nonce: nonce,
    count: replacementBlock.length * 8,
    excluded: <int>{...policyPositions, ...headerPositions},
  );
  steganographyTestWriteLsbBytesAtPositions(
    image,
    replacementBlock,
    payloadPositions,
  );
  nonce.fillRange(0, nonce.length, 0);
  header.fillRange(0, header.length, 0);
  return Uint8List.fromList(img.encodePng(image));
}

List<int> _steganographyTestImagePositions({
  required img.Image image,
  required SteganographyImageProtocolSuite protocol,
  required CryptoNativeKeyHandle locatorKey,
  required String purpose,
  Uint8List? nonce,
  required int count,
  required Set<int> excluded,
}) {
  final total = image.width * image.height * 3;
  return RandomPositionSequence.withNativeSecretPermutation(
    total: total,
    count: count,
    excluded: excluded,
    createPermutation: (candidateCount) => protocol.positionSequence(
      locatorSecret: locatorKey,
      purpose: purpose,
      width: image.width,
      height: image.height,
      nonce: nonce,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      total: candidateCount,
      count: count,
    ),
  ).toList(growable: false);
}

Uint8List steganographyTestMutateOpaquePayloadBlock(Uint8List block) {
  const codec = SteganographyBlockCodec();
  final body = Uint8List.fromList(codec.bodyBytesView(block));
  if (body.isEmpty) {
    throw StateError('Unexpected empty Stego payload envelope.');
  }
  body[body.length ~/ 2] ^= 0x01;
  try {
    return codec.encode(body);
  } finally {
    body.fillRange(0, body.length, 0);
  }
}

Uint8List steganographyTestBuildLegacyJsonStegoBlock(String jsonText) {
  const magic = 'VSSG4';
  const checksumLength = 16;
  final jsonBytes = Uint8List.fromList(utf8.encode(jsonText));
  final prefix = Uint8List(5 + 4 + jsonBytes.length)
    ..setRange(0, 5, ascii.encode(magic));
  steganographyTestWriteUint32(prefix, 5, jsonBytes.length);
  prefix.setRange(9, prefix.length, jsonBytes);
  final checksum = sha256
      .convert(<int>[
        ...utf8.encode('cipher-vault/steganography/image/tamper-tail/v1'),
        0,
        ...prefix,
      ])
      .bytes
      .sublist(0, checksumLength);
  final output = Uint8List.fromList(<int>[...prefix, ...checksum]);
  jsonBytes.fillRange(0, jsonBytes.length, 0);
  prefix.fillRange(0, prefix.length, 0);
  return output;
}

int steganographyTestReadUint32BigEndian(List<int> bytes, int offset) {
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}

// Carrier saturated at the 0/255 channel extremes, used to prove LSB matching's
// ±1 nudges pick the only feasible boundary direction (0→1, 255→254) and stay
// reversible.
Uint8List steganographyTestMakeBoundaryPngCarrier({
  int width = 96,
  int height = 96,
}) {
  final image = img.Image(width: width, height: height);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      final v = ((x + y) & 1) == 0 ? 0 : 255;
      image.setPixelRgb(x, y, v, 255 - v, v);
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyTestMakePngHeaderOnly({
  required int width,
  required int height,
}) {
  final bytes = Uint8List(33);
  bytes.setRange(0, 8, const <int>[137, 80, 78, 71, 13, 10, 26, 10]);
  bytes[11] = 13;
  bytes.setRange(12, 16, ascii.encode('IHDR'));
  steganographyTestWriteUint32(bytes, 16, width);
  steganographyTestWriteUint32(bytes, 20, height);
  bytes[24] = 8;
  bytes[25] = 6;
  return bytes;
}

Uint8List steganographyTestMakeForgedGuardedPngCarrier() {
  final image = img.decodeImage(steganographyTestMakePngCarrier())!;
  steganographyTestWriteLsbBytesAtPositions(
    image,
    Uint8List.fromList(<int>[
      ...steganographyTestGuardedLocatorMarker(
        ToolboxSteganographyMediaKind.image,
      ),
      ...List<int>.filled(17, 0),
    ]),
    steganographyTestImagePolicyPositions(image),
  );
  return Uint8List.fromList(img.encodePng(image));
}

List<int> steganographyTestGuardedLocatorMarker(
  ToolboxSteganographyMediaKind mediaKind,
) {
  return <int>[
    ...ascii.encode(SteganographyWireFormat.locatorGuardedMagic),
    SteganographyWireFormat.locatorVersion,
    mediaKind.formatCode,
  ];
}

Uint8List steganographyTestWithLocatorHeaderByteXor(
  Uint8List pngBytes, {
  required int byteOffset,
}) {
  if (byteOffset < 0 || byteOffset >= 23) {
    throw RangeError.range(byteOffset, 0, 22, 'byteOffset');
  }
  final image = img.decodeImage(pngBytes)!;
  final positions = steganographyTestImagePolicyPositions(image);
  final header = steganographyTestReadImageLsbBytesAtPositions(
    image,
    23,
    positions,
  );
  header[byteOffset] ^= 1;
  steganographyTestWriteLsbBytesAtPositions(image, header, positions);
  return Uint8List.fromList(img.encodePng(image));
}

Uint8List steganographyTestWithInvalidImagePayloadLength(
  ToolboxSteganographyService service,
  Uint8List pngBytes,
  Uint8List locatorSecret,
) {
  const imageMagicLength = 16;
  const imageNonceLength = 16;
  const imageHeaderLength = imageMagicLength + imageNonceLength + 4;
  final image = img.decodeImage(pngBytes)!;
  final policyPositions = steganographyTestImagePolicyPositions(image);
  final headerSeed = service.stegoPrfForTesting(
    algorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    key: locatorSecret,
    domain: 'image-position-seed/image-header',
    context: Uint8List.fromList(<int>[
      ...steganographyTestUint32Bytes(image.width),
      ...steganographyTestUint32Bytes(image.height),
    ]),
    length: 64,
  );
  final headerPositions = service.selectPositionsForTesting(
    total: image.width * image.height * 3,
    count: imageHeaderLength * 8,
    seed: headerSeed,
    excluded: Set<int>.from(policyPositions),
  );
  final header = steganographyTestReadImageLsbBytesAtPositions(
    image,
    imageHeaderLength,
    headerPositions,
  );
  final nonce = header.sublist(
    imageMagicLength,
    imageMagicLength + imageNonceLength,
  );
  final lengthMask = service.stegoPrfForTesting(
    algorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    key: locatorSecret,
    domain: 'image-length',
    context: Uint8List.fromList(<int>[
      ...nonce,
      ...steganographyTestUint32Bytes(image.width),
      ...steganographyTestUint32Bytes(image.height),
    ]),
    length: 4,
  );
  header.setRange(
    imageMagicLength + imageNonceLength,
    imageHeaderLength,
    lengthMask,
  );
  steganographyTestWriteLsbBytesAtPositions(image, header, headerPositions);
  final output = Uint8List.fromList(img.encodePng(image));
  headerSeed.fillRange(0, headerSeed.length, 0);
  lengthMask.fillRange(0, lengthMask.length, 0);
  nonce.fillRange(0, nonce.length, 0);
  header.fillRange(0, header.length, 0);
  return output;
}

List<int> steganographyTestReadSequentialLsbBytes(
  Uint8List pngBytes,
  int byteCount,
) {
  final image = img.decodeImage(pngBytes)!;
  final output = Uint8List(byteCount);
  var bitIndex = 0;
  for (var y = 0; y < image.height && bitIndex < byteCount * 8; y += 1) {
    for (var x = 0; x < image.width && bitIndex < byteCount * 8; x += 1) {
      final pixel = image.getPixel(x, y);
      for (final channel in <int>[
        pixel.r.toInt(),
        pixel.g.toInt(),
        pixel.b.toInt(),
      ]) {
        if (bitIndex >= byteCount * 8) {
          return output;
        }
        output[bitIndex >> 3] |= (channel & 1) << (7 - (bitIndex & 7));
        bitIndex += 1;
      }
    }
  }
  return output;
}

List<int> steganographyTestReadPolicyLsbBytes(
  Uint8List pngBytes,
  int byteCount,
) {
  final image = img.decodeImage(pngBytes)!;
  return steganographyTestReadImageLsbBytesAtPositions(
    image,
    byteCount,
    steganographyTestImagePolicyPositions(image),
  );
}

Uint8List steganographyTestReadImageLsbBytesAtPositions(
  img.Image image,
  int byteCount,
  List<int> positions,
) {
  final output = Uint8List(byteCount);
  for (var bitIndex = 0; bitIndex < byteCount * 8; bitIndex += 1) {
    final position = positions[bitIndex];
    final pixelIndex = position ~/ 3;
    final channel = position % 3;
    final x = pixelIndex % image.width;
    final y = pixelIndex ~/ image.width;
    final pixel = image.getPixel(x, y);
    final value = switch (channel) {
      0 => pixel.r.toInt(),
      1 => pixel.g.toInt(),
      _ => pixel.b.toInt(),
    };
    if ((value & 1) != 0) {
      output[bitIndex >> 3] |= 1 << (7 - (bitIndex & 7));
    }
  }
  return output;
}

Uint8List steganographyTestMakeWavCarrier({int samples = 18000}) {
  final dataBytes = samples * 2;
  final totalBytes = 44 + dataBytes;
  final bytes = Uint8List(totalBytes);
  bytes.setRange(0, 4, ascii.encode('RIFF'));
  steganographyTestWriteUint32Little(bytes, 4, totalBytes - 8);
  bytes.setRange(8, 12, ascii.encode('WAVE'));
  bytes.setRange(12, 16, ascii.encode('fmt '));
  steganographyTestWriteUint32Little(bytes, 16, 16);
  steganographyTestWriteUint16Little(bytes, 20, 1);
  steganographyTestWriteUint16Little(bytes, 22, 1);
  steganographyTestWriteUint32Little(bytes, 24, 44100);
  steganographyTestWriteUint32Little(bytes, 28, 44100 * 2);
  steganographyTestWriteUint16Little(bytes, 32, 2);
  steganographyTestWriteUint16Little(bytes, 34, 16);
  bytes.setRange(36, 40, ascii.encode('data'));
  steganographyTestWriteUint32Little(bytes, 40, dataBytes);
  for (var index = 0; index < samples; index += 1) {
    final value = ((mathSin(index / 12) * 12000).round()) & 0xffff;
    final offset = 44 + (index * 2);
    bytes[offset] = value & 255;
    bytes[offset + 1] = (value >> 8) & 255;
  }
  return bytes;
}

Uint8List steganographyTestMakeMp4Carrier({
  int freePaddingBytes = 0,
  String majorBrand = 'isom',
  List<String> compatibleBrands = const <String>['isom', 'mp42'],
  List<String> handlerTypes = const <String>['soun', 'vide'],
  bool includeMoov = true,
  bool includeMdat = true,
}) {
  final ftypPayload = <int>[
    ...ascii.encode(majorBrand.padRight(4).substring(0, 4)),
    0,
    0,
    2,
    0,
    for (final brand in compatibleBrands)
      ...ascii.encode(brand.padRight(4).substring(0, 4)),
  ];
  final mdatPayload = List<int>.generate(2048, (index) => (index * 31) & 255);
  final freePayload = List<int>.generate(
    freePaddingBytes,
    (index) => (index * 17 + 23) & 255,
  );
  return Uint8List.fromList(<int>[
    ...steganographyTestMp4Box('ftyp', ftypPayload),
    if (includeMoov) ...steganographyTestMp4MovieBox(handlerTypes),
    if (freePaddingBytes > 0) ...steganographyTestMp4Box('free', freePayload),
    if (includeMdat) ...steganographyTestMp4Box('mdat', mdatPayload),
  ]);
}

Uint8List steganographyTestMakeMp4CarrierWithFreeBoxes({
  required int freeBoxCount,
  int freePaddingBytes = 4096,
}) {
  final ftypPayload = <int>[
    ...ascii.encode('isom'),
    0,
    0,
    2,
    0,
    ...ascii.encode('isom'),
    ...ascii.encode('mp42'),
  ];
  final builder = BytesBuilder(copy: false)
    ..add(steganographyTestMp4Box('ftyp', ftypPayload));
  builder.add(steganographyTestMp4MovieBox(const <String>['soun', 'vide']));
  final emptyFreeBox = steganographyTestMp4Box(
    'free',
    List<int>.filled(freePaddingBytes, 0),
  );
  for (var index = 0; index < freeBoxCount; index += 1) {
    builder.add(emptyFreeBox);
  }
  builder.add(steganographyTestMp4Box('mdat', const <int>[0x5a]));
  return builder.takeBytes();
}

int steganographyTestCountMp4TopLevelBoxes(Uint8List bytes) {
  var count = 0;
  var offset = 0;
  while (offset + 8 <= bytes.length) {
    final size =
        (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
    if (size < 8 || offset + size > bytes.length) {
      throw StateError('Invalid MP4 test carrier.');
    }
    count += 1;
    offset += size;
  }
  if (offset != bytes.length) {
    throw StateError('Invalid MP4 test carrier tail.');
  }
  return count;
}

void steganographyTestWriteMinimalWavHeader(Uint8List bytes) {
  if (bytes.length < 44 || bytes.length - 44 > 0xffffffff) {
    throw ArgumentError.value(bytes.length, 'bytes.length');
  }
  bytes.setRange(0, 4, ascii.encode('RIFF'));
  steganographyTestWriteUint32Little(bytes, 4, bytes.length - 8);
  bytes.setRange(8, 12, ascii.encode('WAVE'));
  bytes.setRange(12, 16, ascii.encode('fmt '));
  steganographyTestWriteUint32Little(bytes, 16, 16);
  steganographyTestWriteUint16Little(bytes, 20, 1);
  steganographyTestWriteUint16Little(bytes, 22, 1);
  steganographyTestWriteUint32Little(bytes, 24, 44100);
  steganographyTestWriteUint32Little(bytes, 28, 44100 * 2);
  steganographyTestWriteUint16Little(bytes, 32, 2);
  steganographyTestWriteUint16Little(bytes, 34, 16);
  bytes.setRange(36, 40, ascii.encode('data'));
  steganographyTestWriteUint32Little(bytes, 40, bytes.length - 44);
}

Uint8List steganographyTestMakeWavWithEmptyMetadataChunks(int chunkCount) {
  const fmtChunkBytes = 24;
  const dataChunkBytes = 10;
  final bytes = Uint8List(
    12 + (chunkCount * 8) + fmtChunkBytes + dataChunkBytes,
  );
  bytes.setRange(0, 4, ascii.encode('RIFF'));
  steganographyTestWriteUint32Little(bytes, 4, bytes.length - 8);
  bytes.setRange(8, 12, ascii.encode('WAVE'));
  var offset = 12;
  for (var index = 0; index < chunkCount; index += 1) {
    bytes.setRange(offset, offset + 4, ascii.encode('JUNK'));
    steganographyTestWriteUint32Little(bytes, offset + 4, 0);
    offset += 8;
  }
  bytes.setRange(offset, offset + 4, ascii.encode('fmt '));
  steganographyTestWriteUint32Little(bytes, offset + 4, 16);
  steganographyTestWriteUint16Little(bytes, offset + 8, 1);
  steganographyTestWriteUint16Little(bytes, offset + 10, 1);
  steganographyTestWriteUint32Little(bytes, offset + 12, 44100);
  steganographyTestWriteUint32Little(bytes, offset + 16, 44100 * 2);
  steganographyTestWriteUint16Little(bytes, offset + 20, 2);
  steganographyTestWriteUint16Little(bytes, offset + 22, 16);
  offset += fmtChunkBytes;
  bytes.setRange(offset, offset + 4, ascii.encode('data'));
  steganographyTestWriteUint32Little(bytes, offset + 4, 2);
  return bytes;
}

({int start, int end}) steganographyTestFirstMp4FreeDataRange(Uint8List bytes) {
  var offset = 0;
  while (offset + 8 <= bytes.length) {
    final size =
        (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
    final type = ascii.decode(bytes.sublist(offset + 4, offset + 8));
    if (type == 'free') {
      return (start: offset + 8, end: offset + size);
    }
    offset += size;
  }
  throw StateError('No free box in test carrier.');
}

List<int> steganographyTestMp4Box(String type, List<int> payload) {
  return <int>[
    ...steganographyTestUint32Bytes(8 + payload.length),
    ...ascii.encode(type),
    ...payload,
  ];
}

List<int> steganographyTestMp4MovieBox(List<String> handlerTypes) {
  for (final handlerType in handlerTypes) {
    if (handlerType.length != 4) {
      throw ArgumentError.value(handlerType, 'handlerTypes');
    }
  }
  return steganographyTestMp4Box('moov', <int>[
    for (final handlerType in handlerTypes)
      ...steganographyTestMp4Box(
        'trak',
        steganographyTestMp4Box(
          'mdia',
          steganographyTestMp4Box('hdlr', <int>[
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

List<int> steganographyTestUint32Bytes(int value) {
  return <int>[
    (value >> 24) & 255,
    (value >> 16) & 255,
    (value >> 8) & 255,
    value & 255,
  ];
}

void steganographyTestWriteUint16Little(
  Uint8List bytes,
  int offset,
  int value,
) {
  bytes[offset] = value & 255;
  bytes[offset + 1] = (value >> 8) & 255;
}

void steganographyTestWriteUint32Little(
  Uint8List bytes,
  int offset,
  int value,
) {
  bytes[offset] = value & 255;
  bytes[offset + 1] = (value >> 8) & 255;
  bytes[offset + 2] = (value >> 16) & 255;
  bytes[offset + 3] = (value >> 24) & 255;
}

void steganographyTestWriteUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 24) & 255;
  bytes[offset + 1] = (value >> 16) & 255;
  bytes[offset + 2] = (value >> 8) & 255;
  bytes[offset + 3] = value & 255;
}

List<int> steganographyTestImagePolicyPositions(img.Image image) {
  final totalPositions = image.width * image.height * 3;
  return steganographyTestSelectPositions(
    total: totalPositions,
    count: 23 * 8,
    seed: steganographyTestImagePolicyPositionSeed(image),
  );
}

Uint8List steganographyTestImagePolicyPositionSeed(img.Image image) {
  // Mirrors the canonical content-independent locator-header selector, which
  // keeps reversible LSB matching from moving the public header.
  final builder = BytesBuilder(copy: false)
    ..add(utf8.encode('cipher-vault/steganography/image/policy-positions/v1'))
    ..addByte(0)
    ..add(steganographyTestUint32Bytes(image.width))
    ..add(steganographyTestUint32Bytes(image.height));
  return Uint8List.fromList(sha256.convert(builder.takeBytes()).bytes);
}

void steganographyTestWriteLsbBytesAtPositions(
  img.Image image,
  Uint8List bytes,
  List<int> positions,
) {
  for (var bitIndex = 0; bitIndex < bytes.length * 8; bitIndex += 1) {
    steganographyTestSetImageLsbAtPosition(
      image,
      positions[bitIndex],
      steganographyTestBitAt(bytes, bitIndex),
    );
  }
}

void steganographyTestSetImageLsbAtPosition(
  img.Image image,
  int position,
  int bit,
) {
  final pixelIndex = position ~/ 3;
  final channel = position % 3;
  final x = pixelIndex % image.width;
  final y = pixelIndex ~/ image.width;
  final pixel = image.getPixel(x, y);
  final r = pixel.r.toInt();
  final g = pixel.g.toInt();
  final b = pixel.b.toInt();
  image.setPixelRgba(
    x,
    y,
    channel == 0 ? ((r & 0xfe) | bit) : r,
    channel == 1 ? ((g & 0xfe) | bit) : g,
    channel == 2 ? ((b & 0xfe) | bit) : b,
    pixel.a.toInt(),
  );
}

int steganographyTestBitAt(Uint8List bytes, int bitIndex) {
  return (bytes[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
}

List<int> steganographyTestSelectPositions({
  required int total,
  required int count,
  required Uint8List seed,
  Set<int> excluded = const <int>{},
}) {
  return ToolboxSteganographyService().selectPositionsForTesting(
    total: total,
    count: count,
    seed: seed,
    excluded: excluded,
  );
}

Uint8List steganographyTestFixedKeyFileBytes(int seed) {
  return Uint8List.fromList(
    List<int>.generate(
      ToolboxCryptoService.minKeyFileBytes,
      (index) => (seed + index * 23) & 255,
    ),
  );
}

double mathSin(double value) {
  // Small deterministic sine approximation is enough for a non-silent carrier.
  var x = value % 6.283185307179586;
  if (x > 3.141592653589793) {
    x -= 6.283185307179586;
  }
  return x - ((x * x * x) / 6) + ((x * x * x * x * x) / 120);
}

class SteganographyTestCountingToolboxCryptoService
    extends ToolboxCryptoService {
  final locatorStrengths = <ToolboxCryptoStrength>[];
  final locatorKeys = <CryptoNativeKeyHandle>[];

  @override
  CryptoNativeArgon2idKeyResult deriveSteganographyLocatorKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required ToolboxCryptoStrength strength,
    String purpose = 'cipher-vault/steganography/locator/root/v1',
    int length = 64,
  }) {
    locatorStrengths.add(strength);
    final result = deriveFastNativeTestSteganographyLocatorKey(
      credential: credential,
      keyFileBytes: keyFileBytes,
      salt: salt,
      strength: strength,
      purpose: purpose,
      length: length,
    );
    locatorKeys.add(result.key);
    return result;
  }
}

class SteganographyTestFastLocatorToolboxCryptoService
    extends ToolboxCryptoService {
  SteganographyTestFastLocatorToolboxCryptoService({super.onArgon2idInvocation})
    : _onArgon2idInvocation = onArgon2idInvocation;

  final void Function()? _onArgon2idInvocation;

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
      onInvocation: _onArgon2idInvocation,
    );
  }
}

class SteganographyTestClockAdvancingLocatorCryptoService
    extends SteganographyTestFastLocatorToolboxCryptoService {
  SteganographyTestClockAdvancingLocatorCryptoService({
    required this.onLocatorDerivation,
  });

  final void Function() onLocatorDerivation;

  @override
  CryptoNativeArgon2idKeyResult deriveSteganographyLocatorKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required ToolboxCryptoStrength strength,
    String purpose = 'cipher-vault/steganography/locator/root/v1',
    int length = 64,
  }) {
    onLocatorDerivation();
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
