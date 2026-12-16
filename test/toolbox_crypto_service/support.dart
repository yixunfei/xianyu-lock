import 'dependencies.dart';

Uint8List cryptoServiceTestFixedKeyFileBytes(int seed) {
  return Uint8List.fromList(
    List<int>.generate(
      ToolboxCryptoService.minKeyFileBytes,
      (index) => (seed + index * 17) & 255,
    ),
  );
}

void cryptoServiceTestExpectOpaqueV1Envelope(
  Uint8List bytes, {
  required Iterable<String> hiddenText,
}) {
  expect(utf8.decode(bytes.sublist(0, 8)), 'CVTENC01');
  expect(bytes[8], ToolboxCryptoService.formatVersion);
  expect(() => jsonDecode(utf8.decode(bytes)), throwsA(anything));
  final lossyText = utf8.decode(bytes, allowMalformed: true);
  for (final text in hiddenText) {
    expect(lossyText, isNot(contains(text)));
  }
}

Uint8List cryptoServiceTestCopyWithUint32(
  Uint8List bytes,
  int offset,
  int value,
) {
  final output = Uint8List.fromList(bytes);
  output[offset] = (value >> 24) & 255;
  output[offset + 1] = (value >> 16) & 255;
  output[offset + 2] = (value >> 8) & 255;
  output[offset + 3] = value & 255;
  return output;
}

int cryptoServiceTestOpaqueMetadataLengthOffset(Uint8List bytes) {
  var offset = 8 + 1 + 12;
  final saltLength = bytes[offset];
  offset += 1 + saltLength;
  final nonceLength = bytes[offset];
  offset += 1 + nonceLength;
  return offset;
}

Map<String, Object?> cryptoServiceTestJsonMapFromText(String text) {
  final decoded = jsonDecode(text) as Map<String, dynamic>;
  return decoded.cast<String, Object?>();
}
