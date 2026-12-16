import 'dart:math' as math;
import 'dart:typed_data';

import '../domain/steganography_models.dart';

Uint8List encodeUint32BigEndian(int value) {
  if (value < 0 || value > 0xffffffff) {
    throw const ToolboxSteganographyException('Payload is too large.');
  }
  return Uint8List.fromList(<int>[
    (value >> 24) & 255,
    (value >> 16) & 255,
    (value >> 8) & 255,
    value & 255,
  ]);
}

int readUint16LittleEndian(List<int> bytes, int offset) {
  if (offset < 0 || offset + 2 > bytes.length) {
    throw const ToolboxSteganographyException('Payload length is missing.');
  }
  return bytes[offset] | (bytes[offset + 1] << 8);
}

int readUint32LittleEndian(List<int> bytes, int offset) {
  if (offset < 0 || offset + 4 > bytes.length) {
    throw const ToolboxSteganographyException('Payload length is missing.');
  }
  return bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24);
}

int readUint64BigEndian(List<int> bytes, int offset) {
  if (offset < 0 || offset + 8 > bytes.length) {
    throw const ToolboxSteganographyException('Payload length is missing.');
  }
  var value = 0;
  for (var index = 0; index < 8; index += 1) {
    value = (value << 8) | bytes[offset + index];
  }
  return value;
}

Uint8List encodeUint64BigEndian(int value) {
  return Uint8List.fromList(
    List<int>.generate(8, (index) => (value >> ((7 - index) * 8)) & 255),
  );
}

int readUint32BigEndian(List<int> bytes, int offset) {
  if (offset < 0 || offset + 4 > bytes.length) {
    throw const ToolboxSteganographyException('Payload length is missing.');
  }
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}

bool startsWithBytes(List<int> bytes, List<int> prefix) {
  return bytes.length >= prefix.length && rangeEqualsBytes(bytes, 0, prefix);
}

bool rangeEqualsBytes(List<int> bytes, int offset, List<int> expected) {
  if (offset < 0 || offset + expected.length > bytes.length) {
    return false;
  }
  for (var i = 0; i < expected.length; i += 1) {
    if (bytes[offset + i] != expected[i]) {
      return false;
    }
  }
  return true;
}

bool constantTimeBytesEqual(List<int> a, List<int> b) {
  var diff = a.length ^ b.length;
  final maxLength = math.max(a.length, b.length);
  for (var index = 0; index < maxLength; index += 1) {
    final left = index < a.length ? a[index] : 0;
    final right = index < b.length ? b[index] : 0;
    diff |= left ^ right;
  }
  return diff == 0;
}

String hexBytes(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}
