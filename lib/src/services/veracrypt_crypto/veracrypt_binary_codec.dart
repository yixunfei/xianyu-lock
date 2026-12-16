import 'dart:typed_data';

abstract final class VeraCryptBinaryCodec {
  static int readBeUint16(Uint8List bytes, int offset) {
    return (bytes[offset] << 8) | bytes[offset + 1];
  }

  static int readBeUint32(Uint8List bytes, int offset) {
    return ((bytes[offset] << 24) |
            (bytes[offset + 1] << 16) |
            (bytes[offset + 2] << 8) |
            bytes[offset + 3]) &
        0xffffffff;
  }

  // Read positive high/low halves separately to avoid signed shift overflow.
  static int readBeUint64(Uint8List bytes, int offset) {
    var hi = 0;
    var lo = 0;
    for (var i = 0; i < 4; i += 1) {
      hi = (hi << 8) | bytes[offset + i];
    }
    for (var i = 4; i < 8; i += 1) {
      lo = (lo << 8) | bytes[offset + i];
    }
    return hi * 0x100000000 + lo;
  }

  static void writeBeUint16(Uint8List bytes, int offset, int value) {
    bytes[offset] = (value >> 8) & 0xff;
    bytes[offset + 1] = value & 0xff;
  }

  static void writeBeUint32(Uint8List bytes, int offset, int value) {
    bytes[offset] = (value >> 24) & 0xff;
    bytes[offset + 1] = (value >> 16) & 0xff;
    bytes[offset + 2] = (value >> 8) & 0xff;
    bytes[offset + 3] = value & 0xff;
  }

  static void writeBeUint64(Uint8List bytes, int offset, int value) {
    for (var i = 7; i >= 0; i -= 1) {
      bytes[offset + i] = value & 0xff;
      value >>= 8;
    }
  }

  static void writeLeUint64(Uint8List bytes, int offset, int value) {
    for (var i = 0; i < 8; i += 1) {
      bytes[offset + i] = value & 0xff;
      value >>= 8;
    }
  }
}
