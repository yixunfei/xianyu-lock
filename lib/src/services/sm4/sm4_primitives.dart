import 'dart:typed_data';

import 'sm4_constants.dart';

abstract final class Sm4Primitives {
  static const int wordMask = 0xffffffff;
  static final List<Uint32List> _linearTables = _buildLinearTables();

  static int keyTransform(int value) {
    final substituted = _substitute(value);
    return (substituted ^
            _rotateLeft32(substituted, 13) ^
            _rotateLeft32(substituted, 23)) &
        wordMask;
  }

  static int roundTransform(int value) {
    return (_linearTables[0][(value >> 24) & 0xff] ^
            _linearTables[1][(value >> 16) & 0xff] ^
            _linearTables[2][(value >> 8) & 0xff] ^
            _linearTables[3][value & 0xff]) &
        wordMask;
  }

  static int readUint32Be(Uint8List bytes, int offset) {
    return ((bytes[offset] << 24) |
            (bytes[offset + 1] << 16) |
            (bytes[offset + 2] << 8) |
            bytes[offset + 3]) &
        wordMask;
  }

  static void writeUint32Be(Uint8List bytes, int offset, int value) {
    bytes[offset] = (value >> 24) & 0xff;
    bytes[offset + 1] = (value >> 16) & 0xff;
    bytes[offset + 2] = (value >> 8) & 0xff;
    bytes[offset + 3] = value & 0xff;
  }

  static int _substitute(int value) {
    return ((Sm4Constants.sBox[(value >> 24) & 0xff] << 24) |
            (Sm4Constants.sBox[(value >> 16) & 0xff] << 16) |
            (Sm4Constants.sBox[(value >> 8) & 0xff] << 8) |
            Sm4Constants.sBox[value & 0xff]) &
        wordMask;
  }

  static int _linearTransform(int value) {
    return (value ^
            _rotateLeft32(value, 2) ^
            _rotateLeft32(value, 10) ^
            _rotateLeft32(value, 18) ^
            _rotateLeft32(value, 24)) &
        wordMask;
  }

  static int _rotateLeft32(int value, int distance) {
    return ((value << distance) | (value >> (32 - distance))) & wordMask;
  }

  static List<Uint32List> _buildLinearTables() {
    final tables = List<Uint32List>.generate(
      4,
      (_) => Uint32List(256),
      growable: false,
    );
    for (var input = 0; input < 256; input += 1) {
      final substituted = Sm4Constants.sBox[input];
      for (var byteIndex = 0; byteIndex < 4; byteIndex += 1) {
        tables[byteIndex][input] = _linearTransform(
          substituted << (24 - byteIndex * 8),
        );
      }
    }
    return tables;
  }
}
