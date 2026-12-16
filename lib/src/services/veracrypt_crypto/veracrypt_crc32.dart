import 'dart:typed_data';

final class VeraCryptCrc32 {
  const VeraCryptCrc32();

  static final List<int> _table = _buildTable();

  int compute(Uint8List bytes) {
    var crc = 0xffffffff;
    for (final byte in bytes) {
      crc = update(byte, crc);
    }
    return (crc ^ 0xffffffff) & 0xffffffff;
  }

  int update(int byte, int crc) {
    return ((crc >> 8) ^ _table[(crc ^ byte) & 0xff]) & 0xffffffff;
  }

  static List<int> _buildTable() {
    return List<int>.generate(256, (index) {
      var crc = index;
      for (var i = 0; i < 8; i += 1) {
        crc = (crc & 1) == 1 ? (crc >> 1) ^ 0xedb88320 : crc >> 1;
      }
      return crc & 0xffffffff;
    });
  }
}
