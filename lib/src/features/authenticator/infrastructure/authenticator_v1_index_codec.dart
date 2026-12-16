import 'dart:typed_data';

const List<int> _magic = <int>[0x43, 0x56, 0x54, 0x41, 0x55, 0x54, 0x4e, 0x31];
const int _headerBytes = 12;
const int _recordBytes = 57;

final class AuthenticatorV1IndexEntry {
  AuthenticatorV1IndexEntry({
    required Uint8List id,
    required this.revision,
    required this.accountType,
    required this.algorithmId,
    required this.digits,
    required this.movingFactor,
    required this.createdAtUnixMicros,
    required this.updatedAtUnixMicros,
    required this.fieldPresence,
  }) : _id = Uint8List.fromList(id);

  final Uint8List _id;
  final int revision;
  final int accountType;
  final int algorithmId;
  final int digits;
  final int movingFactor;
  final int createdAtUnixMicros;
  final int updatedAtUnixMicros;
  final int fieldPresence;

  Uint8List get id => Uint8List.fromList(_id);

  bool get hasIssuer => (fieldPresence & 0x01) != 0;

  bool get hasAccountName => (fieldPresence & 0x02) != 0;
}

List<AuthenticatorV1IndexEntry> decodeAuthenticatorV1Index(Uint8List bytes) {
  if (bytes.length < _headerBytes || !_matchesMagic(bytes)) {
    throw const FormatException('Authenticator native index is invalid.');
  }
  final data = ByteData.sublistView(bytes);
  final count = data.getUint32(8, Endian.little);
  final expectedLength = _headerBytes + count * _recordBytes;
  if (count > 500 || bytes.length != expectedLength) {
    throw const FormatException(
      'Authenticator native index length is invalid.',
    );
  }
  final records = <AuthenticatorV1IndexEntry>[];
  var offset = _headerBytes;
  for (var index = 0; index < count; index += 1) {
    final id = Uint8List.fromList(bytes.sublist(offset, offset + 16));
    offset += 16;
    final revision = data.getUint64(offset, Endian.little);
    offset += 8;
    final accountType = data.getUint8(offset);
    offset += 1;
    final algorithmId = data.getUint32(offset, Endian.little);
    offset += 4;
    final digits = data.getUint8(offset);
    offset += 1;
    if (data.getUint16(offset, Endian.little) != 0) {
      throw const FormatException(
        'Authenticator native index padding is invalid.',
      );
    }
    offset += 2;
    final movingFactor = data.getUint64(offset, Endian.little);
    offset += 8;
    final createdAt = data.getUint64(offset, Endian.little);
    offset += 8;
    final updatedAt = data.getUint64(offset, Endian.little);
    offset += 8;
    final fieldPresence = data.getUint8(offset);
    offset += 1;
    if (id.every((byte) => byte == 0) ||
        revision <= 0 ||
        accountType > 1 ||
        fieldPresence & ~0x03 != 0 ||
        fieldPresence & 0x02 == 0) {
      throw const FormatException(
        'Authenticator native index record is invalid.',
      );
    }
    records.add(
      AuthenticatorV1IndexEntry(
        id: id,
        revision: revision,
        accountType: accountType,
        algorithmId: algorithmId,
        digits: digits,
        movingFactor: movingFactor,
        createdAtUnixMicros: createdAt,
        updatedAtUnixMicros: updatedAt,
        fieldPresence: fieldPresence,
      ),
    );
  }
  return List<AuthenticatorV1IndexEntry>.unmodifiable(records);
}

bool _matchesMagic(Uint8List bytes) {
  for (var index = 0; index < _magic.length; index += 1) {
    if (bytes[index] != _magic[index]) {
      return false;
    }
  }
  return true;
}
