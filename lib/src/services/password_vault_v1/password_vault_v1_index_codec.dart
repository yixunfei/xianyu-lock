import 'dart:convert';
import 'dart:typed_data';

import 'password_vault_v1_models.dart';

const _indexMagic = <int>[0x43, 0x56, 0x54, 0x31, 0x49, 0x44, 0x58, 0x31];
const _maximumIndexBytes = 8 * 1024 * 1024;
const _maximumRecords = 500;
const _maximumTitleBytes = 4 * 1024;
const _maximumUsernameBytes = 16 * 1024;
const _maximumUrlBytes = 16 * 1024;
const _maximumHintBytes = 8 * 1024;
const _maximumNotesBytes = 128 * 1024;

List<PasswordVaultV1RecordMetadata> decodePasswordVaultV1Index(
  Uint8List bytes,
) {
  if (bytes.length > _maximumIndexBytes) {
    throw const FormatException('Password Vault v1 index is too large.');
  }
  final reader = _PasswordVaultV1IndexReader(bytes);
  reader.expect(_indexMagic);
  final count = reader.length(_maximumRecords);
  final records = <PasswordVaultV1RecordMetadata>[];
  final identifiers = <String>{};
  for (var index = 0; index < count; index += 1) {
    final id = reader.bytes(16);
    final idKey = _hex(id);
    if (id.every((byte) => byte == 0) || !identifiers.add(idKey)) {
      throw const FormatException('Invalid Password Vault v1 record ID.');
    }
    final revision = reader.uint64();
    if (revision <= 0) {
      throw const FormatException('Invalid Password Vault v1 revision.');
    }
    final createdAt = _dateTime(reader.uint64());
    final updatedAt = _dateTime(reader.uint64());
    if (updatedAt.isBefore(createdAt)) {
      throw const FormatException('Invalid Password Vault v1 timestamps.');
    }
    records.add(
      PasswordVaultV1RecordMetadata.fromNative(
        id: id,
        revision: revision,
        createdAt: createdAt,
        updatedAt: updatedAt,
        title: reader.text(_maximumTitleBytes),
        username: reader.text(_maximumUsernameBytes),
        url: reader.text(_maximumUrlBytes),
        hint: reader.text(_maximumHintBytes),
        notes: reader.text(_maximumNotesBytes),
      ),
    );
  }
  reader.finish();
  return List<PasswordVaultV1RecordMetadata>.unmodifiable(records);
}

DateTime _dateTime(int unixMilliseconds) {
  if (unixMilliseconds <= 0) {
    throw const FormatException('Invalid Password Vault v1 timestamp.');
  }
  try {
    return DateTime.fromMillisecondsSinceEpoch(unixMilliseconds, isUtc: true);
  } on ArgumentError {
    throw const FormatException('Password Vault v1 timestamp is out of range.');
  }
}

String _hex(Uint8List bytes) {
  final output = StringBuffer();
  for (final byte in bytes) {
    output.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return output.toString();
}

final class _PasswordVaultV1IndexReader {
  _PasswordVaultV1IndexReader(this._bytes);

  final Uint8List _bytes;
  int _offset = 0;

  Uint8List bytes(int length) {
    if (length < 0 || _offset > _bytes.length - length) {
      throw const FormatException('Truncated Password Vault v1 index.');
    }
    final value = Uint8List.sublistView(_bytes, _offset, _offset + length);
    _offset += length;
    return value;
  }

  int uint32() {
    final value = bytes(4);
    return ByteData.sublistView(value).getUint32(0, Endian.little);
  }

  int uint64() {
    final value = bytes(8);
    return ByteData.sublistView(value).getUint64(0, Endian.little);
  }

  int length(int maximum) {
    final value = uint32();
    if (value > maximum) {
      throw const FormatException('Password Vault v1 length is out of range.');
    }
    return value;
  }

  int uint8() => bytes(1).single;

  String text(int maximumBytes) {
    final encoded = bytes(length(maximumBytes));
    try {
      return utf8.decode(encoded, allowMalformed: false);
    } on FormatException {
      throw const FormatException('Invalid UTF-8 in Password Vault v1 index.');
    }
  }

  void expect(List<int> expected) {
    final actual = bytes(expected.length);
    for (var index = 0; index < expected.length; index += 1) {
      if (actual[index] != expected[index]) {
        throw const FormatException('Invalid Password Vault v1 index magic.');
      }
    }
  }

  void finish() {
    if (_offset != _bytes.length) {
      throw const FormatException('Trailing Password Vault v1 index bytes.');
    }
  }
}
