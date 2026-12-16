import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_index_codec.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('decodes v1 authenticated display metadata', () {
    final bytes = _index(
      createdAt: 1700000000000,
      updatedAt: 1700000000123,
      title: 'Example',
      username: 'alice@example.test',
      url: 'https://example.test',
      hint: 'work',
      notes: 'Primary login',
    );

    final record = decodePasswordVaultV1Index(bytes).single;
    expect(record.revision, 7);
    expect(record.createdAt.toUtc().millisecondsSinceEpoch, 1700000000000);
    expect(record.updatedAt.toUtc().millisecondsSinceEpoch, 1700000000123);
    expect(record.title, 'Example');
    expect(record.username, 'alice@example.test');
    expect(record.url, 'https://example.test');
    expect(record.hint, 'work');
    expect(record.notes, 'Primary login');
    expect(record.hasTitle, isTrue);
    expect(record.hasNotes, isTrue);
  });

  test('rejects old index magic and invalid timestamp ordering', () {
    final oldMagic = _index(createdAt: 10, updatedAt: 10, magicSuffix: 0x33);
    expect(() => decodePasswordVaultV1Index(oldMagic), throwsFormatException);
    expect(
      () => decodePasswordVaultV1Index(_index(createdAt: 20, updatedAt: 10)),
      throwsFormatException,
    );
  });
}

Uint8List _index({
  required int createdAt,
  required int updatedAt,
  String title = '',
  String username = '',
  String url = '',
  String hint = '',
  String notes = '',
  int magicSuffix = 0x31,
}) {
  final output = BytesBuilder(copy: false)
    ..add(<int>[0x43, 0x56, 0x54, 0x31, 0x49, 0x44, 0x58, magicSuffix])
    ..add(_uint32(1))
    ..add(<int>[1, ...List<int>.filled(15, 0)])
    ..add(_uint64(7))
    ..add(_uint64(createdAt))
    ..add(_uint64(updatedAt));
  for (final value in <String>[title, username, url, hint, notes]) {
    final encoded = utf8.encode(value);
    output
      ..add(_uint32(encoded.length))
      ..add(encoded);
  }
  return output.takeBytes();
}

Uint8List _uint32(int value) =>
    (ByteData(4)..setUint32(0, value, Endian.little)).buffer.asUint8List();

Uint8List _uint64(int value) =>
    (ByteData(8)..setUint64(0, value, Endian.little)).buffer.asUint8List();
