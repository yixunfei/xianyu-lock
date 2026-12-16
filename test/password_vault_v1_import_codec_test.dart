import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_import.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('import preview decoder rejects password column aliasing metadata', () {
    final bytes = _previewBytes(mapping: const <int>[0, 1, 2, -1, -1, 0]);
    expect(
      () => decodePasswordVaultV1ImportPreview(bytes),
      throwsFormatException,
    );
  });

  test('import preview decoder accepts unmapped generic headers', () {
    final preview = decodePasswordVaultV1ImportPreview(
      _previewBytes(mapping: const <int>[-1, -1, -1, -1, -1, -1]),
    );
    expect(preview.source, PasswordVaultV1ImportSource.generic);
    expect(preview.mapping.hasPassword, isFalse);
    expect(preview.headers, const <String>['account', 'secret', 'site']);
    expect(preview.rows, isEmpty);
  });
}

Uint8List _previewBytes({required List<int> mapping}) {
  final builder = BytesBuilder(copy: false)
    ..add(const <int>[0x43, 0x56, 0x54, 0x31, 0x49, 0x4d, 0x50, 0x31])
    ..add(const <int>[44, 0, 0, 0])
    ..add(_uint32(3));
  for (final value in mapping) {
    builder.add(_int32(value));
  }
  builder
    ..add(_uint32(1))
    ..add(_uint32(0))
    ..add(_uint32(1))
    ..add(_uint32(0));
  for (final header in const <String>['account', 'secret', 'site']) {
    final encoded = utf8.encode(header);
    builder
      ..add(_uint32(encoded.length))
      ..add(encoded);
  }
  return builder.takeBytes();
}

Uint8List _uint32(int value) =>
    Uint8List(4)..buffer.asByteData().setUint32(0, value, Endian.little);

Uint8List _int32(int value) =>
    Uint8List(4)..buffer.asByteData().setInt32(0, value, Endian.little);
