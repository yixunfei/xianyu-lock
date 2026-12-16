import 'dart:convert';
import 'dart:typed_data';

import '../crypto_native/crypto_native_vault_jobs.dart';
import '../crypto_native/crypto_native_vault_jobs_stub.dart'
    if (dart.library.ffi) '../crypto_native/crypto_native_vault_v1_ffi.dart';

import '../crypto_native/crypto_native.dart';

enum PasswordVaultV1ImportSource { generic, chromium, firefox }

final class PasswordVaultV1ImportMapping {
  const PasswordVaultV1ImportMapping({
    this.titleColumn = -1,
    this.usernameColumn = -1,
    this.urlColumn = -1,
    this.hintColumn = -1,
    this.notesColumn = -1,
    this.passwordColumn = -1,
  });

  final int titleColumn;
  final int usernameColumn;
  final int urlColumn;
  final int hintColumn;
  final int notesColumn;
  final int passwordColumn;

  bool get hasPassword => passwordColumn >= 0;

  PasswordVaultV1ImportMapping copyWith({
    int? titleColumn,
    int? usernameColumn,
    int? urlColumn,
    int? hintColumn,
    int? notesColumn,
    int? passwordColumn,
  }) => PasswordVaultV1ImportMapping(
    titleColumn: titleColumn ?? this.titleColumn,
    usernameColumn: usernameColumn ?? this.usernameColumn,
    urlColumn: urlColumn ?? this.urlColumn,
    hintColumn: hintColumn ?? this.hintColumn,
    notesColumn: notesColumn ?? this.notesColumn,
    passwordColumn: passwordColumn ?? this.passwordColumn,
  );

  CryptoNativeVaultV1ImportMapping toNative() =>
      CryptoNativeVaultV1ImportMapping(
        titleColumn: titleColumn,
        usernameColumn: usernameColumn,
        urlColumn: urlColumn,
        hintColumn: hintColumn,
        notesColumn: notesColumn,
        passwordColumn: passwordColumn,
      );
}

final class PasswordVaultV1ImportPreviewRow {
  const PasswordVaultV1ImportPreviewRow({
    required this.title,
    required this.username,
    required this.url,
    required this.hint,
    required this.notes,
  });

  final String title;
  final String username;
  final String url;
  final String hint;
  final String notes;
}

final class PasswordVaultV1ImportPreview {
  const PasswordVaultV1ImportPreview({
    required this.delimiter,
    required this.source,
    required this.headers,
    required this.mapping,
    required this.totalRows,
    required this.usableRows,
    required this.invalidRows,
    required this.rows,
  });

  final int delimiter;
  final PasswordVaultV1ImportSource source;
  final List<String> headers;
  final PasswordVaultV1ImportMapping mapping;
  final int totalRows;
  final int usableRows;
  final int invalidRows;
  final List<PasswordVaultV1ImportPreviewRow> rows;
}

final class PasswordVaultV1ImportResult {
  const PasswordVaultV1ImportResult({
    required this.imported,
    required this.duplicates,
    required this.invalid,
  });

  final int imported;
  final int duplicates;
  final int invalid;
}

final class PasswordVaultV1ImportPlan {
  PasswordVaultV1ImportPlan._(this._native);

  final CryptoNativeVaultV1ImportPlan _native;

  static Future<PasswordVaultV1ImportPlan> fromPathAsync(String path) async =>
      PasswordVaultV1ImportPlan._(
        await CryptoNativeVaultV1Ffi.importPlan(path),
      );

  Future<PasswordVaultV1ImportPreview> previewAsync([
    PasswordVaultV1ImportMapping mapping = const PasswordVaultV1ImportMapping(),
  ]) async => decodePasswordVaultV1ImportPreview(
    await (_native as CryptoNativeVaultAsyncImportPlan).previewAsync(
      mapping.toNative(),
    ),
  );

  static PasswordVaultV1ImportPlan fromPath(String path) =>
      PasswordVaultV1ImportPlan._(
        CryptoNative.createPasswordVaultV1ImportPlan(path: path),
      );

  PasswordVaultV1ImportPreview preview([
    PasswordVaultV1ImportMapping mapping = const PasswordVaultV1ImportMapping(),
  ]) => decodePasswordVaultV1ImportPreview(
    _native.previewBytes(mapping.toNative()),
  );

  CryptoNativeVaultV1ImportPlan get nativePlan => _native;

  void dispose() => _native.dispose();
}

PasswordVaultV1ImportPreview decodePasswordVaultV1ImportPreview(
  Uint8List bytes,
) {
  final reader = _ImportPreviewReader(bytes);
  reader.expect(const <int>[0x43, 0x56, 0x54, 0x31, 0x49, 0x4d, 0x50, 0x31]);
  final delimiter = reader.uint8();
  final source = switch (reader.uint8()) {
    0 => PasswordVaultV1ImportSource.generic,
    1 => PasswordVaultV1ImportSource.chromium,
    2 => PasswordVaultV1ImportSource.firefox,
    _ => throw const FormatException('Invalid password import source.'),
  };
  reader.expect(const <int>[0, 0]);
  final headerCount = reader.length(64);
  final mapping = PasswordVaultV1ImportMapping(
    titleColumn: reader.int32(),
    usernameColumn: reader.int32(),
    urlColumn: reader.int32(),
    hintColumn: reader.int32(),
    notesColumn: reader.int32(),
    passwordColumn: reader.int32(),
  );
  final totalRows = reader.length(500);
  final usableRows = reader.length(500);
  final invalidRows = reader.length(500);
  final previewCount = reader.length(20);
  final headers = List<String>.generate(
    headerCount,
    (_) => reader.text(256),
    growable: false,
  );
  _validateMapping(mapping, headers.length);
  final rows = List<PasswordVaultV1ImportPreviewRow>.generate(
    previewCount,
    (_) => PasswordVaultV1ImportPreviewRow(
      title: reader.text(512),
      username: reader.text(512),
      url: reader.text(512),
      hint: reader.text(512),
      notes: reader.text(512),
    ),
    growable: false,
  );
  reader.finish();
  if (usableRows + invalidRows != totalRows || previewCount > usableRows) {
    throw const FormatException('Invalid password import preview counts.');
  }
  return PasswordVaultV1ImportPreview(
    delimiter: delimiter,
    source: source,
    headers: List<String>.unmodifiable(headers),
    mapping: mapping,
    totalRows: totalRows,
    usableRows: usableRows,
    invalidRows: invalidRows,
    rows: List<PasswordVaultV1ImportPreviewRow>.unmodifiable(rows),
  );
}

void _validateMapping(PasswordVaultV1ImportMapping mapping, int columns) {
  final used = <int>{};
  for (final value in <int>[
    mapping.titleColumn,
    mapping.usernameColumn,
    mapping.urlColumn,
    mapping.hintColumn,
    mapping.notesColumn,
    mapping.passwordColumn,
  ]) {
    if (value < -1 || value >= columns || (value >= 0 && !used.add(value))) {
      throw const FormatException('Invalid password import column mapping.');
    }
  }
}

final class _ImportPreviewReader {
  _ImportPreviewReader(this._bytes);

  final Uint8List _bytes;
  int _offset = 0;

  Uint8List bytes(int length) {
    if (length < 0 || _offset > _bytes.length - length) {
      throw const FormatException('Truncated password import preview.');
    }
    final output = Uint8List.sublistView(_bytes, _offset, _offset + length);
    _offset += length;
    return output;
  }

  int uint8() => bytes(1).single;

  int int32() => ByteData.sublistView(bytes(4)).getInt32(0, Endian.little);

  int uint32() => ByteData.sublistView(bytes(4)).getUint32(0, Endian.little);

  int length(int maximum) {
    final value = uint32();
    if (value > maximum) {
      throw const FormatException('Password import preview length is invalid.');
    }
    return value;
  }

  String text(int maximumBytes) {
    final encoded = bytes(length(maximumBytes));
    return utf8.decode(encoded, allowMalformed: false);
  }

  void expect(List<int> expected) {
    final actual = bytes(expected.length);
    for (var index = 0; index < expected.length; index += 1) {
      if (actual[index] != expected[index]) {
        throw const FormatException('Invalid password import preview magic.');
      }
    }
  }

  void finish() {
    if (_offset != _bytes.length) {
      throw const FormatException('Trailing password import preview bytes.');
    }
  }
}
