import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_models.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_record_query.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('searches all non-secret record fields', () {
    final records = <PasswordVaultV1RecordMetadata>[
      _record(1, title: 'Mail', username: 'alice@example.test'),
      _record(2, title: 'Bank', url: 'https://bank.example'),
      _record(3, title: 'Cloud', notes: 'recovery account'),
    ];

    expect(
      queryPasswordVaultV1Records(
        records: records,
        query: 'bank.example',
        sort: PasswordVaultV1RecordSort.labelAscending,
      ).map((record) => record.id.first),
      <int>[2],
    );
    expect(
      queryPasswordVaultV1Records(
        records: records,
        query: 'password value',
        sort: PasswordVaultV1RecordSort.labelAscending,
      ),
      isEmpty,
    );
  });

  test('sorts deterministically by label and timestamps', () {
    final records = <PasswordVaultV1RecordMetadata>[
      _record(3, title: 'Charlie', created: 10, updated: 20),
      _record(2, title: 'Bravo', created: 30, updated: 40),
      _record(1, title: 'Alpha', created: 20, updated: 40),
    ];

    expect(
      queryPasswordVaultV1Records(
        records: records,
        query: '',
        sort: PasswordVaultV1RecordSort.labelAscending,
      ).map((record) => record.id.first),
      <int>[1, 2, 3],
    );
    expect(
      queryPasswordVaultV1Records(
        records: records,
        query: '',
        sort: PasswordVaultV1RecordSort.updatedDescending,
      ).map((record) => record.id.first),
      <int>[1, 2, 3],
    );
    expect(
      queryPasswordVaultV1Records(
        records: records,
        query: '',
        sort: PasswordVaultV1RecordSort.createdDescending,
      ).map((record) => record.id.first),
      <int>[2, 1, 3],
    );
  });
}

PasswordVaultV1RecordMetadata _record(
  int id, {
  int created = 10,
  int updated = 10,
  String title = '',
  String username = '',
  String url = '',
  String hint = '',
  String notes = '',
}) => PasswordVaultV1RecordMetadata(
  id: Uint8List.fromList(<int>[id, ...List<int>.filled(15, 0)]),
  revision: 1,
  createdAt: DateTime.fromMillisecondsSinceEpoch(created, isUtc: true),
  updatedAt: DateTime.fromMillisecondsSinceEpoch(updated, isUtc: true),
  title: title,
  username: username,
  url: url,
  hint: hint,
  notes: notes,
);
