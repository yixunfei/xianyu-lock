import 'password_vault_v1_models.dart';

enum PasswordVaultV1RecordSort {
  labelAscending,
  updatedDescending,
  createdDescending,
}

/// Pure in-memory query policy for authenticated unlocked display metadata.
/// Record passwords never participate because they remain opaque Rust handles.
List<PasswordVaultV1RecordMetadata> queryPasswordVaultV1Records({
  required Iterable<PasswordVaultV1RecordMetadata> records,
  required String query,
  required PasswordVaultV1RecordSort sort,
}) {
  final normalizedQuery = query.trim().toLowerCase();
  final matches = records
      .where(
        (record) =>
            normalizedQuery.isEmpty || _matches(record, normalizedQuery),
      )
      .toList(growable: false);
  matches.sort((left, right) {
    final primary = switch (sort) {
      PasswordVaultV1RecordSort.labelAscending => _compareText(
        left.displayLabel,
        right.displayLabel,
      ),
      PasswordVaultV1RecordSort.updatedDescending => right.updatedAt.compareTo(
        left.updatedAt,
      ),
      PasswordVaultV1RecordSort.createdDescending => right.createdAt.compareTo(
        left.createdAt,
      ),
    };
    return primary != 0 ? primary : _compareRecordId(left, right);
  });
  return List<PasswordVaultV1RecordMetadata>.unmodifiable(matches);
}

bool _matches(PasswordVaultV1RecordMetadata record, String query) => <String>[
  record.title,
  record.username,
  record.url,
  record.hint,
  record.notes,
].any((value) => value.toLowerCase().contains(query));

int _compareText(String left, String right) =>
    left.toLowerCase().compareTo(right.toLowerCase());

int _compareRecordId(
  PasswordVaultV1RecordMetadata left,
  PasswordVaultV1RecordMetadata right,
) {
  final leftId = left.id;
  final rightId = right.id;
  for (var index = 0; index < leftId.length; index += 1) {
    final comparison = leftId[index].compareTo(rightId[index]);
    if (comparison != 0) {
      return comparison;
    }
  }
  return 0;
}
