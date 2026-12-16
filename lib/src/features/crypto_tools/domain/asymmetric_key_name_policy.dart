import 'asymmetric_key_repository_models.dart';

abstract final class ToolboxAsymmetricKeyNamePolicy {
  static const int maximumRunes = 80;
  static final RegExp _whitespace = RegExp(r'\s+');

  static String normalize(String value) {
    return value.trim().replaceAll(_whitespace, ' ');
  }

  static bool isValid(String value) {
    final normalized = normalize(value);
    return normalized.isNotEmpty &&
        normalized.runes.length <= maximumRunes &&
        !normalized.runes.any((rune) => rune < 0x20 || rune == 0x7f);
  }

  static bool namesEqual(String left, String right) {
    return normalize(left).toLowerCase() == normalize(right).toLowerCase();
  }

  static bool conflicts(
    Iterable<ToolboxAsymmetricKeyRecord> records,
    String candidate, {
    String? excludingFingerprint,
  }) {
    return records.any(
      (record) =>
          record.fingerprint != excludingFingerprint &&
          namesEqual(record.displayName, candidate),
    );
  }

  static String suggest(
    Iterable<ToolboxAsymmetricKeyRecord> records,
    String requestedName,
  ) {
    final normalized = normalize(requestedName);
    final base = normalized.isEmpty ? 'Managed key' : normalized;
    final names = records
        .map((record) => normalize(record.displayName).toLowerCase())
        .toSet();
    for (var ordinal = 2; ordinal <= names.length + 2; ordinal += 1) {
      final suffix = ' ($ordinal)';
      final candidate = '${_truncateForSuffix(base, suffix)}$suffix';
      if (!names.contains(candidate.toLowerCase())) {
        return candidate;
      }
    }
    throw StateError('Unable to suggest a managed key name.');
  }

  static String _truncateForSuffix(String value, String suffix) {
    final allowedRunes = maximumRunes - suffix.runes.length;
    return String.fromCharCodes(value.runes.take(allowedRunes));
  }
}
