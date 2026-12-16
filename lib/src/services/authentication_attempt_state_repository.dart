import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'cipher_vault_settings_store.dart';

abstract interface class AuthenticationAttemptStateStore {
  Future<Map<String, Object?>> readNamespace(String namespace);

  Future<void> writeNamespace(String namespace, Map<String, Object?> records);
}

/// Persists bounded authentication-throttle state in app-private storage and,
/// when enabled, mirrors it to platform-protected storage.
final class AuthenticationAttemptStateRepository
    implements AuthenticationAttemptStateStore {
  AuthenticationAttemptStateRepository({
    CipherVaultSettingsStore? fileStore,
    FlutterSecureStorage? secureStorage,
  }) : _fileStore =
           fileStore ??
           CipherVaultSettingsStore(
             slotNamePrefix: 'cipher_vault_auth_attempts',
           ),
       _secureStorage =
           secureStorage ??
           const FlutterSecureStorage(
             aOptions: AndroidOptions(
               resetOnError: false,
               migrateWithBackup: true,
             ),
           );

  static final AuthenticationAttemptStateRepository shared =
      AuthenticationAttemptStateRepository();

  static const String _secureStorageKey =
      'cipher_vault.authentication_attempts.v1';
  static const int _maximumNamespaces = 8;
  static const int _maximumRecordsPerNamespace = 128;

  final CipherVaultSettingsStore _fileStore;
  final FlutterSecureStorage _secureStorage;
  Future<void> _tail = Future<void>.value();
  Map<String, Object?>? _state;
  bool _usePlatformSecureStorage = false;

  bool get usePlatformSecureStorage => _usePlatformSecureStorage;

  @override
  Future<Map<String, Object?>> readNamespace(String namespace) async {
    await _tail;
    await _ensureLoaded();
    final namespaces = _namespaces(_state!);
    return _copyRecordMap(namespaces[namespace]);
  }

  @override
  Future<void> writeNamespace(String namespace, Map<String, Object?> records) =>
      _serialize(() async {
        _validateNamespace(namespace);
        _validateRecords(records);
        await _ensureLoaded();
        final next = _copyState(_state!);
        final namespaces = _namespaces(next);
        namespaces[namespace] = _copyRecordMap(records);
        _pruneState(next);
        await _persist(next);
        _state = next;
      });

  /// Migrates before changing the active mirror mode, so toggling cannot clear
  /// a live lockout or failure history.
  Future<void> configurePlatformSecureStorage(bool enabled) =>
      _serialize(() async {
        final fileState = await _readFileState();
        final secureState = await _readSecureState();
        final merged = _mergeStates(fileState, secureState);
        await _fileStore.write(merged);
        if (enabled) {
          await _writeSecureState(merged);
        } else {
          await _secureStorage.delete(key: _secureStorageKey);
        }
        _usePlatformSecureStorage = enabled;
        _state = merged;
      });

  Future<void> _ensureLoaded() async {
    if (_state != null) {
      return;
    }
    final fileState = await _readFileState();
    final secureState = _usePlatformSecureStorage
        ? await _readSecureState()
        : null;
    final merged = _mergeStates(fileState, secureState);
    _state = merged;
    if (secureState != null) {
      await _fileStore.write(merged);
      await _writeSecureState(merged);
    }
  }

  Future<void> _persist(Map<String, Object?> state) async {
    await _fileStore.write(state);
    if (_usePlatformSecureStorage) {
      await _writeSecureState(state);
    }
  }

  Future<Map<String, Object?>?> _readFileState() async {
    try {
      return _normalizeState(await _fileStore.read());
    } on Object {
      return null;
    }
  }

  Future<Map<String, Object?>?> _readSecureState() async {
    final encoded = await _secureStorage.read(key: _secureStorageKey);
    if (encoded == null || encoded.length > 64 * 1024) {
      return null;
    }
    try {
      final decoded = jsonDecode(encoded);
      return decoded is Map<String, Object?> ? _normalizeState(decoded) : null;
    } on Object {
      return null;
    }
  }

  Future<void> _writeSecureState(Map<String, Object?> state) async {
    final encoded = jsonEncode(state);
    if (encoded.length > 64 * 1024) {
      throw const FormatException('Authentication state is too large.');
    }
    await _secureStorage.write(key: _secureStorageKey, value: encoded);
  }

  Future<void> _serialize(Future<void> Function() operation) {
    final result = _tail.then((_) => operation());
    _tail = result.then<void>((_) {}, onError: (_, _) {});
    return result;
  }

  Map<String, Object?> _mergeStates(
    Map<String, Object?>? first,
    Map<String, Object?>? second,
  ) {
    final output = _emptyState();
    final outputNamespaces = _namespaces(output);
    for (final source in <Map<String, Object?>?>[first, second]) {
      if (source == null) {
        continue;
      }
      for (final namespaceEntry in _namespaces(source).entries) {
        final target = outputNamespaces.putIfAbsent(
          namespaceEntry.key,
          () => <String, Object?>{},
        ) as Map<String, Object?>;
        final records = _copyRecordMap(namespaceEntry.value);
        for (final recordEntry in records.entries) {
          target[recordEntry.key] = _mergeRecord(
            target[recordEntry.key],
            recordEntry.value,
          );
        }
      }
    }
    _pruneState(output);
    return output;
  }

  Object? _mergeRecord(Object? first, Object? second) {
    final left = _record(first);
    final right = _record(second);
    final failures = <int>{
      ..._intList(left['failures']),
      ..._intList(right['failures']),
    }.toList()..sort();
    return <String, Object?>{
      'failures': failures.length <= 5
          ? failures
          : failures.sublist(failures.length - 5),
      'lockLevel': _maxInt(left['lockLevel'], right['lockLevel']),
      'lockedUntil': _maxInt(left['lockedUntil'], right['lockedUntil']),
      'lastTouched': _maxInt(left['lastTouched'], right['lastTouched']),
    };
  }

  Map<String, Object?>? _normalizeState(Map<String, Object?>? raw) {
    if (raw == null || raw['schemaVersion'] != 1) {
      return null;
    }
    final normalized = _emptyState();
    final sourceNamespaces = raw['namespaces'];
    if (sourceNamespaces is! Map<String, Object?>) {
      return null;
    }
    final targetNamespaces = _namespaces(normalized);
    for (final entry in sourceNamespaces.entries.take(_maximumNamespaces)) {
      try {
        _validateNamespace(entry.key);
        final records = _copyRecordMap(entry.value);
        _validateRecords(records);
        targetNamespaces[entry.key] = records;
      } on Object {
        continue;
      }
    }
    _pruneState(normalized);
    return normalized;
  }

  void _pruneState(Map<String, Object?> state) {
    final namespaces = _namespaces(state);
    while (namespaces.length > _maximumNamespaces) {
      namespaces.remove(namespaces.keys.first);
    }
    for (final entry in namespaces.entries.toList(growable: false)) {
      final records = _copyRecordMap(entry.value);
      final sorted = records.entries.toList()
        ..sort((a, b) {
          final aTime = _record(a.value)['lastTouched'] as int? ?? 0;
          final bTime = _record(b.value)['lastTouched'] as int? ?? 0;
          return bTime.compareTo(aTime);
        });
      final bounded = <String, Object?>{
        for (final entry in sorted.take(_maximumRecordsPerNamespace))
          entry.key: entry.value,
      };
      namespaces[entry.key] = bounded;
    }
  }

  void _validateNamespace(String namespace) {
    if (!RegExp(r'^[a-z0-9_-]{1,48}$').hasMatch(namespace)) {
      throw ArgumentError.value(namespace, 'namespace');
    }
  }

  void _validateRecords(Map<String, Object?> records) {
    if (records.length > _maximumRecordsPerNamespace) {
      throw const FormatException('Too many authentication state records.');
    }
    for (final entry in records.entries) {
      if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(entry.key)) {
        throw const FormatException('Authentication state key is invalid.');
      }
      _record(entry.value);
    }
  }

  Map<String, Object?> _copyState(Map<String, Object?> state) =>
      _mergeStates(state, null);

  Map<String, Object?> _copyRecordMap(Object? raw) {
    if (raw is! Map<String, Object?>) {
      return <String, Object?>{};
    }
    return <String, Object?>{
      for (final entry in raw.entries) entry.key: _record(entry.value),
    };
  }

  Map<String, Object?> _record(Object? raw) {
    if (raw is! Map<String, Object?>) {
      return <String, Object?>{};
    }
    return <String, Object?>{
      'failures': _intList(raw['failures']).take(5).toList(),
      'lockLevel': _safeInt(raw['lockLevel']),
      'lockedUntil': _safeInt(raw['lockedUntil']),
      'lastTouched': _safeInt(raw['lastTouched']),
    };
  }

  List<int> _intList(Object? raw) => raw is List<Object?>
      ? raw.whereType<int>().where((value) => value >= 0).toList()
      : <int>[];

  int _safeInt(Object? raw) => raw is int && raw >= 0 ? raw : 0;

  int _maxInt(Object? first, Object? second) {
    final left = _safeInt(first);
    final right = _safeInt(second);
    return left > right ? left : right;
  }

  Map<String, Object?> _emptyState() => <String, Object?>{
    'schemaVersion': 1,
    'namespaces': <String, Object?>{},
  };

  Map<String, Object?> _namespaces(Map<String, Object?> state) =>
      state['namespaces']! as Map<String, Object?>;
}
