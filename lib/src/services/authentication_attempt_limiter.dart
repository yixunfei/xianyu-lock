import 'dart:convert';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import 'authentication_attempt_state_repository.dart';

final class AuthenticationAttemptPolicy {
  const AuthenticationAttemptPolicy({
    this.failureLimit = 5,
    this.failureWindow = const Duration(minutes: 5),
    this.lockDurations = const <Duration>[
      Duration(minutes: 5),
      Duration(minutes: 15),
      Duration(hours: 1),
      Duration(hours: 6),
      Duration(hours: 24),
    ],
    this.maximumRecords = 128,
  });

  final int failureLimit;
  final Duration failureWindow;
  final List<Duration> lockDurations;
  final int maximumRecords;
}

final class AuthenticationAttemptStatus {
  const AuthenticationAttemptStatus({
    required this.locked,
    this.remaining,
    this.lockActivated = false,
  });

  final bool locked;
  final Duration? remaining;
  final bool lockActivated;
}

abstract interface class AuthenticationAttemptClock {
  DateTime now();
}

/// Rejects large wall-clock jumps while the process is alive by advancing an
/// accepted wall-clock anchor only at the rate observed by [Stopwatch].
///
/// A local-only application cannot establish trusted time across a reboot.
/// Persisted lockouts therefore remain a defense-in-depth control and do not
/// claim resistance to root, filesystem rollback, or deletion of both local
/// and platform-protected state.
final class MonotonicAuthenticationAttemptClock
    implements AuthenticationAttemptClock {
  MonotonicAuthenticationAttemptClock({
    DateTime Function()? wallClock,
    Stopwatch? monotonicClock,
    this.maximumAcceptedDrift = const Duration(minutes: 2),
  }) : _wallClock = wallClock ?? DateTime.now,
       _monotonicClock = monotonicClock ?? (Stopwatch()..start()) {
    if (maximumAcceptedDrift < Duration.zero) {
      throw ArgumentError.value(maximumAcceptedDrift, 'maximumAcceptedDrift');
    }
  }

  final DateTime Function() _wallClock;
  final Stopwatch _monotonicClock;
  final Duration maximumAcceptedDrift;
  DateTime? _acceptedWall;
  Duration? _acceptedMonotonic;

  @override
  DateTime now() {
    final wall = _wallClock();
    final monotonic = _monotonicClock.elapsed;
    final acceptedWall = _acceptedWall;
    final acceptedMonotonic = _acceptedMonotonic;
    if (acceptedWall == null || acceptedMonotonic == null) {
      _anchor(wall, monotonic);
      return wall;
    }
    final expected = acceptedWall.add(monotonic - acceptedMonotonic);
    final drift = wall.difference(expected);
    if (drift.abs() > maximumAcceptedDrift) {
      return expected;
    }
    _anchor(wall, monotonic);
    return wall;
  }

  void _anchor(DateTime wall, Duration monotonic) {
    _acceptedWall = wall;
    _acceptedMonotonic = monotonic;
  }
}

/// A bounded, escalating limiter shared by authentication entry points.
final class AuthenticationAttemptLimiter {
  AuthenticationAttemptLimiter({
    required this.namespace,
    this.policy = const AuthenticationAttemptPolicy(),
    AuthenticationAttemptStateStore? repository,
    AuthenticationAttemptClock? clock,
  }) : _repository = repository ?? AuthenticationAttemptStateRepository.shared {
    if (policy.failureLimit <= 0 ||
        policy.failureWindow <= Duration.zero ||
        policy.lockDurations.isEmpty ||
        policy.lockDurations.any((duration) => duration <= Duration.zero) ||
        policy.maximumRecords <= 0) {
      throw ArgumentError('Authentication attempt policy is invalid.');
    }
    _clock = clock ?? MonotonicAuthenticationAttemptClock();
  }

  final String namespace;
  final AuthenticationAttemptPolicy policy;
  final AuthenticationAttemptStateStore _repository;
  late final AuthenticationAttemptClock _clock;
  final Map<String, _AttemptRecord> _records = <String, _AttemptRecord>{};
  Future<void>? _loading;
  Future<void> _operationTail = Future<void>.value();

  Future<void> get ready =>
      _loading ??= _load().catchError((Object error, StackTrace stack) {
        _loading = null;
        Error.throwWithStackTrace(error, stack);
      });

  Duration? cachedRemainingForKey(String key, {DateTime? now}) {
    final record = _records[_hashKey(key)];
    if (record == null) {
      return null;
    }
    final observedAt = now ?? _clock.now();
    final remaining = record.lockedUntil.difference(observedAt);
    return remaining > Duration.zero ? remaining : null;
  }

  Future<Duration?> remainingForKey(String key, {DateTime? now}) async {
    return _serialize(() => _remainingForKey(key, now: now));
  }

  Future<Duration?> _remainingForKey(String key, {DateTime? now}) async {
    await ready;
    final observedAt = now ?? _clock.now();
    final recordKey = _hashKey(key);
    final record = _records[recordKey];
    if (record == null) {
      return null;
    }
    final remaining = record.lockedUntil.difference(observedAt);
    if (remaining > Duration.zero) {
      return remaining;
    }
    final previous = record.copy();
    record
      ..lockedUntil = DateTime.fromMillisecondsSinceEpoch(0)
      ..failures.removeWhere(
        (time) => observedAt.difference(time) > policy.failureWindow,
      );
    final shouldRemove = record.failures.isEmpty && record.lockLevel == 0;
    if (shouldRemove) {
      _records.remove(recordKey);
    }
    if (shouldRemove || record.failures.length != previous.failures.length) {
      try {
        await _persist();
      } on Object {
        _records[recordKey] = previous;
        rethrow;
      }
    }
    return null;
  }

  Future<AuthenticationAttemptStatus> registerFailure(
    String key, {
    DateTime? now,
  }) => _serialize(() => _registerFailure(key, now: now));

  Future<AuthenticationAttemptStatus> _registerFailure(
    String key, {
    DateTime? now,
  }) async {
    await ready;
    final observedAt = now ?? _clock.now();
    final recordKey = _hashKey(key);
    final record = _records.putIfAbsent(recordKey, _AttemptRecord.new);
    final existing = record.lockedUntil.difference(observedAt);
    if (existing > Duration.zero) {
      return AuthenticationAttemptStatus(locked: true, remaining: existing);
    }
    record
      ..lockedUntil = DateTime.fromMillisecondsSinceEpoch(0)
      ..failures.removeWhere(
        (time) => observedAt.difference(time) > policy.failureWindow,
      )
      ..failures.add(observedAt)
      ..lastTouched = observedAt;
    var activated = false;
    Duration? remaining;
    if (record.failures.length >= policy.failureLimit) {
      record.failures.clear();
      final index = record.lockLevel.clamp(0, policy.lockDurations.length - 1);
      remaining = policy.lockDurations[index];
      record
        ..lockLevel = (record.lockLevel + 1).clamp(
          0,
          policy.lockDurations.length - 1,
        )
        ..lockedUntil = observedAt.add(remaining);
      activated = true;
    }
    _prune();
    try {
      await _persist();
    } on Object {
      // A failed authentication is never rolled back in memory. Keeping the
      // newly added failure or activated lock is the fail-closed state.
      rethrow;
    }
    return AuthenticationAttemptStatus(
      locked: activated,
      remaining: remaining,
      lockActivated: activated,
    );
  }

  Future<void> registerSuccess(String key) =>
      _serialize(() => _registerSuccess(key));

  Future<void> _registerSuccess(String key) async {
    await ready;
    final recordKey = _hashKey(key);
    final removed = _records.remove(recordKey);
    if (removed != null) {
      try {
        await _persist();
      } on Object {
        _records[recordKey] = removed;
        rethrow;
      }
    }
  }

  Future<T> _serialize<T>(Future<T> Function() operation) {
    final result = _operationTail.then<T>((_) => operation());
    _operationTail = result.then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {},
    );
    return result;
  }

  Future<void> _load() async {
    final raw = await _repository.readNamespace(namespace);
    _records
      ..clear()
      ..addEntries(
        raw.entries.map(
          (entry) => MapEntry(entry.key, _AttemptRecord.fromJson(entry.value)),
        ),
      );
    _prune();
  }

  Future<void> _persist() =>
      _repository.writeNamespace(namespace, <String, Object?>{
        for (final entry in _records.entries) entry.key: entry.value.toJson(),
      });

  void _prune() {
    final sorted = _records.entries.toList()
      ..sort((a, b) => b.value.lastTouched.compareTo(a.value.lastTouched));
    _records
      ..clear()
      ..addEntries(sorted.take(policy.maximumRecords));
  }

  String _hashKey(String key) {
    final digest = crypto.sha256
        .convert(utf8.encode('$namespace\u0000$key'))
        .bytes;
    final output = StringBuffer();
    for (final byte in digest) {
      output.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return output.toString();
  }
}

final class _AttemptRecord {
  _AttemptRecord();

  factory _AttemptRecord.fromJson(Object? raw) {
    final record = _AttemptRecord();
    if (raw is! Map<String, Object?>) {
      return record;
    }
    final failures = raw['failures'];
    if (failures is List<Object?>) {
      record.failures.addAll(
        failures.whereType<int>().map(
          (value) => DateTime.fromMillisecondsSinceEpoch(value),
        ),
      );
    }
    record.lockLevel = raw['lockLevel'] is int ? raw['lockLevel']! as int : 0;
    record.lockedUntil = DateTime.fromMillisecondsSinceEpoch(
      raw['lockedUntil'] is int ? raw['lockedUntil']! as int : 0,
    );
    record.lastTouched = DateTime.fromMillisecondsSinceEpoch(
      raw['lastTouched'] is int ? raw['lastTouched']! as int : 0,
    );
    return record;
  }

  final List<DateTime> failures = <DateTime>[];
  int lockLevel = 0;
  DateTime lockedUntil = DateTime.fromMillisecondsSinceEpoch(0);
  DateTime lastTouched = DateTime.fromMillisecondsSinceEpoch(0);

  _AttemptRecord copy() => _AttemptRecord()
    ..failures.addAll(failures)
    ..lockLevel = lockLevel
    ..lockedUntil = lockedUntil
    ..lastTouched = lastTouched;

  Map<String, Object?> toJson() => <String, Object?>{
    'failures': failures
        .map((time) => time.millisecondsSinceEpoch)
        .toList(growable: false),
    'lockLevel': lockLevel,
    'lockedUntil': lockedUntil.millisecondsSinceEpoch,
    'lastTouched': lastTouched.millisecondsSinceEpoch,
  };
}
