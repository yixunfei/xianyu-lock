import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/authentication_attempt_limiter.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_state_repository.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

late Directory directory;

void main() {
  _registerPersistedAttemptLimiterTests();
  _registerAttemptLimiterClockAndSuccessTests();
  _registerAttemptLimiterFailureRecoveryTests();
}

void _registerPersistedAttemptLimiterTests() {
  setUp(() async {
    FlutterSecureStorage.setMockInitialValues(<String, String>{});
    directory = await Directory.systemTemp.createTemp('auth_throttle_');
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  test('failures survive repository recreation and activate a lock', () async {
    final startedAt = DateTime.utc(2026, 7, 25, 12);
    final first = _limiter(directory);

    await first.registerFailure('vault-a', now: startedAt);
    await first.registerFailure(
      'vault-a',
      now: startedAt.add(const Duration(seconds: 10)),
    );
    final activated = await first.registerFailure(
      'vault-a',
      now: startedAt.add(const Duration(seconds: 20)),
    );
    expect(activated.lockActivated, isTrue);

    final reopened = _limiter(directory);
    expect(
      await reopened.remainingForKey(
        'vault-a',
        now: startedAt.add(const Duration(minutes: 1, seconds: 20)),
      ),
      const Duration(minutes: 4),
    );
  });

  test(
    'platform mirror toggles migrate without clearing an active lock',
    () async {
      final repository = _repository(directory);
      final limiter = _limiter(directory, repository: repository);
      final startedAt = DateTime.utc(2026, 7, 25, 12);
      for (var index = 0; index < 3; index += 1) {
        await limiter.registerFailure(
          'vault-a',
          now: startedAt.add(Duration(seconds: index)),
        );
      }

      await repository.configurePlatformSecureStorage(true);
      expect(repository.usePlatformSecureStorage, isTrue);
      await repository.configurePlatformSecureStorage(false);
      expect(repository.usePlatformSecureStorage, isFalse);

      final reopened = _limiter(directory);
      expect(
        await reopened.remainingForKey(
          'vault-a',
          now: startedAt.add(const Duration(minutes: 1)),
        ),
        const Duration(minutes: 4, seconds: 2),
      );
    },
  );
}

void _registerAttemptLimiterClockAndSuccessTests() {
  test('a successful authentication clears persisted failure state', () async {
    final startedAt = DateTime.utc(2026, 7, 25, 12);
    final limiter = _limiter(directory);
    await limiter.registerFailure('vault-a', now: startedAt);
    await limiter.registerSuccess('vault-a');

    final reopened = _limiter(directory);
    expect(
      await reopened.remainingForKey(
        'vault-a',
        now: startedAt.add(const Duration(seconds: 1)),
      ),
      isNull,
    );
  });

  test('large wall-clock jumps are clamped to monotonic progress', () {
    var wall = DateTime.utc(2026, 7, 25, 12);
    final clock = MonotonicAuthenticationAttemptClock(
      wallClock: () => wall,
      maximumAcceptedDrift: const Duration(seconds: 1),
    );
    final first = clock.now();
    wall = wall.add(const Duration(days: 30));
    final afterForwardJump = clock.now();
    wall = wall.subtract(const Duration(days: 60));
    final afterBackwardJump = clock.now();

    expect(
      afterForwardJump.difference(first),
      lessThan(const Duration(seconds: 1)),
    );
    expect(
      afterBackwardJump.difference(first),
      lessThan(const Duration(seconds: 1)),
    );
    expect(afterBackwardJump.isBefore(first), isFalse);
  });
}

void _registerAttemptLimiterFailureRecoveryTests() {
  test('a failed shared read can be retried on the same limiter', () async {
    final store = _FailingAttemptStateStore()..failReads = true;
    final limiter = AuthenticationAttemptLimiter(
      namespace: 'test',
      repository: store,
    );
    final first = limiter.ready;
    expect(limiter.ready, same(first));
    await expectLater(first, throwsStateError);
    store.failReads = false;
    expect(await limiter.remainingForKey('a'), isNull);
    expect(store.reads, 2);
  });

  test('failed persistence keeps a newly activated lock in memory', () async {
    final repository = _FailingAttemptStateStore()..failWrites = true;
    final limiter = AuthenticationAttemptLimiter(
      namespace: 'password-vault',
      repository: repository,
      policy: const AuthenticationAttemptPolicy(
        failureLimit: 1,
        lockDurations: <Duration>[Duration(minutes: 5)],
      ),
    );
    final startedAt = DateTime.utc(2026, 7, 25, 12);

    await expectLater(
      limiter.registerFailure('vault-a', now: startedAt),
      throwsA(isA<StateError>()),
    );

    expect(
      limiter.cachedRemainingForKey(
        'vault-a',
        now: startedAt.add(const Duration(minutes: 1)),
      ),
      const Duration(minutes: 4),
    );
  });

  test('failed success persistence restores the active lock', () async {
    final repository = _FailingAttemptStateStore();
    final limiter = AuthenticationAttemptLimiter(
      namespace: 'password-vault',
      repository: repository,
      policy: const AuthenticationAttemptPolicy(
        failureLimit: 1,
        lockDurations: <Duration>[Duration(minutes: 5)],
      ),
    );
    final startedAt = DateTime.utc(2026, 7, 25, 12);
    await limiter.registerFailure('vault-a', now: startedAt);
    repository.failWrites = true;

    await expectLater(
      limiter.registerSuccess('vault-a'),
      throwsA(isA<StateError>()),
    );
    expect(
      limiter.cachedRemainingForKey(
        'vault-a',
        now: startedAt.add(const Duration(minutes: 1)),
      ),
      const Duration(minutes: 4),
    );
  });
}

AuthenticationAttemptLimiter _limiter(
  Directory directory, {
  AuthenticationAttemptStateRepository? repository,
}) => AuthenticationAttemptLimiter(
  namespace: 'password-vault',
  repository: repository ?? _repository(directory),
  policy: const AuthenticationAttemptPolicy(
    failureLimit: 3,
    failureWindow: Duration(minutes: 5),
    lockDurations: <Duration>[Duration(minutes: 5)],
  ),
);

AuthenticationAttemptStateRepository _repository(Directory directory) =>
    AuthenticationAttemptStateRepository(
      fileStore: CipherVaultSettingsStore(
        directoryProvider: () async => directory,
        slotNamePrefix: 'cipher_vault_auth_attempts',
      ),
      secureStorage: const FlutterSecureStorage(),
    );

final class _FailingAttemptStateStore
    implements AuthenticationAttemptStateStore {
  Map<String, Object?> records = <String, Object?>{};
  bool failWrites = false;

  bool failReads = false;
  int reads = 0;
  @override
  Future<Map<String, Object?>> readNamespace(String namespace) async {
    reads++;
    if (failReads) throw StateError('read failed');
    return Map<String, Object?>.from(records);
  }

  @override
  Future<void> writeNamespace(
    String namespace,
    Map<String, Object?> records,
  ) async {
    if (failWrites) {
      throw StateError('injected persistence failure');
    }
    this.records = Map<String, Object?>.from(records);
  }
}
