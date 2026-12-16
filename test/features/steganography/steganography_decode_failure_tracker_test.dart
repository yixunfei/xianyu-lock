import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_decode_failure_tracker.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_limiter.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_state_repository.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory directory;

  setUp(() async {
    directory = await Directory.systemTemp.createTemp('stego_throttle_');
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  test(
    'decode failure tracker locks only at the configured threshold',
    () async {
      final tracker = _tracker(
        directory,
        errorWindow: const Duration(minutes: 5),
        lockDuration: const Duration(minutes: 2),
        errorLimit: 3,
      );
      final startedAt = DateTime.utc(2026);

      expect(
        (await tracker.registerFailure('carrier', now: startedAt)).locked,
        isFalse,
      );
      expect(
        (await tracker.registerFailure(
          'carrier',
          now: startedAt.add(const Duration(seconds: 10)),
        )).locked,
        isFalse,
      );
      final locked = await tracker.registerFailure(
        'carrier',
        now: startedAt.add(const Duration(seconds: 20)),
      );
      expect(locked.locked, isTrue);
      expect(locked.lockActivated, isTrue);
      expect(locked.remaining, const Duration(minutes: 2));

      final existing = await tracker.registerFailure(
        'carrier',
        now: startedAt.add(const Duration(minutes: 1, seconds: 20)),
      );
      expect(existing.locked, isTrue);
      expect(existing.lockActivated, isFalse);
      expect(existing.remaining, const Duration(minutes: 1));
      expect(
        await tracker.remainingForKey(
          'carrier',
          now: startedAt.add(const Duration(minutes: 3)),
        ),
        isNull,
      );
    },
  );

  test(
    'decode failure tracker prunes expired failures and clears success',
    () async {
      final tracker = _tracker(
        directory,
        errorWindow: const Duration(minutes: 1),
        lockDuration: const Duration(minutes: 5),
        errorLimit: 2,
      );
      final startedAt = DateTime.utc(2026);

      await tracker.registerFailure('carrier', now: startedAt);
      final afterWindow = await tracker.registerFailure(
        'carrier',
        now: startedAt.add(const Duration(minutes: 2)),
      );
      expect(afterWindow.locked, isFalse);

      await tracker.registerSuccess('carrier');
      final afterSuccess = await tracker.registerFailure(
        'carrier',
        now: startedAt.add(const Duration(minutes: 2, seconds: 2)),
      );
      expect(afterSuccess.locked, isFalse);
    },
  );
}

SteganographyDecodeFailureTracker _tracker(
  Directory directory, {
  required Duration errorWindow,
  required Duration lockDuration,
  required int errorLimit,
}) {
  final repository = AuthenticationAttemptStateRepository(
    fileStore: CipherVaultSettingsStore(
      directoryProvider: () async => directory,
      slotNamePrefix: 'cipher_vault_auth_attempts',
    ),
  );
  final limiter = AuthenticationAttemptLimiter(
    namespace: 'steganography',
    repository: repository,
    policy: AuthenticationAttemptPolicy(
      failureLimit: errorLimit,
      failureWindow: errorWindow,
      lockDurations: <Duration>[lockDuration],
      maximumRecords: 64,
    ),
  );
  return SteganographyDecodeFailureTracker(
    errorWindow: errorWindow,
    lockDuration: lockDuration,
    errorLimit: errorLimit,
    limiter: limiter,
  );
}
