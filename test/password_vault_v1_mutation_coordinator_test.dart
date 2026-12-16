import 'dart:async';

import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_mutation_coordinator.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'concurrent mutations serialize and reject the stale second lease',
    () async {
      final coordinator =
          PasswordVaultV1MutationCoordinator<Object, String, int>();
      final session = Object();
      const entry = 'vault-a';
      var currentVersion = 1;
      var firstApplied = false;
      var secondMutated = false;
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();

      PasswordVaultV1MutationContext<Object, String, int> capture() =>
          PasswordVaultV1MutationContext(
            session: session,
            entry: entry,
            version: currentVersion,
          );
      bool isCurrent(PasswordVaultV1MutationLease<Object, String, int> lease) =>
          identical(lease.session, session) &&
          lease.entry == entry &&
          lease.version == currentVersion;

      final first = coordinator.run<void>(
        capture: capture,
        isCurrent: isCurrent,
        operation: (_) async {
          firstStarted.complete();
          await releaseFirst.future;
        },
        apply: (_, _, current) {
          expect(current, isTrue);
          firstApplied = true;
          currentVersion = 2;
        },
      );
      await firstStarted.future;

      final second = coordinator.run<void>(
        capture: capture,
        isCurrent: isCurrent,
        operation: (_) async {
          secondMutated = true;
        },
        apply: (_, _, _) {},
      );
      await Future<void>.delayed(Duration.zero);
      expect(secondMutated, isFalse);

      final secondExpectation = expectLater(
        second,
        throwsA(isA<PasswordVaultV1MutationStale>()),
      );
      releaseFirst.complete();
      await first;
      await secondExpectation;
      expect(firstApplied, isTrue);
      expect(secondMutated, isFalse);
    },
  );
}
