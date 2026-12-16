import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_create_operation_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_mutation_coordinator.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const coordinator = PasswordVaultV1CreateOperationCoordinator();

  test(
    'paused epoch while KDF is blocked never serializes or calls Store',
    () async {
      final kdf = Completer<_FakeCreatedSession>();
      var current = true;
      var serialized = 0;
      var storeCalls = 0;
      final session = _FakeCreatedSession();

      final pending = coordinator.prepare<_FakeCreatedSession>(
        derive: () => kdf.future,
        serialize: (_) {
          serialized += 1;
          return Uint8List.fromList(<int>[1, 2, 3]);
        },
        isCurrent: () => current,
        disposeRejected: (value) => value.dispose(),
      );
      current = false;
      kdf.complete(session);

      final prepared = await pending;
      if (prepared != null) {
        await coordinator.commitIfCurrent<void>(
          isCurrent: () => current,
          commit: () async {
            storeCalls += 1;
          },
        );
      }
      expect(prepared, isNull);
      expect(serialized, 0);
      expect(storeCalls, 0);
      expect(session.disposed, isTrue);
    },
  );

  test(
    'epoch invalidation immediately before commit never calls Store',
    () async {
      var current = true;
      var storeCalls = 0;
      final prepared = await coordinator.prepare<_FakeCreatedSession>(
        derive: () async => _FakeCreatedSession(),
        serialize: (_) => Uint8List.fromList(<int>[4, 5, 6]),
        isCurrent: () => current,
        disposeRejected: (value) => value.dispose(),
      );
      addTearDown(prepared!.session.dispose);
      addTearDown(prepared.disposeEncryptedContainer);
      current = false;

      await expectLater(
        coordinator.commitIfCurrent<void>(
          isCurrent: () => current,
          commit: () async {
            storeCalls += 1;
          },
        ),
        throwsA(isA<PasswordVaultV1MutationStale>()),
      );
      expect(storeCalls, 0);
    },
  );
}

final class _FakeCreatedSession {
  bool disposed = false;

  void dispose() => disposed = true;
}
