import 'dart:isolate';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/native_operation_worker.dart';

int _counter = 0;
(int, int) _invoke(int input) {
  if (input < 0) throw StateError('test failure');
  return (Isolate.current.hashCode, ++_counter);
}

void main() {
  test(
    'worker retains isolate state, propagates failures and stays usable',
    () async {
      final worker = NativeOperationWorker(_invoke);
      addTearDown(worker.close);
      final first = await worker.run(0);
      await expectLater(worker.run(-1), throwsStateError);
      final second = await worker.run(0);
      expect(second.$1, first.$1);
      expect(second.$2, first.$2 + 1);
      expect(_counter, 0);
    },
  );

  test('worker bounds pending requests and closes during startup', () async {
    final worker = NativeOperationWorker(_invoke);
    final pending = worker.run(0);
    final failure = expectLater(pending, throwsStateError);
    final busy = expectLater(worker.run(0), throwsStateError);
    worker.close();
    await busy;
    await failure;
    await expectLater(worker.run(0), throwsStateError);
  });
}
