import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('ToolboxSecurityWorkAdmissionController', () {
    _registerPreservesStrictFIFOWhenALaterOperationCouldFit();

    _registerMobileMemoryHardLaneCountOneSerializesKDFWork();

    _registerQueuedCancellationRemovesWorkBeforeItsBodyOrWorkerBuilder();

    _registerRunningCancellationHoldsPermitThroughCancelledResultDisposal();

    _registerSynchronousAndAsynchronousBodyExceptionsReleasePermits();

    _registerDisposalExceptionRetainsCancellationSemanticsAndDrainsNext();

    _registerOversizeWorkFailsImmediatelyWithoutInvokingItsBody();

    _registerExclusiveWorkWaitsForAndThenBlocksEveryOtherOperation();

    _registerDuplicateQueuedAndReentrantOperationIDsFailClosed();

    _registerPreCancelledWorkNeverEntersTheQueue();
  });

  _registerCancellationExposesAZeroPollingOneShotSignal();

  _registerLeaseReleaseIsIdempotentAndReportsDoubleReleaseInTests();
}

void _registerPreservesStrictFIFOWhenALaterOperationCouldFit() {
  test('preserves strict FIFO when a later operation could fit', () async {
    final controller = _controller(transientBudgetBytes: 12, cpuSlots: 3);
    final firstStarted = Completer<void>();
    final releaseFirst = Completer<void>();
    final secondStarted = Completer<void>();
    final releaseSecond = Completer<void>();
    final thirdStarted = Completer<void>();
    final releaseThird = Completer<void>();
    final starts = <String>[];

    final first = controller.schedule<String>(
      spec: _spec('first', peakBytes: 8),
      body: () async {
        starts.add('first');
        firstStarted.complete();
        await releaseFirst.future;
        return 'first';
      },
    );
    await firstStarted.future;

    final second = controller.schedule<String>(
      spec: _spec('second', peakBytes: 8),
      body: () async {
        starts.add('second');
        secondStarted.complete();
        await releaseSecond.future;
        return 'second';
      },
    );
    final third = controller.schedule<String>(
      spec: _spec('third', peakBytes: 4),
      body: () async {
        starts.add('third');
        thirdStarted.complete();
        await releaseThird.future;
        return 'third';
      },
    );

    await Future<void>.delayed(Duration.zero);
    expect(starts, <String>['first']);
    expect(controller.queuedCount, 2);

    releaseFirst.complete();
    expect(await first, 'first');
    await Future.wait<void>(<Future<void>>[
      secondStarted.future,
      thirdStarted.future,
    ]);
    expect(starts, <String>['first', 'second', 'third']);

    releaseSecond.complete();
    releaseThird.complete();
    expect(await Future.wait<String>(<Future<String>>[second, third]), <String>[
      'second',
      'third',
    ]);
    _expectIdle(controller);
  });
}

void _registerMobileMemoryHardLaneCountOneSerializesKDFWork() {
  test('mobile memory-hard lane count one serializes KDF work', () async {
    final controller = _controller(cpuSlots: 2);
    final firstStarted = Completer<void>();
    final releaseFirst = Completer<void>();
    final secondStarted = Completer<void>();
    var activeMemoryHardBodies = 0;
    var maximumActiveMemoryHardBodies = 0;

    Future<int> run(int value, Completer<void>? gate) async {
      activeMemoryHardBodies += 1;
      maximumActiveMemoryHardBodies =
          activeMemoryHardBodies > maximumActiveMemoryHardBodies
          ? activeMemoryHardBodies
          : maximumActiveMemoryHardBodies;
      if (value == 1) {
        firstStarted.complete();
      } else {
        secondStarted.complete();
      }
      await gate?.future;
      activeMemoryHardBodies -= 1;
      return value;
    }

    final first = controller.schedule<int>(
      spec: _spec('kdf-1', memoryHardBytes: 8),
      body: () => run(1, releaseFirst),
    );
    await firstStarted.future;
    final second = controller.schedule<int>(
      spec: _spec('kdf-2', memoryHardBytes: 8),
      body: () => run(2, null),
    );

    await Future<void>.delayed(Duration.zero);
    expect(controller.memoryHardLanesInUse, 1);
    expect(controller.memoryHardBytesInUse, 8);
    expect(maximumActiveMemoryHardBodies, 1);

    releaseFirst.complete();
    await secondStarted.future;
    expect(await Future.wait<int>(<Future<int>>[first, second]), <int>[1, 2]);
    expect(maximumActiveMemoryHardBodies, 1);
    _expectIdle(controller);
  });
}

void _registerQueuedCancellationRemovesWorkBeforeItsBodyOrWorkerBuilder() {
  test(
    'queued cancellation removes work before its body or worker builder',
    () async {
      final controller = _controller(cpuSlots: 1);
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();
      final token = ToolboxSecurityWorkCancellationToken();
      var bodyInvocations = 0;
      var workerBuilderInvocations = 0;

      final first = controller.schedule<void>(
        spec: _spec('running'),
        body: () async {
          firstStarted.complete();
          await releaseFirst.future;
        },
      );
      await firstStarted.future;

      final queued = controller.schedule<void>(
        spec: _spec('cancel-queued'),
        cancellationToken: token,
        body: () async {
          bodyInvocations += 1;
          workerBuilderInvocations += 1;
        },
      );
      expect(controller.queuedCount, 1);
      final cancellationExpectation = expectLater(
        queued,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );

      token.cancel();
      expect(controller.queuedCount, 0);
      await cancellationExpectation;
      expect(bodyInvocations, 0);
      expect(workerBuilderInvocations, 0);
      expect(controller.runningCount, 1);

      releaseFirst.complete();
      await first;
      _expectIdle(controller);
    },
  );
}

void _registerRunningCancellationHoldsPermitThroughCancelledResultDisposal() {
  test(
    'running cancellation holds permit through cancelled-result disposal',
    () async {
      final controller = _controller(cpuSlots: 1);
      final token = ToolboxSecurityWorkCancellationToken();
      final bodyStarted = Completer<void>();
      final releaseBody = Completer<void>();
      final disposalStarted = Completer<void>();
      final releaseDisposal = Completer<void>();
      final successorStarted = Completer<void>();
      var disposalCount = 0;

      final cancelled = controller.schedule<String>(
        spec: _spec('cancel-running'),
        cancellationToken: token,
        body: () async {
          bodyStarted.complete();
          await releaseBody.future;
          return 'sensitive-result';
        },
        disposeCancelledResult: (result) async {
          expect(result, 'sensitive-result');
          disposalCount += 1;
          disposalStarted.complete();
          await releaseDisposal.future;
        },
      );
      await bodyStarted.future;
      token.cancel();
      final successor = controller.schedule<int>(
        spec: _spec('after-running-cancel'),
        body: () {
          successorStarted.complete();
          return 7;
        },
      );

      releaseBody.complete();
      await disposalStarted.future;
      expect(controller.runningCount, 1);
      expect(controller.cpuSlotsInUse, 1);
      expect(successorStarted.isCompleted, isFalse);

      final cancellationExpectation = expectLater(
        cancelled,
        throwsA(
          isA<ToolboxSecurityWorkCancelledException>().having(
            (error) => error.cancelledResultDisposalFailed,
            'cancelledResultDisposalFailed',
            isFalse,
          ),
        ),
      );
      releaseDisposal.complete();
      await cancellationExpectation;
      await successorStarted.future;
      expect(await successor, 7);
      expect(disposalCount, 1);
      _expectIdle(controller);
    },
  );
}

void _registerSynchronousAndAsynchronousBodyExceptionsReleasePermits() {
  test(
    'synchronous and asynchronous body exceptions release permits',
    () async {
      final controller = _controller(cpuSlots: 1);
      final syncFailure = controller.schedule<void>(
        spec: _spec('sync-failure'),
        body: () => throw StateError('sync failure'),
      );
      final afterSync = controller.schedule<int>(
        spec: _spec('after-sync-failure'),
        body: () => 1,
      );

      await expectLater(syncFailure, throwsStateError);
      expect(await afterSync, 1);

      final asyncFailure = controller.schedule<void>(
        spec: _spec('async-failure'),
        body: () async {
          await Future<void>.delayed(Duration.zero);
          throw StateError('async failure');
        },
      );
      final afterAsync = controller.schedule<int>(
        spec: _spec('after-async-failure'),
        body: () => 2,
      );

      await expectLater(asyncFailure, throwsStateError);
      expect(await afterAsync, 2);
      _expectIdle(controller);
    },
  );
}

void _registerDisposalExceptionRetainsCancellationSemanticsAndDrainsNext() {
  test(
    'disposal exception retains cancellation semantics and drains next',
    () async {
      final controller = _controller(cpuSlots: 1);
      final token = ToolboxSecurityWorkCancellationToken();
      final bodyStarted = Completer<void>();
      final releaseBody = Completer<void>();
      final successorStarted = Completer<void>();

      final cancelled = controller.schedule<String>(
        spec: _spec('dispose-failure'),
        cancellationToken: token,
        body: () async {
          bodyStarted.complete();
          await releaseBody.future;
          return 'secret';
        },
        disposeCancelledResult: (_) => throw StateError('dispose failed'),
      );
      await bodyStarted.future;
      token.cancel();
      final successor = controller.schedule<void>(
        spec: _spec('after-dispose-failure'),
        body: () => successorStarted.complete(),
      );
      final cancellationExpectation = expectLater(
        cancelled,
        throwsA(
          isA<ToolboxSecurityWorkCancelledException>().having(
            (error) => error.cancelledResultDisposalFailed,
            'cancelledResultDisposalFailed',
            isTrue,
          ),
        ),
      );

      releaseBody.complete();
      await cancellationExpectation;
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerOversizeWorkFailsImmediatelyWithoutInvokingItsBody() {
  test('oversize work fails immediately without invoking its body', () {
    final controller = _controller(
      transientBudgetBytes: 10,
      memoryHardLanes: 0,
      cpuSlots: 1,
    );
    var bodyInvocations = 0;

    void body() => bodyInvocations += 1;

    expect(
      () => controller.schedule<void>(
        spec: _spec('too-much-memory', peakBytes: 11),
        body: body,
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
        ),
      ),
    );
    expect(
      () => controller.schedule<void>(
        spec: _spec('no-memory-hard-lane', memoryHardBytes: 1),
        body: body,
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.memoryHardLaneBudget,
        ),
      ),
    );
    expect(
      () => controller.schedule<void>(
        spec: _spec('too-many-cpu-slots', cpuSlots: 2),
        body: body,
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.cpuSlotBudget,
        ),
      ),
    );

    expect(bodyInvocations, 0);
    _expectIdle(controller);
  });
}

void _registerExclusiveWorkWaitsForAndThenBlocksEveryOtherOperation() {
  test(
    'exclusive work waits for and then blocks every other operation',
    () async {
      final controller = _controller(cpuSlots: 2);
      final releaseFirst = Completer<void>();
      final exclusiveStarted = Completer<void>();
      final releaseExclusive = Completer<void>();
      final trailingStarted = Completer<void>();
      final starts = <String>[];

      final first = controller.schedule<void>(
        spec: _spec('before-exclusive'),
        body: () async {
          starts.add('first');
          await releaseFirst.future;
        },
      );
      final exclusive = controller.schedule<void>(
        spec: _spec('exclusive', exclusive: true),
        body: () async {
          starts.add('exclusive');
          exclusiveStarted.complete();
          await releaseExclusive.future;
        },
      );
      final trailing = controller.schedule<void>(
        spec: _spec('after-exclusive'),
        body: () {
          starts.add('trailing');
          trailingStarted.complete();
        },
      );

      await Future<void>.delayed(Duration.zero);
      expect(starts, <String>['first']);
      releaseFirst.complete();
      await first;
      await exclusiveStarted.future;
      expect(controller.runningCount, 1);
      expect(trailingStarted.isCompleted, isFalse);
      expect(starts, <String>['first', 'exclusive']);

      releaseExclusive.complete();
      await exclusive;
      await trailingStarted.future;
      await trailing;
      expect(starts, <String>['first', 'exclusive', 'trailing']);
      _expectIdle(controller);
    },
  );
}

void _registerDuplicateQueuedAndReentrantOperationIDsFailClosed() {
  test('duplicate queued and reentrant operation IDs fail closed', () async {
    final controller = _controller(cpuSlots: 1);
    final runningStarted = Completer<void>();
    final releaseRunning = Completer<void>();
    var duplicateBodyInvocations = 0;

    final running = controller.schedule<void>(
      spec: _spec('same-running-id'),
      body: () async {
        runningStarted.complete();
        expect(
          () => controller.schedule<void>(
            spec: _spec('same-running-id'),
            body: () => duplicateBodyInvocations += 1,
          ),
          throwsA(isA<ToolboxSecurityWorkDuplicateOperationException>()),
        );
        await releaseRunning.future;
      },
    );
    await runningStarted.future;
    expect(
      () => controller.schedule<void>(
        spec: _spec('same-running-id'),
        body: () => duplicateBodyInvocations += 1,
      ),
      throwsA(isA<ToolboxSecurityWorkDuplicateOperationException>()),
    );

    final queued = controller.schedule<int>(
      spec: _spec('same-queued-id'),
      body: () => 3,
    );
    expect(
      () => controller.schedule<void>(
        spec: _spec('same-queued-id'),
        body: () => duplicateBodyInvocations += 1,
      ),
      throwsA(isA<ToolboxSecurityWorkDuplicateOperationException>()),
    );

    releaseRunning.complete();
    await running;
    expect(await queued, 3);
    expect(duplicateBodyInvocations, 0);

    expect(
      await controller.schedule<int>(
        spec: _spec('same-running-id'),
        body: () => 4,
      ),
      4,
    );
    _expectIdle(controller);
  });
}

void _registerPreCancelledWorkNeverEntersTheQueue() {
  test('pre-cancelled work never enters the queue', () async {
    final controller = _controller();
    final token = ToolboxSecurityWorkCancellationToken()..cancel();
    var bodyInvocations = 0;

    final future = controller.schedule<void>(
      spec: _spec('pre-cancelled'),
      cancellationToken: token,
      body: () => bodyInvocations += 1,
    );
    await expectLater(
      future,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(bodyInvocations, 0);
    _expectIdle(controller);
  });
}

void _registerCancellationExposesAZeroPollingOneShotSignal() {
  test('cancellation exposes a zero-polling one-shot signal', () async {
    final token = ToolboxSecurityWorkCancellationToken();
    var completions = 0;
    token.whenCancelled.then((_) => completions += 1);

    token.cancel();
    token.cancel();

    await token.whenCancelled;
    await Future<void>.delayed(Duration.zero);
    expect(token.isCancelled, isTrue);
    expect(completions, 1);
  });
}

void _registerLeaseReleaseIsIdempotentAndReportsDoubleReleaseInTests() {
  test('lease release is idempotent and reports double release in tests', () {
    var releaseCount = 0;
    final doubleReleases = <String>[];
    final lease = ToolboxSecurityWorkLease.forTesting(
      operationId: 'lease-op',
      onRelease: () => releaseCount += 1,
      onDoubleRelease: doubleReleases.add,
    );

    expect(lease.release(), isTrue);
    expect(lease.isReleased, isTrue);
    expect(lease.release(), isFalse);
    expect(releaseCount, 1);
    expect(doubleReleases, <String>['lease-op']);
  });
}

ToolboxSecurityWorkAdmissionController _controller({
  int transientBudgetBytes = 64,
  int memoryHardLanes = 1,
  int cpuSlots = 2,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientBudgetBytes,
    memoryHardLaneCount: memoryHardLanes,
    totalCpuSlots: cpuSlots,
  );
}

ToolboxSecurityWorkSpec _spec(
  String operationId, {
  int peakBytes = 8,
  int memoryHardBytes = 0,
  int cpuSlots = 1,
  bool exclusive = false,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: peakBytes,
    memoryHardBytes: memoryHardBytes,
    cpuSlots: cpuSlots,
    exclusive: exclusive,
  );
}

void _expectIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}
