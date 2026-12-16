import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

ToolboxCryptoKeyFileInput _entry(String name, int length) {
  final source = Uint8List(length);
  final entry = ToolboxCryptoKeyFileInput(name: name, bytes: source);
  source.fillRange(0, source.length, 0);
  return entry;
}

void _wipeEntries(Iterable<ToolboxCryptoKeyFileInput> entries) {
  for (final entry in entries) {
    entry.bytes.fillRange(0, entry.bytes.length, 0);
  }
}

ToolboxSecurityWorkAdmissionController _controller({int totalMib = 128}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: totalMib * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec _blockingSpec(String operationId) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: 8 * _mib,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

void main() {
  _registerKeyFileCombineModelsThreeBoundedCopiesWithoutAKDFLane();

  _registerKeyFileGenerationKeepsRandomAndKDFWorkInTheSharedLanes();

  _registerPermanentlyOversizedCombineStartsNoRequestOrWorker();

  _registerQueuedCombineCancellationPerformsZeroRequestOrWorkerWork();

  _registerRunningCombineKeepsTheCPUSlotThroughResultWiping();
}

void _registerKeyFileCombineModelsThreeBoundedCopiesWithoutAKDFLane() {
  test('key-file combine models three bounded copies without a KDF lane', () {
    final entries = <ToolboxCryptoKeyFileInput>[
      for (var index = 0; index < 8; index += 1)
        _entry('entry_$index.key', _mib),
    ];
    addTearDown(() => _wipeEntries(entries));

    final spec = buildCryptoKeyFileCombineWorkSpecForTesting(
      operationId: 'combine-max',
      entries: entries,
    );

    expect(spec.estimatedAdditionalPeakBytes, 40 * _mib);
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
    expect(spec.exclusive, isFalse);

    final stegoSpec = buildStegoKeyFileCombineWorkSpecForTesting(
      operationId: 'stego-combine-max',
      entryLengths: List<int>.filled(8, _mib, growable: false),
    );
    expect(stegoSpec.estimatedAdditionalPeakBytes, 40 * _mib);
    expect(stegoSpec.memoryHardBytes, 0);
    expect(stegoSpec.cpuSlots, 1);
  });
}

void _registerKeyFileGenerationKeepsRandomAndKDFWorkInTheSharedLanes() {
  test('key-file generation keeps random and KDF work in the shared lanes', () {
    final random = buildKeyFileGenerationWorkSpecForTesting(
      operationId: 'keyfile-random-max',
      length: _mib,
    );
    final derived = buildKeyFileGenerationWorkSpecForTesting(
      operationId: 'keyfile-derived-max',
      length: _mib,
      memoryHardBytes: 128 * _mib,
    );

    expect(random.estimatedAdditionalPeakBytes, 19 * _mib);
    expect(random.memoryHardBytes, 0);
    expect(random.cpuSlots, 1);
    expect(derived.estimatedAdditionalPeakBytes, 147 * _mib);
    expect(derived.memoryHardBytes, 128 * _mib);
    expect(derived.cpuSlots, 1);
  });
}

void _registerPermanentlyOversizedCombineStartsNoRequestOrWorker() {
  test('permanently oversized combine starts no request or worker', () {
    final entries = <ToolboxCryptoKeyFileInput>[
      for (var index = 0; index < 8; index += 1)
        _entry('entry_$index.key', _mib),
    ];
    addTearDown(() => _wipeEntries(entries));
    final controller = _controller(totalMib: 39);
    var requestCopies = 0;
    var workerInvocations = 0;

    expect(
      () => controller.schedule<void>(
        spec: buildCryptoKeyFileCombineWorkSpecForTesting(
          operationId: 'combine-permanent-reject',
          entries: entries,
        ),
        body: () {
          requestCopies += 1;
          workerInvocations += 1;
        },
      ),
      throwsA(isA<ToolboxSecurityWorkResourceLimitException>()),
    );
    expect(requestCopies, 0);
    expect(workerInvocations, 0);
  });
}

void _registerQueuedCombineCancellationPerformsZeroRequestOrWorkerWork() {
  test(
    'queued combine cancellation performs zero request or worker work',
    () async {
      final entry = _entry('queued.key', 32);
      addTearDown(() => _wipeEntries(<ToolboxCryptoKeyFileInput>[entry]));
      final controller = _controller();
      final blockerStarted = Completer<void>();
      final releaseBlocker = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: _blockingSpec('combine-blocker'),
        body: () async {
          blockerStarted.complete();
          await releaseBlocker.future;
        },
      );
      await blockerStarted.future;
      final token = ToolboxSecurityWorkCancellationToken();
      var requestCopies = 0;
      var workerInvocations = 0;
      final queued = controller.schedule<void>(
        spec: buildCryptoKeyFileCombineWorkSpecForTesting(
          operationId: 'combine-queued',
          entries: <ToolboxCryptoKeyFileInput>[entry],
        ),
        cancellationToken: token,
        body: () {
          requestCopies += 1;
          workerInvocations += 1;
        },
      );
      final expectation = expectLater(
        queued,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );

      token.cancel();
      await expectation;
      expect(requestCopies, 0);
      expect(workerInvocations, 0);
      releaseBlocker.complete();
      await blocker;
    },
  );
}

void _registerRunningCombineKeepsTheCPUSlotThroughResultWiping() {
  test('running combine keeps the CPU slot through result wiping', () async {
    final entry = _entry('running.key', 32);
    addTearDown(() => _wipeEntries(<ToolboxCryptoKeyFileInput>[entry]));
    final combined = ToolboxCryptoService().combineKeyFiles(
      <ToolboxCryptoKeyFileInput>[entry],
    );
    addTearDown(() => combined.bytes.fillRange(0, combined.bytes.length, 0));
    final controller = _controller();
    final token = ToolboxSecurityWorkCancellationToken();
    final workerStarted = Completer<void>();
    final releaseWorker = Completer<void>();
    final wipeStarted = Completer<void>();
    final releaseWipe = Completer<void>();
    final successorStarted = Completer<void>();

    final cancelled = controller.schedule<ToolboxCryptoCombinedKeyFileResult>(
      spec: buildCryptoKeyFileCombineWorkSpecForTesting(
        operationId: 'combine-running',
        entries: <ToolboxCryptoKeyFileInput>[entry],
      ),
      cancellationToken: token,
      body: () async {
        workerStarted.complete();
        await releaseWorker.future;
        return combined;
      },
      disposeCancelledResult: (result) async {
        result.bytes.fillRange(0, result.bytes.length, 0);
        wipeStarted.complete();
        await releaseWipe.future;
      },
    );
    final expectation = expectLater(
      cancelled,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await workerStarted.future;
    final successor = controller.schedule<void>(
      spec: _blockingSpec('combine-successor'),
      body: successorStarted.complete,
    );

    token.cancel();
    releaseWorker.complete();
    await wipeStarted.future;
    expect(combined.bytes, everyElement(0));
    expect(successorStarted.isCompleted, isFalse);
    expect(controller.cpuSlotsInUse, 1);

    releaseWipe.complete();
    await expectation;
    await successor;
    expect(successorStarted.isCompleted, isTrue);
    expect(controller.runningCount, 0);
    expect(controller.cpuSlotsInUse, 0);
  });
}
