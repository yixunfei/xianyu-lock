import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

void main() {
  group('VeraCrypt global security-work admission', () {
    _registerUnlockReservesOnlyTheArgon2CandidateThatCanActuallyRun();

    _registerCreateModelUsesBoundedStreamingMemoryAndFullKdfCost();

    _registerHostilePIMIsRejectedBeforeASpecOrWorkerIsAdmitted();

    _registerQueuedLifecycleCancellationStartsZeroRequestAndKDFWork();

    _registerRunningCancellationWipesLateResultBeforeReleasingPermit();

    _registerVeraCryptFATIOModelsUseOneCPUSlotWithoutAKDFLane();

    _registerQueuedFATCancellationPerformsZeroReadDecryptAndHash();

    _registerRunningFATCancellationSettlesWipeAndAbortBeforeCPURelease();

    _registerRunningFATExportCancellationRecordsCommitBeforeCPURelease();

    _registerSharedMemoryHardLaneSerializesVeraCryptWithFileCrypto();
  });
}

void _registerUnlockReservesOnlyTheArgon2CandidateThatCanActuallyRun() {
  test('unlock reserves only the Argon2 candidate that can actually run', () {
    final defaultPim = buildVeraCryptUnlockWorkSpecForTesting(
      operationId: 'unlock-default',
      pim: 0,
    );
    expect(defaultPim.memoryHardBytes, 0);
    expect(defaultPim.estimatedAdditionalPeakBytes, 16 * _mib);

    final pimOne = buildVeraCryptUnlockWorkSpecForTesting(
      operationId: 'unlock-pim-1',
      pim: 1,
    );
    expect(pimOne.memoryHardBytes, 64 * _mib);
    expect(pimOne.estimatedAdditionalPeakBytes, 80 * _mib);

    final pimTwo = buildVeraCryptUnlockWorkSpecForTesting(
      operationId: 'unlock-pim-2',
      pim: 2,
    );
    expect(pimTwo.memoryHardBytes, 96 * _mib);
    expect(pimTwo.estimatedAdditionalPeakBytes, 112 * _mib);

    final pimThree = buildVeraCryptUnlockWorkSpecForTesting(
      operationId: 'unlock-pim-3',
      pim: 3,
    );
    expect(pimThree.memoryHardBytes, 128 * _mib);
    expect(pimThree.estimatedAdditionalPeakBytes, 144 * _mib);

    // The service skips automatic Argon2 header attempts above 128 MiB.
    final pimFour = buildVeraCryptUnlockWorkSpecForTesting(
      operationId: 'unlock-pim-4',
      pim: 4,
    );
    expect(pimFour.memoryHardBytes, 0);
    expect(pimFour.estimatedAdditionalPeakBytes, 16 * _mib);
  });
}

void _registerCreateModelUsesBoundedStreamingMemoryAndFullKdfCost() {
  test('create model uses bounded streaming memory and full KDF cost', () {
    final pbkdf = buildVeraCryptCreateWorkSpecForTesting(
      operationId: 'create-pbkdf',
      sourceLength: ToolboxVeraCryptService.maxFat32ReadBytes,
      pim: 0,
    );
    expect(pbkdf.memoryHardBytes, 0);
    expect(pbkdf.estimatedAdditionalPeakBytes, 32 * _mib);

    final argon = buildVeraCryptCreateWorkSpecForTesting(
      operationId: 'create-argon',
      sourceLength: ToolboxVeraCryptService.maxFat32ReadBytes,
      pim: 1,
      kdf: ToolboxVeraCryptKdf.argon2id,
    );
    expect(argon.memoryHardBytes, 64 * _mib);
    expect(argon.estimatedAdditionalPeakBytes, 96 * _mib);

    final mobileController = _controller(transientBudgetBytes: 80 * _mib);
    var workerInvocations = 0;
    expect(
      () => scheduleVeraCryptSecurityWorkForTesting<void>(
        controller: mobileController,
        spec: argon,
        cancellationToken: ToolboxSecurityWorkCancellationToken(),
        body: () {
          workerInvocations += 1;
        },
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
        ),
      ),
    );
    expect(workerInvocations, 0);
    _expectIdle(mobileController);
  });
}

void _registerHostilePIMIsRejectedBeforeASpecOrWorkerIsAdmitted() {
  test('hostile PIM is rejected before a spec or worker is admitted', () {
    expect(
      () => buildVeraCryptUnlockWorkSpecForTesting(
        operationId: 'hostile-pim',
        pim: -1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildVeraCryptCreateWorkSpecForTesting(
        operationId: 'hostile-create-pim',
        sourceLength: 1,
        pim: -1,
        kdf: ToolboxVeraCryptKdf.argon2id,
      ),
      throwsArgumentError,
    );
  });
}

void _registerQueuedLifecycleCancellationStartsZeroRequestAndKDFWork() {
  test(
    'queued lifecycle cancellation starts zero request and KDF work',
    () async {
      final controller = _controller(cpuSlots: 1);
      final blockerStarted = Completer<void>();
      final releaseBlocker = Completer<void>();
      final cancellationToken = ToolboxSecurityWorkCancellationToken();
      var requestBuilds = 0;
      var kdfInvocations = 0;

      final blocker = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'veracrypt-blocker',
          estimatedAdditionalPeakBytes: _mib,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: () async {
          blockerStarted.complete();
          await releaseBlocker.future;
        },
      );
      await blockerStarted.future;

      final queued = scheduleVeraCryptSecurityWorkForTesting<void>(
        controller: controller,
        spec: buildVeraCryptUnlockWorkSpecForTesting(
          operationId: 'veracrypt-queued-cancel',
          pim: 1,
        ),
        cancellationToken: cancellationToken,
        body: () {
          requestBuilds += 1;
          kdfInvocations += 1;
        },
      );
      final cancellationExpectation = expectLater(
        queued,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      expect(controller.queuedCount, 1);

      cancellationToken.cancel();
      expect(controller.queuedCount, 0);
      await cancellationExpectation;
      expect(requestBuilds, 0);
      expect(kdfInvocations, 0);
      expect(controller.runningCount, 1);

      releaseBlocker.complete();
      await blocker;
      _expectIdle(controller);
    },
  );
}

void _registerRunningCancellationWipesLateResultBeforeReleasingPermit() {
  test(
    'running cancellation wipes late result before releasing permit',
    () async {
      final controller = _controller(cpuSlots: 1);
      final cancellationToken = ToolboxSecurityWorkCancellationToken();
      final workerStarted = Completer<void>();
      final releaseWorker = Completer<void>();
      final disposalStarted = Completer<void>();
      final releaseDisposal = Completer<void>();
      final successorStarted = Completer<void>();
      final sensitiveResult = Uint8List.fromList(<int>[7, 6, 5, 4]);

      final cancelled = scheduleVeraCryptSecurityWorkForTesting<Uint8List>(
        controller: controller,
        spec: buildVeraCryptUnlockWorkSpecForTesting(
          operationId: 'veracrypt-running-cancel',
          pim: 1,
        ),
        cancellationToken: cancellationToken,
        body: () async {
          workerStarted.complete();
          await releaseWorker.future;
          return sensitiveResult;
        },
        disposeCancelledResult: (result) async {
          result.fillRange(0, result.length, 0);
          disposalStarted.complete();
          await releaseDisposal.future;
        },
      );
      final cancellationExpectation = expectLater(
        cancelled,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await workerStarted.future;
      cancellationToken.cancel();

      final successor = controller.schedule<int>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'veracrypt-after-cancel',
          estimatedAdditionalPeakBytes: _mib,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: () {
          successorStarted.complete();
          return 9;
        },
      );

      releaseWorker.complete();
      await disposalStarted.future;
      expect(sensitiveResult, everyElement(0));
      expect(controller.runningCount, 1);
      expect(controller.memoryHardLanesInUse, 1);
      expect(successorStarted.isCompleted, isFalse);

      releaseDisposal.complete();
      await cancellationExpectation;
      await successorStarted.future;
      expect(await successor, 9);
      _expectIdle(controller);
    },
  );
}

void _registerVeraCryptFATIOModelsUseOneCPUSlotWithoutAKDFLane() {
  test('VeraCrypt FAT I/O models use one CPU slot without a KDF lane', () {
    final directory = buildVeraCryptFatDirectoryWorkSpecForTesting(
      operationId: 'fat-directory-model',
    );
    final streamed = buildVeraCryptFatStreamWorkSpecForTesting(
      operationId: 'fat-stream-model',
    );
    final web = buildVeraCryptFatWebWorkSpecForTesting(
      operationId: 'fat-web-model',
      readLength: ToolboxVeraCryptService.maxFat32ReadBytes,
    );

    expect(directory.estimatedAdditionalPeakBytes, 32 * _mib);
    expect(streamed.estimatedAdditionalPeakBytes, 24 * _mib);
    expect(web.estimatedAdditionalPeakBytes, 216 * _mib);
    for (final spec in <ToolboxSecurityWorkSpec>[directory, streamed, web]) {
      expect(spec.memoryHardBytes, 0);
      expect(spec.cpuSlots, 1);
    }
    expect(
      () => buildVeraCryptFatWebWorkSpecForTesting(
        operationId: 'fat-web-negative',
        readLength: -1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildVeraCryptFatWebWorkSpecForTesting(
        operationId: 'fat-web-oversized',
        readLength: ToolboxVeraCryptService.maxFat32ReadBytes + 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerQueuedFATCancellationPerformsZeroReadDecryptAndHash() {
  test('queued FAT cancellation performs zero read decrypt and hash', () async {
    final controller = _controller(cpuSlots: 1);
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final admissionCancellation = ToolboxSecurityWorkCancellationToken();
    final serviceCancellation = ToolboxVeraCryptCancellationToken();
    var reads = 0;
    var decrypts = 0;
    var hashes = 0;

    final blocker = controller.schedule<void>(
      spec: const ToolboxSecurityWorkSpec(
        operationId: 'fat-queued-blocker',
        estimatedAdditionalPeakBytes: _mib,
        memoryHardBytes: 0,
        cpuSlots: 1,
      ),
      body: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    final queued = scheduleVeraCryptSecurityWorkForTesting<void>(
      controller: controller,
      spec: buildVeraCryptFatStreamWorkSpecForTesting(
        operationId: 'fat-queued-cancel',
      ),
      cancellationToken: admissionCancellation,
      body: () {
        serviceCancellation.throwIfCancelled();
        reads += 1;
        decrypts += 1;
        hashes += 1;
      },
    );
    final cancellationExpectation = expectLater(
      queued,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(controller.queuedCount, 1);

    admissionCancellation.cancel();
    serviceCancellation.cancel();
    await cancellationExpectation;
    expect(reads, 0);
    expect(decrypts, 0);
    expect(hashes, 0);
    expect(controller.queuedCount, 0);

    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerRunningFATCancellationSettlesWipeAndAbortBeforeCPURelease() {
  test(
    'running FAT cancellation settles wipe and abort before CPU release',
    () async {
      final controller = _controller(cpuSlots: 1);
      final admissionCancellation = ToolboxSecurityWorkCancellationToken();
      final serviceCancellation = ToolboxVeraCryptCancellationToken();
      final readStarted = Completer<void>();
      final releaseRead = Completer<void>();
      final cleanupStarted = Completer<void>();
      final releaseCleanup = Completer<void>();
      final successorStarted = Completer<void>();
      var hashes = 0;

      final cancelled = scheduleVeraCryptSecurityWorkForTesting<void>(
        controller: controller,
        spec: buildVeraCryptFatStreamWorkSpecForTesting(
          operationId: 'fat-running-cancel',
        ),
        cancellationToken: admissionCancellation,
        body: () async {
          try {
            readStarted.complete();
            await releaseRead.future;
            serviceCancellation.throwIfCancelled();
            hashes += 1;
          } finally {
            cleanupStarted.complete();
            await releaseCleanup.future;
          }
        },
      );
      final cancellationExpectation = expectLater(
        cancelled,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await readStarted.future;
      admissionCancellation.cancel();
      serviceCancellation.cancel();

      final successor = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'fat-after-running-cancel',
          estimatedAdditionalPeakBytes: _mib,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: successorStarted.complete,
      );
      releaseRead.complete();
      await cleanupStarted.future;

      expect(hashes, 0);
      expect(controller.runningCount, 1);
      expect(successorStarted.isCompleted, isFalse);

      releaseCleanup.complete();
      await cancellationExpectation;
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerRunningFATExportCancellationRecordsCommitBeforeCPURelease() {
  test(
    'running FAT export cancellation records commit before CPU release',
    () async {
      final controller = _controller(cpuSlots: 1);
      final admissionCancellation = ToolboxSecurityWorkCancellationToken();
      final committed = Completer<void>();
      final releaseBody = Completer<void>();
      final disposalStarted = Completer<void>();
      final releaseDisposal = Completer<void>();
      final successorStarted = Completer<void>();
      var committedOutcomeRecorded = false;

      final cancelled = scheduleVeraCryptSecurityWorkForTesting<bool>(
        controller: controller,
        spec: buildVeraCryptFatStreamWorkSpecForTesting(
          operationId: 'fat-export-late-commit',
        ),
        cancellationToken: admissionCancellation,
        body: () async {
          // Models the no-await region immediately after an atomic rename.
          committed.complete();
          await releaseBody.future;
          return true;
        },
        disposeCancelledResult: (wasCommitted) async {
          committedOutcomeRecorded = wasCommitted;
          disposalStarted.complete();
          await releaseDisposal.future;
        },
      );
      final cancellationExpectation = expectLater(
        cancelled,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await committed.future;
      admissionCancellation.cancel();

      final successor = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'fat-after-late-commit',
          estimatedAdditionalPeakBytes: _mib,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: successorStarted.complete,
      );
      releaseBody.complete();
      await disposalStarted.future;

      expect(committedOutcomeRecorded, isTrue);
      expect(controller.runningCount, 1);
      expect(successorStarted.isCompleted, isFalse);

      releaseDisposal.complete();
      await cancellationExpectation;
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerSharedMemoryHardLaneSerializesVeraCryptWithFileCrypto() {
  test(
    'shared memory-hard lane serializes VeraCrypt with File Crypto',
    () async {
      final controller = _controller(cpuSlots: 2);
      final otherStarted = Completer<void>();
      final releaseOther = Completer<void>();
      final veraStarted = Completer<void>();
      var maximumActive = 0;
      var active = 0;

      final other = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: buildFileCryptoWorkSpecForTesting(
          operationId: 'file-memory-hard-work',
          strength: ToolboxCryptoStrength.standard,
          sourceLength: 1,
          memoryFallback: false,
        ),
        operation: () async {
          active += 1;
          maximumActive = active > maximumActive ? active : maximumActive;
          otherStarted.complete();
          await releaseOther.future;
          active -= 1;
        },
      );
      await otherStarted.future;

      final vera = scheduleVeraCryptSecurityWorkForTesting<void>(
        controller: controller,
        spec: buildVeraCryptUnlockWorkSpecForTesting(
          operationId: 'veracrypt-memory-hard-work',
          pim: 1,
        ),
        cancellationToken: ToolboxSecurityWorkCancellationToken(),
        body: () {
          active += 1;
          maximumActive = active > maximumActive ? active : maximumActive;
          veraStarted.complete();
          active -= 1;
        },
      );

      await Future<void>.delayed(Duration.zero);
      expect(veraStarted.isCompleted, isFalse);
      expect(controller.queuedCount, 1);
      expect(controller.memoryHardLanesInUse, 1);

      releaseOther.complete();
      await other;
      await veraStarted.future;
      await vera;
      expect(maximumActive, 1);
      _expectIdle(controller);
    },
  );
}

ToolboxSecurityWorkAdmissionController _controller({
  int transientBudgetBytes = 512 * _mib,
  int memoryHardLaneCount = 1,
  int cpuSlots = 2,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientBudgetBytes,
    memoryHardLaneCount: memoryHardLaneCount,
    totalCpuSlots: cpuSlots,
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
