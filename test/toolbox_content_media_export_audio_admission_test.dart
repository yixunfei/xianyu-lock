import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_content_media_codec_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  const mib = 1024 * 1024;

  group('Content Media export admission', () {
    _registerUsesAConservativeCPUOnlyCopyAndWriterModel(mib);

    _registerPermanentRejectionPerformsZeroCopyAndZeroExportWork(mib);

    _registerQueuedCancellationPerformsZeroCopyAndZeroExportWork(mib);

    _registerStalledPickerCancellationWipesCopyAndReleasesPermit(mib);

    _registerLateNativeOrWebCommitSurvivesCancellationAfterWipeAndCleanup(mib);

    _registerScreenFacingSavePathRetainsOnlyTheBasename(mib);

    _registerRealNativeWriterVerifiesAndCommitsAnAbsentTarget(mib);

    _registerNativeWriterRejectsOversizedAndExistingTargetsBeforePendingOpen(
      mib,
    );

    _registerNativeWriterRejectsANoFollowSymlinkTargetWhenSupported(mib);

    _registerNativePendingSymlinkExchangeCannotTruncateANonEmptyVictim(mib);

    _registerRealNativeRunningCancelDeletesPendingBeforePermitRelease(mib);

    _registerRealNativeLateCommitRemainsSuccessAndBlocksSuccessor(mib);
  });

  group('Content Media audio preview admission', () {
    _registerOldCompletionCannotReleaseSuccessorPreviewOwnership(mib);

    _registerUsesAConservativeCPUOnlyCopyHashAndTempIOModel(mib);

    _registerMaximumEncodedAudioFitsThe320MiBWebBudget(mib);

    _registerQueuedCancellationPerformsZeroCopyAndZeroSourceSetup(mib);

    _registerNeverCompletingAudioStartCancelsAndReleasesPermit(mib);

    _registerRunningCancellationWipesBytesAndReleasesTempSourceBeforePermit(
      mib,
    );

    _registerSourceSetupFailureCleansItsLeaseAndWipesTheOwnedCopy(mib);
  });
}

void _registerUsesAConservativeCPUOnlyCopyAndWriterModel(int mib) {
  test('uses a conservative CPU-only copy and writer model', () {
    final spec = buildContentMediaExportWorkSpecForTesting(
      operationId: 'content-export-model',
      sourceBytes: 7 * mib,
    );

    expect(spec.estimatedAdditionalPeakBytes, 37 * mib);
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
  });
}

void _registerPermanentRejectionPerformsZeroCopyAndZeroExportWork(int mib) {
  test('permanent rejection performs zero copy and zero export work', () async {
    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 16 * mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var copyCount = 0;
    var exportCount = 0;

    await expectLater(
      scheduleContentMediaExportForTesting(
        controller: controller,
        sourceBytes: _secretBytes(1),
        hooks: ContentMediaCopyHooksForTesting(
          onCopyCreated: (_) => copyCount += 1,
        ),
        exportOperation: (_) async {
          exportCount += 1;
          return const ContentMediaExportResultForTesting(
            savedPath: 'should-not-exist.bin',
            committed: true,
            cancelledByUser: false,
          );
        },
      ),
      throwsA(isA<ToolboxSecurityWorkResourceLimitException>()),
    );

    expect(copyCount, 0);
    expect(exportCount, 0);
    _expectIdle(controller);
  });
}

void _registerQueuedCancellationPerformsZeroCopyAndZeroExportWork(int mib) {
  test('queued cancellation performs zero copy and zero export work', () async {
    final controller = _controller(cpuSlots: 1);
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _spec('content-export-blocker'),
      body: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    final cancellation = ToolboxSecurityWorkCancellationToken();
    var copyCount = 0;
    var exportCount = 0;
    final export = scheduleContentMediaExportForTesting(
      controller: controller,
      sourceBytes: _secretBytes(64),
      cancellationToken: cancellation,
      hooks: ContentMediaCopyHooksForTesting(
        onCopyCreated: (_) => copyCount += 1,
      ),
      exportOperation: (_) async {
        exportCount += 1;
        return const ContentMediaExportResultForTesting(
          savedPath: 'should-not-exist.bin',
          committed: true,
          cancelledByUser: false,
        );
      },
    );
    final exportExpectation = expectLater(
      export,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );

    cancellation.cancel();
    await exportExpectation;
    expect(copyCount, 0);
    expect(exportCount, 0);

    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerStalledPickerCancellationWipesCopyAndReleasesPermit(int mib) {
  test('stalled picker cancellation wipes copy and releases permit', () async {
    final controller = _controller(cpuSlots: 1);
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final pickerStarted = Completer<void>();
    final neverReturningPicker = Completer<String?>();
    late Uint8List ownedCopy;

    final export = scheduleContentMediaExportForTesting(
      controller: controller,
      sourceBytes: _secretBytes(96),
      cancellationToken: cancellation,
      hooks: ContentMediaCopyHooksForTesting(
        onCopyCreated: (bytes) => ownedCopy = bytes,
      ),
      exportOperation: (_) async {
        pickerStarted.complete();
        await awaitContentMediaCancellableInteractionForTesting<String?>(
          neverReturningPicker.future,
          cancellationToken: cancellation,
          timeout: const Duration(minutes: 1),
        );
        return const ContentMediaExportResultForTesting(
          savedPath: null,
          committed: false,
          cancelledByUser: false,
        );
      },
    );
    final exportExpectation = expectLater(
      export,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await pickerStarted.future;
    cancellation.cancel();

    final successorStarted = Completer<void>();
    final successor = controller.schedule<void>(
      spec: _spec('content-picker-stall-successor'),
      body: () => successorStarted.complete(),
    );
    await exportExpectation;
    await successorStarted.future;
    await successor;

    expect(ownedCopy, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerLateNativeOrWebCommitSurvivesCancellationAfterWipeAndCleanup(
  int mib,
) {
  test(
    'late native or Web commit survives cancellation after wipe and cleanup',
    () async {
      final controller = _controller(cpuSlots: 1);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final commitReached = Completer<void>();
      final releaseOperation = Completer<void>();
      final disposalStarted = Completer<void>();
      final releaseDisposal = Completer<void>();
      final copyWiped = Completer<void>();
      late Uint8List ownedCopy;

      final export = scheduleContentMediaExportForTesting(
        controller: controller,
        sourceBytes: _secretBytes(96),
        cancellationToken: cancellation,
        hooks: ContentMediaCopyHooksForTesting(
          onCopyCreated: (bytes) => ownedCopy = bytes,
          onCopyWiped: (_) => copyWiped.complete(),
        ),
        exportOperation: (_) async {
          commitReached.complete();
          await releaseOperation.future;
          return const ContentMediaExportResultForTesting(
            savedPath: r'C:\private\exports\content-output.cvm',
            committed: true,
            cancelledByUser: false,
          );
        },
        disposeCancelledResult: (result) async {
          expect(result.committed, isTrue);
          expect(ownedCopy, everyElement(0));
          disposalStarted.complete();
          await releaseDisposal.future;
        },
      );
      await commitReached.future;
      cancellation.cancel();

      final successorStarted = Completer<void>();
      final successor = controller.schedule<void>(
        spec: _spec('content-export-successor'),
        body: () => successorStarted.complete(),
      );
      expect(successorStarted.isCompleted, isFalse);

      releaseOperation.complete();
      await copyWiped.future;
      await disposalStarted.future;
      expect(ownedCopy, everyElement(0));
      expect(successorStarted.isCompleted, isFalse);

      releaseDisposal.complete();
      final result = await export;
      expect(result.committed, isTrue);
      expect(result.savedPath, endsWith('content-output.cvm'));
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerScreenFacingSavePathRetainsOnlyTheBasename(int mib) {
  test('screen-facing save path retains only the basename', () {
    final displayed = contentMediaDisplayedSavePathForTesting(
      r'C:\Users\alice-secret\Documents\content-output.cvm',
    );

    expect(displayed, 'content-output.cvm');
    expect(displayed, isNot(contains('alice-secret')));
    expect(contentMediaDisplayedSavePathForTesting(null), isNull);
  });
}

void _registerRealNativeWriterVerifiesAndCommitsAnAbsentTarget(int mib) {
  test('real native writer verifies and commits an absent target', () async {
    final directory = await Directory.systemTemp.createTemp(
      'content_media_native_export_',
    );
    addTearDown(() => directory.delete(recursive: true));
    final target = File(path.join(directory.path, 'content-output.cvm'));
    final source = _secretBytes(96 * 1024);
    final cancellation = ToolboxSecurityWorkCancellationToken();

    final result = await scheduleContentMediaExportForTesting(
      controller: _controller(cpuSlots: 1),
      sourceBytes: source,
      cancellationToken: cancellation,
      exportOperation: (owned) => writeContentMediaNativeExportForTesting(
        bytes: owned,
        targetPath: target.path,
        cancellationToken: cancellation,
      ),
    );

    expect(result.committed, isTrue);
    expect(result.savedPath, 'content-output.cvm');
    expect(await target.readAsBytes(), source);
  });
}

void _registerNativeWriterRejectsOversizedAndExistingTargetsBeforePendingOpen(
  int mib,
) {
  test(
    'native writer rejects oversized and existing targets before pending open',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'content_media_native_reject_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final target = File(path.join(directory.path, 'existing.cvm'));
      final original = _secretBytes(32);
      await target.writeAsBytes(original, flush: true);
      var pendingOpens = 0;

      await expectLater(
        writeContentMediaNativeExportForTesting(
          bytes: _secretBytes(64),
          targetPath: target.path,
          cancellationToken: ToolboxSecurityWorkCancellationToken(),
          hooks: ContentMediaNativeExportHooksForTesting(
            onPendingOpened: (_) => pendingOpens += 1,
          ),
        ),
        throwsA(isA<ToolboxContentMediaException>()),
      );
      await expectLater(
        writeContentMediaNativeExportForTesting(
          bytes: _secretBytes(64),
          targetPath: List<String>.filled(4097, 'x').join(),
          cancellationToken: ToolboxSecurityWorkCancellationToken(),
          hooks: ContentMediaNativeExportHooksForTesting(
            onPendingOpened: (_) => pendingOpens += 1,
          ),
        ),
        throwsA(isA<ToolboxContentMediaException>()),
      );

      expect(pendingOpens, 0);
      expect(await target.readAsBytes(), original);
    },
  );
}

void _registerNativeWriterRejectsANoFollowSymlinkTargetWhenSupported(int mib) {
  test(
    'native writer rejects a no-follow symlink target when supported',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'content_media_native_symlink_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final victim = File(path.join(directory.path, 'victim.bin'));
      final victimBytes = _secretBytes(48);
      await victim.writeAsBytes(victimBytes, flush: true);
      final link = Link(path.join(directory.path, 'selected-output.cvm'));
      try {
        await link.create(victim.path);
      } on FileSystemException {
        return;
      }

      await expectLater(
        writeContentMediaNativeExportForTesting(
          bytes: _secretBytes(64),
          targetPath: link.path,
          cancellationToken: ToolboxSecurityWorkCancellationToken(),
        ),
        throwsA(isA<ToolboxContentMediaException>()),
      );
      expect(await victim.readAsBytes(), victimBytes);
    },
  );
}

void _registerNativePendingSymlinkExchangeCannotTruncateANonEmptyVictim(
  int mib,
) {
  test(
    'native pending symlink exchange cannot truncate a non-empty victim',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'content_media_pending_symlink_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final target = File(path.join(directory.path, 'content-output.cvm'));
      final victim = File(path.join(directory.path, 'victim.bin'));
      final victimBytes = Uint8List.fromList(const <int>[
        0x61,
        0x62,
        0x63,
        0x64,
      ]);
      addTearDown(() => victimBytes.fillRange(0, victimBytes.length, 0));
      await victim.writeAsBytes(victimBytes, flush: true);

      final probe = Link(path.join(directory.path, 'link-probe'));
      try {
        await probe.create(victim.path);
        await probe.delete();
      } on FileSystemException {
        return;
      }

      String? pendingPath;
      await expectLater(
        writeContentMediaNativeExportForTesting(
          bytes: _secretBytes(64),
          targetPath: target.path,
          cancellationToken: ToolboxSecurityWorkCancellationToken(),
          hooks: ContentMediaNativeExportHooksForTesting(
            beforePendingOpen: (value) async {
              pendingPath = value;
              await File(value).delete();
              await Link(value).create(victim.path);
            },
          ),
        ),
        throwsA(isA<ToolboxContentMediaException>()),
      );

      expect(await victim.readAsBytes(), victimBytes);
      expect(await target.exists(), isFalse);
      expect(pendingPath, isNotNull);
      expect(
        await FileSystemEntity.type(pendingPath!, followLinks: false),
        FileSystemEntityType.notFound,
      );
    },
  );
}

void _registerRealNativeRunningCancelDeletesPendingBeforePermitRelease(
  int mib,
) {
  test(
    'real native running cancel deletes pending before permit release',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'content_media_native_cancel_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final target = File(path.join(directory.path, 'cancelled.cvm'));
      final controller = _controller(cpuSlots: 1);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final firstChunkWritten = Completer<void>();
      final releaseChunk = Completer<void>();
      var blocked = false;
      String? pendingPath;

      final export = scheduleContentMediaExportForTesting(
        controller: controller,
        sourceBytes: _secretBytes(160 * 1024),
        cancellationToken: cancellation,
        exportOperation: (owned) => writeContentMediaNativeExportForTesting(
          bytes: owned,
          targetPath: target.path,
          cancellationToken: cancellation,
          hooks: ContentMediaNativeExportHooksForTesting(
            onPendingOpened: (value) => pendingPath = value,
            afterChunkWritten: () async {
              if (!blocked) {
                blocked = true;
                firstChunkWritten.complete();
                await releaseChunk.future;
              }
            },
          ),
        ),
      );
      final exportExpectation = expectLater(
        export,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await firstChunkWritten.future;
      cancellation.cancel();

      final successorStarted = Completer<void>();
      final successor = controller.schedule<void>(
        spec: _spec('content-native-cancel-successor'),
        body: () => successorStarted.complete(),
      );
      expect(successorStarted.isCompleted, isFalse);
      releaseChunk.complete();
      await exportExpectation;
      await successorStarted.future;
      await successor;

      expect(pendingPath, isNotNull);
      expect(await File(pendingPath!).exists(), isFalse);
      expect(await target.exists(), isFalse);
      _expectIdle(controller);
    },
  );
}

void _registerRealNativeLateCommitRemainsSuccessAndBlocksSuccessor(int mib) {
  test(
    'real native late commit remains success and blocks successor',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'content_media_native_late_commit_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final target = File(path.join(directory.path, 'committed.cvm'));
      final controller = _controller(cpuSlots: 1);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final commitReached = Completer<void>();
      final releaseCommit = Completer<void>();
      late Uint8List ownedCopy;

      final export = scheduleContentMediaExportForTesting(
        controller: controller,
        sourceBytes: _secretBytes(80 * 1024),
        cancellationToken: cancellation,
        hooks: ContentMediaCopyHooksForTesting(
          onCopyCreated: (bytes) => ownedCopy = bytes,
        ),
        exportOperation: (owned) => writeContentMediaNativeExportForTesting(
          bytes: owned,
          targetPath: target.path,
          cancellationToken: cancellation,
          hooks: ContentMediaNativeExportHooksForTesting(
            afterCommit: () async {
              commitReached.complete();
              await releaseCommit.future;
            },
          ),
        ),
      );
      await commitReached.future;
      cancellation.cancel();

      final successorStarted = Completer<void>();
      final successor = controller.schedule<void>(
        spec: _spec('content-native-commit-successor'),
        body: () => successorStarted.complete(),
      );
      expect(await target.exists(), isTrue);
      expect(successorStarted.isCompleted, isFalse);
      releaseCommit.complete();

      final result = await export;
      expect(result.committed, isTrue);
      expect(result.savedPath, 'committed.cvm');
      expect(ownedCopy, everyElement(0));
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerOldCompletionCannotReleaseSuccessorPreviewOwnership(int mib) {
  test('old completion cannot release successor preview ownership', () {
    final guard = ContentMediaAudioPreviewOwnershipGuard();
    final oldPreview = Object();
    final successorPreview = Object();

    final oldGeneration = guard.adopt(oldPreview);
    final successorGeneration = guard.adopt(successorPreview);

    expect(guard.release(oldPreview, oldGeneration), isFalse);
    expect(guard.owns(successorPreview, successorGeneration), isTrue);
    expect(guard.release(successorPreview, successorGeneration), isTrue);
    expect(guard.release(successorPreview, successorGeneration), isFalse);
  });
}

void _registerUsesAConservativeCPUOnlyCopyHashAndTempIOModel(int mib) {
  test('uses a conservative CPU-only copy, hash, and temp-I/O model', () {
    final spec = buildContentMediaAudioPreviewWorkSpecForTesting(
      operationId: 'content-audio-model',
      sourceBytes: 7 * mib,
    );

    expect(spec.estimatedAdditionalPeakBytes, 37 * mib);
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
  });
}

void _registerMaximumEncodedAudioFitsThe320MiBWebBudget(int mib) {
  test('maximum encoded audio fits the 320 MiB Web budget', () {
    final spec = buildContentMediaAudioPreviewWorkSpecForTesting(
      operationId: 'content-audio-web-maximum',
      sourceBytes: 96 * mib,
    );

    expect(spec.estimatedAdditionalPeakBytes, 304 * mib);
    expect(spec.estimatedAdditionalPeakBytes, lessThanOrEqualTo(320 * mib));
  });
}

void _registerQueuedCancellationPerformsZeroCopyAndZeroSourceSetup(int mib) {
  test(
    'queued cancellation performs zero copy and zero source setup',
    () async {
      final controller = _controller(cpuSlots: 1);
      final blockerStarted = Completer<void>();
      final releaseBlocker = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: _spec('content-audio-blocker'),
        body: () async {
          blockerStarted.complete();
          await releaseBlocker.future;
        },
      );
      await blockerStarted.future;

      final cancellation = ToolboxSecurityWorkCancellationToken();
      var copyCount = 0;
      var startCount = 0;
      var cleanupCount = 0;
      final preview = scheduleContentMediaAudioPreviewForTesting(
        controller: controller,
        sourceBytes: _secretBytes(64),
        cancellationToken: cancellation,
        hooks: ContentMediaCopyHooksForTesting(
          onCopyCreated: (_) => copyCount += 1,
        ),
        startPreview: (_) async => startCount += 1,
        cleanupPreview: () async => cleanupCount += 1,
      );
      final previewExpectation = expectLater(
        preview,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );

      cancellation.cancel();
      await previewExpectation;
      expect(copyCount, 0);
      expect(startCount, 0);
      expect(cleanupCount, 0);

      releaseBlocker.complete();
      await blocker;
      _expectIdle(controller);
    },
  );
}

void _registerNeverCompletingAudioStartCancelsAndReleasesPermit(int mib) {
  test('never-completing audio start cancels and releases permit', () async {
    final controller = _controller(cpuSlots: 1);
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final startInvoked = Completer<void>();
    final neverCompletes = Completer<void>();
    late Uint8List ownedCopy;
    var cleanupCount = 0;

    final preview = scheduleContentMediaAudioPreviewForTesting(
      controller: controller,
      sourceBytes: _secretBytes(128),
      cancellationToken: cancellation,
      startTimeout: const Duration(minutes: 1),
      hooks: ContentMediaCopyHooksForTesting(
        onCopyCreated: (bytes) => ownedCopy = bytes,
      ),
      startPreview: (_) {
        startInvoked.complete();
        return neverCompletes.future;
      },
      cleanupPreview: () async => cleanupCount += 1,
    );
    final previewExpectation = expectLater(
      preview,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await startInvoked.future;
    cancellation.cancel();

    final successorStarted = Completer<void>();
    final successor = controller.schedule<void>(
      spec: _spec('content-audio-stall-successor'),
      body: () => successorStarted.complete(),
    );
    await previewExpectation;
    await successorStarted.future;
    await successor;

    expect(cleanupCount, 1);
    expect(ownedCopy, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerRunningCancellationWipesBytesAndReleasesTempSourceBeforePermit(
  int mib,
) {
  test(
    'running cancellation wipes bytes and releases temp source before permit',
    () async {
      final controller = _controller(cpuSlots: 1);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final sourceSetupStarted = Completer<void>();
      final releaseSourceSetup = Completer<void>();
      final cleanupStarted = Completer<void>();
      final releaseCleanup = Completer<void>();
      late Uint8List ownedCopy;

      final preview = scheduleContentMediaAudioPreviewForTesting(
        controller: controller,
        sourceBytes: _secretBytes(128),
        cancellationToken: cancellation,
        hooks: ContentMediaCopyHooksForTesting(
          onCopyCreated: (bytes) => ownedCopy = bytes,
        ),
        startPreview: (_) async {
          sourceSetupStarted.complete();
          await releaseSourceSetup.future;
        },
        cleanupPreview: () async {
          expect(ownedCopy, everyElement(0));
          cleanupStarted.complete();
          await releaseCleanup.future;
        },
      );
      final previewExpectation = expectLater(
        preview,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await sourceSetupStarted.future;

      cancellation.cancel();
      final successorStarted = Completer<void>();
      final successor = controller.schedule<void>(
        spec: _spec('content-audio-successor'),
        body: () => successorStarted.complete(),
      );
      expect(successorStarted.isCompleted, isFalse);

      releaseSourceSetup.complete();
      await cleanupStarted.future;
      expect(ownedCopy, everyElement(0));
      expect(successorStarted.isCompleted, isFalse);

      releaseCleanup.complete();
      await previewExpectation;
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerSourceSetupFailureCleansItsLeaseAndWipesTheOwnedCopy(int mib) {
  test(
    'source setup failure cleans its lease and wipes the owned copy',
    () async {
      final controller = _controller();
      late Uint8List ownedCopy;
      var cleanupCount = 0;

      await expectLater(
        scheduleContentMediaAudioPreviewForTesting(
          controller: controller,
          sourceBytes: _secretBytes(32),
          hooks: ContentMediaCopyHooksForTesting(
            onCopyCreated: (bytes) => ownedCopy = bytes,
          ),
          startPreview: (_) async => throw StateError('source failed'),
          cleanupPreview: () async => cleanupCount += 1,
        ),
        throwsStateError,
      );

      expect(cleanupCount, 1);
      expect(ownedCopy, everyElement(0));
      _expectIdle(controller);
    },
  );
}

ToolboxSecurityWorkAdmissionController _controller({int cpuSlots = 2}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 384 * 1024 * 1024,
    memoryHardLaneCount: 1,
    totalCpuSlots: cpuSlots,
  );
}

ToolboxSecurityWorkSpec _spec(String operationId) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: 1024,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

Uint8List _secretBytes(int length) =>
    Uint8List.fromList(List<int>.filled(length, 0x5a));

void _expectIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}
