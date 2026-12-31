import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

import 'support/file_crypto_web_permanent_fit_tests.dart';

const int _mib = 1024 * 1024;
const int _generatedKeyBytes = 4096;

void main() {
  registerFileCryptoWebPermanentFitTests();

  group('File Crypto hostile Web provider', () {
    _registerDeclaredSizeWithinCapButActualStreamExceedsComputedCap();

    _registerDeclaredAndActualWebSizesMustMatchEvenBelowTheCap();

    _registerOversizedProviderEventIsRejectedBeforeAnOwnedCopy();

    _registerQueuedWebCancellationPerformsZeroStreamListenOrRead();

    _registerRunningWebCancellationWipesOwnedChunksBeforeCPURelease();

    _registerCancellationInterruptsANeverEventProviderAndBoundsHostileOnCancelBeforeSuccessor();

    _registerIdleDeadlineBoundsANeverEventProviderCleanup();

    _registerDecryptPrefixIsWipedBeforeBoundedCleanupWhenProviderStalls();

    _registerProgressCannotExtendTheWebProviderTotalDeadline();

    _registerCancellationAfterMoveNextSettlesStillWipesCurrent();
  });

  group('File Crypto key-file combine admission', () {
    _registerCombinedMultiFileKeyOutputStaysFixedAt32BytesWithinConsumerCap();

    _registerFileCryptoConsumerKeyFileCapRejectsCapPlusOneBeforeWorker();

    _registerGeneratedRNGBufferIsAdmittedAndWipedOnSuccess();

    _registerQueuedGeneratedKeyCancellationPerformsZeroRNGWork();

    _registerRunningGeneratedKeyCancellationWipesRNGBeforeRelease();

    _registerGeneratedKeyHookFailureStillWipesTheRNGBuffer();

    _registerQueuedCombineCancellationCreatesZeroRequestOrWorker();

    _registerLateCombinedKeyFileResultIsWipedBeforeCPURelease();
  });

  group('File Crypto export admission', () {
    _registerExportSpecIsFixed16MiBCPUOnlyWork();

    _registerQueuedExportCancellationPerformsZeroSourceOpen();

    _registerRunningExportCancellationAbortsBeforeCPURelease();

    _registerSuccessfulExportPerformsThePendingRereadSHAPass();

    _registerPrivateExportNormalizesTimestampsBeforeCommit();

    _registerPendingSymlinkExchangeCannotTruncateANonEmptyVictim();

    for (final late in [false, true]) {
      test(
        'create-only export rejects a new occupant before commit: $late',
        () async {
          final fixture = await _ExportFixture.create('new-occupant');
          addTearDown(fixture.dispose);
          void occupy() {
            if (!fixture.target.existsSync()) {
              fixture.target.writeAsBytesSync([5, 6, 7]);
            }
          }

          await expectLater(
            scheduleFileCryptoExportCopyForTesting(
              controller: _controller(cpuSlots: 1),
              sourcePath: fixture.source.path,
              targetPath: fixture.target.path,
              expectedSha256: fixture.digest,
              cancellationToken: ToolboxSecurityWorkCancellationToken(),
              hooks: FileCryptoExportHooksForTesting(
                afterChunkWritten: late ? null : occupy,
                beforeCommit: late ? occupy : null,
              ),
            ),
            throwsA(isA<ToolboxCryptoException>()),
          );
          expect(await fixture.target.readAsBytes(), [5, 6, 7]);
        },
      );
    }

    _registerCancellationBeforeCommitRestoresTheOldTargetBeforeRelease();

    _registerCancellationAfterRealCommitPreservesCommitThroughDisposer();

    _registerSavePathDisplayRetainsOnlyTheBasename();
  });
}

void _registerDeclaredSizeWithinCapButActualStreamExceedsComputedCap() {
  test(
    'declared size within cap but actual stream exceeds computed cap',
    () async {
      final controller = _controller(transientBudgetBytes: 80 * _mib + 12);
      final firstProviderChunk = Uint8List.fromList(const <int>[1, 2]);
      final overflowProviderChunk = Uint8List.fromList(const <int>[3]);
      Uint8List? firstOwnedChunk;

      await expectLater(
        readFileCryptoWebSourceForTesting(
          controller: controller,
          stream: Stream<List<int>>.fromIterable(<List<int>>[
            firstProviderChunk,
            overflowProviderChunk,
          ]),
          declaredLength: 2,
          encrypting: true,
          strength: ToolboxCryptoStrength.standard,
          hooks: FileCryptoAdmissionHooksForTesting(
            onWebOwnedChunk: (owned) => firstOwnedChunk ??= owned,
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );

      expect(firstOwnedChunk, isNotNull);
      expect(firstOwnedChunk!, everyElement(0));
      expect(firstProviderChunk, everyElement(0));
      expect(overflowProviderChunk, everyElement(0));
      _expectIdle(controller);
    },
  );
}

void _registerDeclaredAndActualWebSizesMustMatchEvenBelowTheCap() {
  test('declared and actual Web sizes must match even below the cap', () async {
    final controller = _controller();
    final providerChunk = Uint8List.fromList(const <int>[1, 2]);
    Uint8List? ownedChunk;

    await expectLater(
      readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: Stream<List<int>>.value(providerChunk),
        declaredLength: 3,
        encrypting: true,
        strength: ToolboxCryptoStrength.standard,
        hooks: FileCryptoAdmissionHooksForTesting(
          onWebOwnedChunk: (owned) => ownedChunk = owned,
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(ownedChunk, isNotNull);
    expect(ownedChunk!, everyElement(0));
    expect(providerChunk, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerOversizedProviderEventIsRejectedBeforeAnOwnedCopy() {
  test('oversized provider event is rejected before an owned copy', () async {
    final controller = _controller();
    final providerChunk = Uint8List(4 * _mib + 1)..fillRange(0, 32, 7);
    var ownedCopies = 0;

    await expectLater(
      readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: Stream<List<int>>.value(providerChunk),
        declaredLength: providerChunk.length,
        encrypting: true,
        strength: ToolboxCryptoStrength.standard,
        hooks: FileCryptoAdmissionHooksForTesting(
          onWebOwnedChunk: (_) => ownedCopies += 1,
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(ownedCopies, 0);
    expect(providerChunk, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerQueuedWebCancellationPerformsZeroStreamListenOrRead() {
  test('queued Web cancellation performs zero stream listen or read', () async {
    final controller = _controller(cpuSlots: 1);
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoExportWorkSpecForTesting(
        operationId: 'web-read-queue-blocker',
      ),
      operation: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    var listens = 0;
    var reads = 0;
    final stream = StreamController<List<int>>.broadcast(
      onListen: () {
        listens += 1;
      },
    );
    addTearDown(stream.close);
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final read = readFileCryptoWebSourceForTesting(
      controller: controller,
      stream: stream.stream,
      declaredLength: 1,
      encrypting: true,
      strength: ToolboxCryptoStrength.standard,
      cancellationToken: cancellation,
      hooks: FileCryptoAdmissionHooksForTesting(
        onWebStreamRead: () => reads += 1,
      ),
    );
    final readExpectation = expectLater(
      read,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(controller.queuedCount, 1);

    cancellation.cancel();
    await readExpectation;
    expect(listens, 0);
    expect(reads, 0);

    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerRunningWebCancellationWipesOwnedChunksBeforeCPURelease() {
  test(
    'running Web cancellation wipes owned chunks before CPU release',
    () async {
      final controller = _controller(cpuSlots: 1);
      final providerChunk = Uint8List.fromList(const <int>[4, 5]);
      late StreamController<List<int>> stream;
      stream = StreamController<List<int>>(
        sync: true,
        onListen: () => stream.add(providerChunk),
      );
      addTearDown(stream.close);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final ownedSeen = Completer<void>();
      Uint8List? ownedChunk;
      final read = readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: stream.stream,
        declaredLength: 4,
        encrypting: true,
        strength: ToolboxCryptoStrength.standard,
        cancellationToken: cancellation,
        hooks: FileCryptoAdmissionHooksForTesting(
          onWebOwnedChunk: (owned) {
            ownedChunk = owned;
            ownedSeen.complete();
          },
        ),
      );
      final readExpectation = expectLater(
        read,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await ownedSeen.future;

      final successorStarted = Completer<void>();
      final successor = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: buildFileCryptoExportWorkSpecForTesting(
          operationId: 'web-read-successor',
        ),
        operation: () {
          expect(ownedChunk, isNotNull);
          expect(ownedChunk!, everyElement(0));
          successorStarted.complete();
        },
      );
      cancellation.cancel();
      await readExpectation;
      expect(ownedChunk!, everyElement(0));
      await successorStarted.future;
      await successor;
      await stream.close();
      expect(providerChunk, everyElement(0));
      _expectIdle(controller);
    },
  );
}

void
_registerCancellationInterruptsANeverEventProviderAndBoundsHostileOnCancelBeforeSuccessor() {
  test('cancellation interrupts a never-event provider and bounds hostile onCancel before successor', () async {
    final controller = _controller(cpuSlots: 1);
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final cleanupGate = Completer<void>();
    final readStarted = Completer<void>();
    final stream = _HostileFileStream(cleanupGate: cleanupGate);
    addTearDown(() {
      if (!cleanupGate.isCompleted) {
        cleanupGate.complete();
      }
    });

    final read = readFileCryptoWebSourceForTesting(
      controller: controller,
      stream: stream,
      declaredLength: 1,
      encrypting: true,
      strength: ToolboxCryptoStrength.standard,
      cancellationToken: cancellation,
      providerIdleTimeout: const Duration(seconds: 1),
      providerTotalTimeout: const Duration(seconds: 2),
      providerCleanupTimeout: const Duration(milliseconds: 25),
      hooks: FileCryptoAdmissionHooksForTesting(
        onWebStreamRead: readStarted.complete,
      ),
    );
    final readExpectation = expectLater(
      read,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await readStarted.future;
    await stream.listened;

    final successorStarted = Completer<void>();
    final successor = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoExportWorkSpecForTesting(
        operationId: 'hostile-web-cancel-successor',
      ),
      operation: successorStarted.complete,
    );
    cancellation.cancel();

    await readExpectation.timeout(const Duration(seconds: 2));
    await successorStarted.future.timeout(const Duration(seconds: 2));
    await successor;
    _expectIdle(controller);

    final lateProviderChunk = Uint8List.fromList(const <int>[71, 72]);
    stream.add(lateProviderChunk);
    await Future<void>.delayed(Duration.zero);
    expect(lateProviderChunk, everyElement(0));
  });
}

void _registerIdleDeadlineBoundsANeverEventProviderCleanup() {
  test('idle deadline bounds a never-event provider cleanup', () async {
    final controller = _controller();
    final cleanupGate = Completer<void>();
    var cancelCalls = 0;
    late StreamController<List<int>> stream;
    stream = StreamController<List<int>>(
      onCancel: () {
        cancelCalls += 1;
        return cleanupGate.future;
      },
    );
    addTearDown(() async {
      if (!cleanupGate.isCompleted) {
        cleanupGate.complete();
      }
      await stream.close();
    });

    await expectLater(
      readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: stream.stream,
        declaredLength: 1,
        encrypting: true,
        strength: ToolboxCryptoStrength.standard,
        providerIdleTimeout: const Duration(milliseconds: 25),
        providerTotalTimeout: const Duration(milliseconds: 200),
        providerCleanupTimeout: const Duration(milliseconds: 25),
      ).timeout(const Duration(seconds: 2)),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(cancelCalls, 1);
    _expectIdle(controller);
  });
}

void _registerDecryptPrefixIsWipedBeforeBoundedCleanupWhenProviderStalls() {
  test(
    'decrypt prefix is wiped before bounded cleanup when provider stalls',
    () async {
      final controller = _controller();
      final providerPrefix = _fileCryptoHeaderPrefix(
        ToolboxCryptoStrength.standard,
      );
      final cleanupGate = Completer<void>();
      Uint8List? ownedPrefix;
      var ownedWasWipedBeforeCleanup = false;
      late StreamController<List<int>> stream;
      stream = StreamController<List<int>>(
        sync: true,
        onListen: () => stream.add(providerPrefix),
        onCancel: () {
          final owned = ownedPrefix;
          ownedWasWipedBeforeCleanup =
              owned != null && owned.every((byte) => byte == 0);
          return cleanupGate.future;
        },
      );
      addTearDown(() async {
        if (!cleanupGate.isCompleted) {
          cleanupGate.complete();
        }
        await stream.close();
      });

      await expectLater(
        readFileCryptoWebSourceForTesting(
          controller: controller,
          stream: stream.stream,
          declaredLength: providerPrefix.length + 1,
          encrypting: false,
          strength: ToolboxCryptoStrength.standard,
          providerIdleTimeout: const Duration(milliseconds: 25),
          providerTotalTimeout: const Duration(milliseconds: 200),
          providerCleanupTimeout: const Duration(milliseconds: 25),
          hooks: FileCryptoAdmissionHooksForTesting(
            onWebOwnedChunk: (owned) => ownedPrefix = owned,
          ),
        ).timeout(const Duration(seconds: 2)),
        throwsA(isA<ToolboxCryptoException>()),
      );

      expect(ownedWasWipedBeforeCleanup, isTrue);
      expect(ownedPrefix, isNotNull);
      expect(ownedPrefix!, everyElement(0));
      expect(providerPrefix, everyElement(0));
      _expectIdle(controller);
    },
  );
}

void _registerProgressCannotExtendTheWebProviderTotalDeadline() {
  test('progress cannot extend the Web provider total deadline', () async {
    final controller = _controller();
    final cleanupGate = Completer<void>();
    final providerEvents = <Uint8List>[];
    Uint8List? lastOwnedView;
    Timer? producer;
    var ownedWasWipedBeforeCleanup = false;
    late StreamController<List<int>> stream;
    stream = StreamController<List<int>>(
      sync: true,
      onListen: () {
        producer = Timer.periodic(const Duration(milliseconds: 5), (_) {
          final event = Uint8List.fromList(const <int>[7]);
          providerEvents.add(event);
          stream.add(event);
        });
      },
      onCancel: () {
        producer?.cancel();
        final owned = lastOwnedView;
        ownedWasWipedBeforeCleanup =
            owned != null && owned.every((byte) => byte == 0);
        return cleanupGate.future;
      },
    );
    addTearDown(() async {
      producer?.cancel();
      if (!cleanupGate.isCompleted) {
        cleanupGate.complete();
      }
      await stream.close();
    });

    await expectLater(
      readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: stream.stream,
        declaredLength: 1024,
        encrypting: true,
        strength: ToolboxCryptoStrength.standard,
        providerIdleTimeout: const Duration(milliseconds: 30),
        providerTotalTimeout: const Duration(milliseconds: 80),
        providerCleanupTimeout: const Duration(milliseconds: 25),
        hooks: FileCryptoAdmissionHooksForTesting(
          onWebOwnedChunk: (owned) => lastOwnedView = owned,
        ),
      ).timeout(const Duration(seconds: 2)),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(providerEvents.length, greaterThan(1));
    expect(providerEvents, everyElement(everyElement(0)));
    expect(ownedWasWipedBeforeCleanup, isTrue);
    expect(lastOwnedView, isNotNull);
    expect(lastOwnedView!, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerCancellationAfterMoveNextSettlesStillWipesCurrent() {
  test('cancellation after moveNext settles still wipes current', () async {
    final controller = _controller();
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final providerChunk = Uint8List.fromList(const <int>[31, 32, 33]);
    var ownedCopies = 0;

    await expectLater(
      readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: Stream<List<int>>.value(providerChunk),
        declaredLength: providerChunk.length,
        encrypting: true,
        strength: ToolboxCryptoStrength.standard,
        cancellationToken: cancellation,
        hooks: FileCryptoAdmissionHooksForTesting(
          onWebMoveNextSettled: cancellation.cancel,
          onWebOwnedChunk: (_) => ownedCopies += 1,
        ),
      ),
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );

    expect(ownedCopies, 0);
    expect(providerChunk, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerCombinedMultiFileKeyOutputStaysFixedAt32BytesWithinConsumerCap() {
  test('combined multi-file key output stays fixed at 32 bytes within consumer cap', () {
    final firstSource = Uint8List(ToolboxCryptoService.minKeyFileBytes)
      ..fillRange(0, ToolboxCryptoService.minKeyFileBytes, 0x31);
    final secondSource = Uint8List(ToolboxCryptoService.minKeyFileBytes)
      ..fillRange(0, ToolboxCryptoService.minKeyFileBytes, 0x42);
    final entries = <ToolboxCryptoKeyFileInput>[
      ToolboxCryptoKeyFileInput(name: 'first.key', bytes: firstSource),
      ToolboxCryptoKeyFileInput(name: 'second.key', bytes: secondSource),
    ];
    final combined = ToolboxCryptoService().combineKeyFiles(entries);
    addTearDown(() {
      firstSource.fillRange(0, firstSource.length, 0);
      secondSource.fillRange(0, secondSource.length, 0);
      for (final entry in entries) {
        entry.bytes.fillRange(0, entry.bytes.length, 0);
      }
      combined.bytes.fillRange(0, combined.bytes.length, 0);
    });

    expect(combined.length, ToolboxCryptoService.combinedKeyFileDigestBytes);
    expect(combined.length, 32);
    expect(
      combined.length,
      lessThanOrEqualTo(ToolboxCryptoService.maxKeyFileBytes),
    );
  });
}

void _registerFileCryptoConsumerKeyFileCapRejectsCapPlusOneBeforeWorker() {
  test(
    'File Crypto consumer key-file cap rejects cap plus one before worker',
    () {
      final controller = _controller();
      const cap = ToolboxCryptoService.maxKeyFileBytes;
      var workerCalls = 0;

      final operation = buildFileCryptoWorkSpecForTesting(
        operationId: 'file-key-cap-operation',
        strength: ToolboxCryptoStrength.standard,
        sourceLength: 1,
        memoryFallback: false,
        keyFileBytes: cap,
      );
      final webMaximum = maximumFileCryptoWebSourceBytesForTesting(
        controller: controller,
        strength: ToolboxCryptoStrength.standard,
        formatMaximumBytes: ToolboxCryptoService.maxEnvelopeBytes,
        keyFileBytes: cap,
      );
      final webRead = buildFileCryptoWebReadWorkSpecForTesting(
        operationId: 'file-key-cap-web-read',
        maximumReadBytes: 1,
        keyFileBytes: cap,
      );
      expect(operation.cpuSlots, 1);
      expect(webMaximum, greaterThan(0));
      expect(webRead.cpuSlots, 1);

      expect(() {
        final spec = buildFileCryptoWorkSpecForTesting(
          operationId: 'file-key-over-cap-operation',
          strength: ToolboxCryptoStrength.standard,
          sourceLength: 1,
          memoryFallback: false,
          keyFileBytes: cap + 1,
        );
        unawaited(
          controller.schedule<void>(spec: spec, body: () => workerCalls += 1),
        );
      }, throwsA(isA<ArgumentError>()));
      expect(
        () => maximumFileCryptoWebSourceBytesForTesting(
          controller: controller,
          strength: ToolboxCryptoStrength.standard,
          formatMaximumBytes: ToolboxCryptoService.maxEnvelopeBytes,
          keyFileBytes: cap + 1,
        ),
        throwsA(isA<ArgumentError>()),
      );
      expect(() {
        final spec = buildFileCryptoWebReadWorkSpecForTesting(
          operationId: 'file-key-over-cap-web-read',
          maximumReadBytes: 1,
          keyFileBytes: cap + 1,
        );
        unawaited(
          controller.schedule<void>(spec: spec, body: () => workerCalls += 1),
        );
      }, throwsA(isA<ArgumentError>()));
      expect(workerCalls, 0);
      _expectIdle(controller);
    },
  );
}

void _registerGeneratedRNGBufferIsAdmittedAndWipedOnSuccess() {
  test('generated RNG buffer is admitted and wiped on success', () async {
    final controller = _controller();
    final original = Uint8List(_generatedKeyBytes)
      ..fillRange(0, _generatedKeyBytes, 0x5a);
    Uint8List? observedOriginal;

    final combined = await scheduleGeneratedFileCryptoKeyFileForTesting(
      controller: controller,
      generator: () => _generatedFileCryptoKey(original, 'success.bin'),
      hooks: FileCryptoAdmissionHooksForTesting(
        onGeneratedKeyFile: (bytes) => observedOriginal = bytes,
      ),
    );
    addTearDown(() => combined.bytes.fillRange(0, combined.bytes.length, 0));

    expect(observedOriginal, same(original));
    expect(original, everyElement(0));
    expect(combined.bytes.length, _generatedKeyBytes);
    expect(combined.bytes, isNot(everyElement(0)));
    _expectIdle(controller);
  });
}

void _registerQueuedGeneratedKeyCancellationPerformsZeroRNGWork() {
  test('queued generated key cancellation performs zero RNG work', () async {
    final controller = _controller(cpuSlots: 1);
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoExportWorkSpecForTesting(
        operationId: 'generated-key-queue-blocker',
      ),
      operation: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    final cancellation = ToolboxSecurityWorkCancellationToken();
    var generatorCalls = 0;
    final queued = scheduleGeneratedFileCryptoKeyFileForTesting(
      controller: controller,
      cancellationToken: cancellation,
      generator: () {
        generatorCalls += 1;
        return _generatedFileCryptoKey(
          Uint8List(_generatedKeyBytes),
          'queued.bin',
        );
      },
    );
    final queuedExpectation = expectLater(
      queued,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    cancellation.cancel();
    await queuedExpectation;
    expect(generatorCalls, 0);

    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerRunningGeneratedKeyCancellationWipesRNGBeforeRelease() {
  test('running generated key cancellation wipes RNG before release', () async {
    final controller = _controller();
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final original = Uint8List(_generatedKeyBytes)
      ..fillRange(0, _generatedKeyBytes, 0x6b);
    Uint8List? observedOriginal;
    var workerCalls = 0;

    await expectLater(
      scheduleGeneratedFileCryptoKeyFileForTesting(
        controller: controller,
        cancellationToken: cancellation,
        generator: () => _generatedFileCryptoKey(original, 'cancel.bin'),
        hooks: FileCryptoAdmissionHooksForTesting(
          onGeneratedKeyFile: (bytes) {
            observedOriginal = bytes;
            cancellation.cancel();
          },
          onWorkerInvoked: () => workerCalls += 1,
        ),
      ),
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );

    expect(observedOriginal, same(original));
    expect(original, everyElement(0));
    expect(workerCalls, 0);
    _expectIdle(controller);
  });
}

void _registerGeneratedKeyHookFailureStillWipesTheRNGBuffer() {
  test('generated key hook failure still wipes the RNG buffer', () async {
    final controller = _controller();
    final original = Uint8List(_generatedKeyBytes)
      ..fillRange(0, _generatedKeyBytes, 0x7c);

    await expectLater(
      scheduleGeneratedFileCryptoKeyFileForTesting(
        controller: controller,
        generator: () => _generatedFileCryptoKey(original, 'failure.bin'),
        hooks: FileCryptoAdmissionHooksForTesting(
          onGeneratedKeyFile: (_) => throw StateError('test hook failure'),
        ),
      ),
      throwsStateError,
    );

    expect(original, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerQueuedCombineCancellationCreatesZeroRequestOrWorker() {
  test('queued combine cancellation creates zero request or worker', () async {
    final controller = _controller(cpuSlots: 1);
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoExportWorkSpecForTesting(
        operationId: 'keyfile-combine-queue-blocker',
      ),
      operation: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    final inputBytes = Uint8List(32)..fillRange(0, 32, 9);
    addTearDown(() => inputBytes.fillRange(0, inputBytes.length, 0));
    final entries = <ToolboxCryptoKeyFileInput>[
      ToolboxCryptoKeyFileInput(name: 'queued.bin', bytes: inputBytes),
    ];
    final cancellation = ToolboxSecurityWorkCancellationToken();
    var requests = 0;
    var workers = 0;
    final combine = scheduleFileCryptoKeyFileCombineForTesting(
      controller: controller,
      entries: entries,
      cancellationToken: cancellation,
      hooks: FileCryptoAdmissionHooksForTesting(
        onRequestConstructed: () => requests += 1,
        onWorkerInvoked: () => workers += 1,
      ),
    );
    final combineExpectation = expectLater(
      combine,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );

    cancellation.cancel();
    await combineExpectation;
    expect(requests, 0);
    expect(workers, 0);
    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerLateCombinedKeyFileResultIsWipedBeforeCPURelease() {
  test('late combined key-file result is wiped before CPU release', () async {
    final controller = _controller(cpuSlots: 1);
    final inputBytes = Uint8List(32)..fillRange(0, 32, 11);
    addTearDown(() => inputBytes.fillRange(0, inputBytes.length, 0));
    final cancellation = ToolboxSecurityWorkCancellationToken();
    Uint8List? combinedBytes;

    final combine = scheduleFileCryptoKeyFileCombineForTesting(
      controller: controller,
      entries: <ToolboxCryptoKeyFileInput>[
        ToolboxCryptoKeyFileInput(name: 'late.bin', bytes: inputBytes),
      ],
      cancellationToken: cancellation,
      hooks: FileCryptoAdmissionHooksForTesting(
        onKeyFileCombined: (bytes) {
          combinedBytes = bytes;
          cancellation.cancel();
        },
      ),
    );

    await expectLater(
      combine,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(combinedBytes, isNotNull);
    expect(combinedBytes!, everyElement(0));
    _expectIdle(controller);
  });
}

void _registerExportSpecIsFixed16MiBCPUOnlyWork() {
  test('export spec is fixed 16 MiB CPU-only work', () {
    final spec = buildFileCryptoExportWorkSpecForTesting(
      operationId: 'export-model',
    );
    expect(spec.estimatedAdditionalPeakBytes, 16 * _mib);
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
  });
}

void _registerQueuedExportCancellationPerformsZeroSourceOpen() {
  test('queued export cancellation performs zero source open', () async {
    final fixture = await _ExportFixture.create('queued-export');
    addTearDown(fixture.dispose);
    final controller = _controller(cpuSlots: 1);
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoExportWorkSpecForTesting(
        operationId: 'export-queue-blocker',
      ),
      operation: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    final cancellation = ToolboxSecurityWorkCancellationToken();
    var sourceOpens = 0;
    final export = scheduleFileCryptoExportCopyForTesting(
      controller: controller,
      sourcePath: fixture.source.path,
      targetPath: fixture.target.path,
      expectedSha256: fixture.digest,
      cancellationToken: cancellation,
      hooks: FileCryptoExportHooksForTesting(
        onSourceOpened: () => sourceOpens += 1,
      ),
    );
    final exportExpectation = expectLater(
      export,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    cancellation.cancel();
    await exportExpectation;
    expect(sourceOpens, 0);
    expect(await fixture.target.exists(), isFalse);

    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerRunningExportCancellationAbortsBeforeCPURelease() {
  test('running export cancellation aborts before CPU release', () async {
    final fixture = await _ExportFixture.create('running-export');
    addTearDown(fixture.dispose);
    final controller = _controller(cpuSlots: 1);
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final chunkWritten = Completer<void>();
    final releaseChunkHook = Completer<void>();
    String? pendingPath;
    final export = scheduleFileCryptoExportCopyForTesting(
      controller: controller,
      sourcePath: fixture.source.path,
      targetPath: fixture.target.path,
      expectedSha256: fixture.digest,
      cancellationToken: cancellation,
      hooks: FileCryptoExportHooksForTesting(
        onPendingCreated: (value) => pendingPath = value,
        afterChunkWritten: () async {
          if (!chunkWritten.isCompleted) {
            chunkWritten.complete();
            await releaseChunkHook.future;
          }
        },
      ),
    );
    final exportExpectation = expectLater(
      export,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await chunkWritten.future;

    final successorStarted = Completer<void>();
    final successor = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoExportWorkSpecForTesting(
        operationId: 'running-export-successor',
      ),
      operation: () => successorStarted.complete(),
    );
    cancellation.cancel();
    expect(successorStarted.isCompleted, isFalse);
    releaseChunkHook.complete();
    await exportExpectation;
    await successorStarted.future;
    await successor;

    expect(pendingPath, isNotNull);
    expect(await File(pendingPath!).exists(), isFalse);
    expect(await fixture.target.exists(), isFalse);
    _expectIdle(controller);
  });
}

void _registerSuccessfulExportPerformsThePendingRereadSHAPass() {
  test('successful export performs the pending reread SHA pass', () async {
    final fixture = await _ExportFixture.create('rehash-export');
    addTearDown(fixture.dispose);
    final controller = _controller();
    var rehashOpens = 0;

    final result = await scheduleFileCryptoExportCopyForTesting(
      controller: controller,
      sourcePath: fixture.source.path,
      targetPath: fixture.target.path,
      expectedSha256: fixture.digest,
      hooks: FileCryptoExportHooksForTesting(
        onRehashOpened: () => rehashOpens += 1,
      ),
    );

    expect(result.committed, isTrue);
    expect(rehashOpens, 1);
    expect(await fixture.target.readAsBytes(), fixture.bytes);
    _expectIdle(controller);
  });
}

void _registerPrivateExportNormalizesTimestampsBeforeCommit() {
  test('private export normalizes timestamps before commit', () async {
    final fixture = await _ExportFixture.create('private-export');
    addTearDown(fixture.dispose);

    final result = await scheduleFileCryptoExportCopyForTesting(
      controller: _controller(),
      sourcePath: fixture.source.path,
      targetPath: fixture.target.path,
      expectedSha256: fixture.digest,
      normalizePrivateTimestamps: true,
    );

    expect(result.committed, isTrue);
    final stat = await fixture.target.stat();
    expect(
      stat.modified.toUtc(),
      ToolboxCryptoPrivateExport.normalizedTimestamp,
    );
    expect(
      stat.accessed.toUtc(),
      ToolboxCryptoPrivateExport.normalizedTimestamp,
    );
    if (Platform.isWindows) {
      expect(
        stat.changed.toUtc(),
        ToolboxCryptoPrivateExport.normalizedTimestamp,
      );
    }
    // Verify timestamps before opening the committed target: reading the file
    // may legitimately advance last-access time on filesystems where atime is
    // enabled.
    expect(await fixture.target.readAsBytes(), fixture.bytes);
  });
}

void _registerPendingSymlinkExchangeCannotTruncateANonEmptyVictim() {
  test('pending symlink exchange cannot truncate a non-empty victim', () async {
    final fixture = await _ExportFixture.create('pending-link-export');
    addTearDown(fixture.dispose);
    final victim = File(path.join(fixture.directory.path, 'victim.bin'));
    final victimBytes = Uint8List.fromList(const <int>[
      0x10,
      0x20,
      0x30,
      0x40,
      0x50,
    ]);
    addTearDown(() => victimBytes.fillRange(0, victimBytes.length, 0));
    await victim.writeAsBytes(victimBytes, flush: true);

    final probe = Link(path.join(fixture.directory.path, 'link-probe'));
    try {
      await probe.create(victim.path);
      await probe.delete();
    } on FileSystemException {
      return;
    }

    String? pendingPath;
    await expectLater(
      scheduleFileCryptoExportCopyForTesting(
        controller: _controller(),
        sourcePath: fixture.source.path,
        targetPath: fixture.target.path,
        expectedSha256: fixture.digest,
        hooks: FileCryptoExportHooksForTesting(
          onPendingCreated: (value) {
            pendingPath = value;
            File(value).deleteSync();
            Link(value).createSync(victim.path);
          },
        ),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(await victim.readAsBytes(), victimBytes);
    expect(await fixture.target.exists(), isFalse);
    expect(pendingPath, isNotNull);
    expect(
      await FileSystemEntity.type(pendingPath!, followLinks: false),
      FileSystemEntityType.notFound,
    );
  });
}

void _registerCancellationBeforeCommitRestoresTheOldTargetBeforeRelease() {
  test(
    'cancellation before commit restores the old target before release',
    () async {
      final fixture = await _ExportFixture.create('restore-export');
      addTearDown(fixture.dispose);
      final oldTargetBytes = Uint8List.fromList(const <int>[90, 91, 92]);
      await fixture.target.writeAsBytes(oldTargetBytes, flush: true);
      final controller = _controller(cpuSlots: 1);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final beforeCommit = Completer<void>();
      final releaseCommit = Completer<void>();
      final export = scheduleFileCryptoExportCopyForTesting(
        controller: controller,
        sourcePath: fixture.source.path,
        targetPath: fixture.target.path,
        expectedSha256: fixture.digest,
        cancellationToken: cancellation,
        hooks: FileCryptoExportHooksForTesting(
          beforeCommit: () async {
            beforeCommit.complete();
            await releaseCommit.future;
          },
        ),
      );
      final exportExpectation = expectLater(
        export,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await beforeCommit.future;

      final successorStarted = Completer<void>();
      final successor = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: buildFileCryptoExportWorkSpecForTesting(
          operationId: 'restore-export-successor',
        ),
        operation: () {
          expect(fixture.target.readAsBytesSync(), oldTargetBytes);
          successorStarted.complete();
        },
      );
      cancellation.cancel();
      expect(successorStarted.isCompleted, isFalse);
      releaseCommit.complete();
      await exportExpectation;
      await successorStarted.future;
      await successor;

      expect(await fixture.target.readAsBytes(), oldTargetBytes);
      _expectIdle(controller);
    },
  );
}

void _registerCancellationAfterRealCommitPreservesCommitThroughDisposer() {
  test(
    'cancellation after real commit preserves commit through disposer',
    () async {
      final fixture = await _ExportFixture.create('late-commit-export');
      addTearDown(fixture.dispose);
      final controller = _controller(cpuSlots: 1);
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final afterCommit = Completer<void>();
      final releaseAfterCommit = Completer<void>();
      final disposalStarted = Completer<void>();
      final releaseDisposal = Completer<void>();
      final export = scheduleFileCryptoExportCopyForTesting(
        controller: controller,
        sourcePath: fixture.source.path,
        targetPath: fixture.target.path,
        expectedSha256: fixture.digest,
        cancellationToken: cancellation,
        hooks: FileCryptoExportHooksForTesting(
          afterCommit: () async {
            afterCommit.complete();
            await releaseAfterCommit.future;
          },
        ),
        disposeCancelledResult: (result) async {
          expect(result.committed, isTrue);
          disposalStarted.complete();
          await releaseDisposal.future;
        },
      );
      await afterCommit.future;
      cancellation.cancel();

      final successorStarted = Completer<void>();
      final successor = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: buildFileCryptoExportWorkSpecForTesting(
          operationId: 'late-commit-export-successor',
        ),
        operation: () => successorStarted.complete(),
      );
      releaseAfterCommit.complete();
      await disposalStarted.future;
      expect(await fixture.target.readAsBytes(), fixture.bytes);
      expect(successorStarted.isCompleted, isFalse);

      releaseDisposal.complete();
      final result = await export;
      expect(result.committed, isTrue);
      expect(result.targetPath, fixture.target.absolute.path);
      await successorStarted.future;
      await successor;
      _expectIdle(controller);
    },
  );
}

void _registerSavePathDisplayRetainsOnlyTheBasename() {
  test('save-path display retains only the basename', () {
    final sensitivePath = path.join(
      'C:${Platform.pathSeparator}',
      'Users',
      'alice-secret',
      'Documents',
      'cipher-output.vsc',
    );
    final displayed = fileCryptoDisplayedSavePathForTesting(sensitivePath);

    expect(displayed, 'cipher-output.vsc');
    expect(displayed, isNot(contains('alice-secret')));
    expect(fileCryptoDisplayedSavePathForTesting(null), isNull);
  });
}

ToolboxSecurityWorkAdmissionController _controller({
  int transientBudgetBytes = 320 * _mib,
  int cpuSlots = 1,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientBudgetBytes,
    memoryHardLaneCount: 1,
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

Uint8List _fileCryptoHeaderPrefix(ToolboxCryptoStrength strength) {
  final prefix = Uint8List(
    ToolboxCryptoFileStreamService.headerInspectionBytes,
  );
  prefix.setRange(0, 8, 'CVFILE01'.codeUnits);
  prefix[8] = ToolboxCryptoFileStreamService.formatVersion;
  prefix[9] = switch (strength) {
    ToolboxCryptoStrength.standard => 0x01,
    ToolboxCryptoStrength.strong => 0x02,
    ToolboxCryptoStrength.extreme => 0x03,
  };
  return prefix;
}

ToolboxCryptoKeyFileResult _generatedFileCryptoKey(
  Uint8List bytes,
  String name,
) {
  return ToolboxCryptoKeyFileResult(
    bytes: bytes,
    length: bytes.length,
    sha256: sha256.convert(bytes).toString(),
    fileName: name,
  );
}

final class _ExportFixture {
  _ExportFixture({
    required this.directory,
    required this.source,
    required this.target,
    required this.bytes,
    required this.digest,
  });

  final Directory directory;
  final File source;
  final File target;
  final Uint8List bytes;
  final String digest;

  static Future<_ExportFixture> create(String prefix) async {
    final directory = await Directory.systemTemp.createTemp('cvt_$prefix');
    final source = File(path.join(directory.path, 'source.bin'));
    final target = File(path.join(directory.path, 'target.bin'));
    final bytes = Uint8List(128 * 1024 + 17);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = index & 0xff;
    }
    await source.writeAsBytes(bytes, flush: true);
    return _ExportFixture(
      directory: directory,
      source: source,
      target: target,
      bytes: bytes,
      digest: sha256.convert(bytes).toString(),
    );
  }

  Future<void> dispose() async {
    bytes.fillRange(0, bytes.length, 0);
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}

final class _HostileFileStream extends Stream<List<int>> {
  _HostileFileStream({required this.cleanupGate});

  final Completer<void> cleanupGate;
  final Completer<void> _listened = Completer<void>();
  _HostileFileSubscription? _subscription;

  Future<void> get listened => _listened.future;

  void add(List<int> event) {
    final subscription = _subscription;
    if (subscription == null) {
      throw StateError('Hostile stream has not been listened to.');
    }
    subscription.add(event);
  }

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    if (_subscription != null) {
      throw StateError('Hostile stream supports one listener.');
    }
    final subscription = _HostileFileSubscription(
      onData: onData,
      cleanupGate: cleanupGate,
    );
    _subscription = subscription;
    _listened.complete();
    return subscription;
  }
}

final class _HostileFileSubscription implements StreamSubscription<List<int>> {
  _HostileFileSubscription({required this._onData, required this.cleanupGate});

  final Completer<void> cleanupGate;
  void Function(List<int> event)? _onData;
  bool _paused = false;
  final List<List<int>> _pausedEvents = <List<int>>[];

  void add(List<int> event) {
    if (_paused) {
      _pausedEvents.add(event);
      return;
    }
    _onData?.call(event);
  }

  @override
  Future<E> asFuture<E>([E? futureValue]) => Completer<E>().future;

  @override
  Future<void> cancel() => cleanupGate.future;

  @override
  bool get isPaused => _paused;

  @override
  void onData(void Function(List<int> data)? handleData) {
    _onData = handleData;
  }

  @override
  void onDone(void Function()? handleDone) {}

  @override
  void onError(Function? handleError) {}

  @override
  void pause([Future<void>? resumeSignal]) {
    _paused = true;
    if (resumeSignal != null) {
      unawaited(resumeSignal.whenComplete(resume));
    }
  }

  @override
  void resume() {
    if (!_paused) {
      return;
    }
    _paused = false;
    final events = List<List<int>>.of(_pausedEvents);
    _pausedEvents.clear();
    for (final event in events) {
      _onData?.call(event);
    }
  }
}
