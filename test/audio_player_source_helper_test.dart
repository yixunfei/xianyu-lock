import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/audio_player_source_helper.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

late Directory temporaryDirectory;

void main() {
  group('AudioPlayerSourceHelper hostile providers', () {
    _registerCreationWaitHasADeadlineAndInvokesDirectCancellation();

    _registerLatePlatformErrorIsAbsorbedAfterTimeout();

    _registerTimedOutStrategyFallsBackAndAbsorbsALateError();

    _registerLateStrategyCompletionIsQuarantinedWithAnotherCancellation();

    _registerProviderTotalDeadlineBoundsProgressAcrossBothStages();

    _registerHungCancellationBarrierRemainsBoundedBeforeFallback();

    _registerStrategyTotalDeadlineSpansAllFallbackAttempts();
  });

  group('AudioPlayerSourceHelper bounded local reads', () {
    setUp(() async {
      temporaryDirectory = await Directory.systemTemp.createTemp(
        'cipher-vault-audio-source-test-',
      );
    });

    tearDown(() async {
      if (await temporaryDirectory.exists()) {
        await temporaryDirectory.delete(recursive: true);
      }
    });

    _registerRejectsDeclaredOversizeBeforeOpeningTheStream();

    _registerRejectsAnInitialFileSymlinkWithoutReadingItsVictim();

    _registerRejectsAPostMetadataSymlinkReplacement();

    _registerRejectsActualLengthMismatchAndWipesEveryOwnedChunk();

    _registerIdleReadTimeoutDirectlyCancelsItsStreamSubscription();

    _registerExternalCancellationStopsAnActiveFileStream();
  });
}

void _registerCreationWaitHasADeadlineAndInvokesDirectCancellation() {
  test(
    'creation wait has a deadline and invokes direct cancellation',
    () async {
      final neverCreated = Completer<void>();
      var providerCalled = false;
      var cancellationCount = 0;

      await expectLater(
        AudioPlayerSourceHelper.debugRunProviderStages(
          creationFuture: neverCreated.future,
          providerOperation: () async {
            providerCalled = true;
          },
          cancel: () async {
            cancellationCount += 1;
          },
          deadlinePolicy: _fastDeadlines(),
        ),
        throwsA(isA<TimeoutException>()),
      );

      expect(providerCalled, isFalse);
      expect(cancellationCount, 1);
    },
  );
}

void _registerLatePlatformErrorIsAbsorbedAfterTimeout() {
  test('late platform error is absorbed after timeout', () async {
    final uncaught = <Object>[];
    var cancellationCount = 0;

    await runZonedGuarded<Future<void>>(
      () async {
        final provider = Completer<void>();
        await expectLater(
          AudioPlayerSourceHelper.debugRunProviderStages(
            creationFuture: Future<void>.value(),
            providerOperation: () => provider.future,
            cancel: () async {
              cancellationCount += 1;
            },
            deadlinePolicy: _fastDeadlines(),
          ),
          throwsA(isA<TimeoutException>()),
        );
        provider.completeError(StateError('late provider failure'));
        await Future<void>.delayed(const Duration(milliseconds: 20));
      },
      (error, stackTrace) {
        uncaught.add(error);
      },
    );

    expect(cancellationCount, 1);
    expect(uncaught, isEmpty);
  });
}

void _registerTimedOutStrategyFallsBackAndAbsorbsALateError() {
  test('timed-out strategy falls back and absorbs a late error', () async {
    final uncaught = <Object>[];
    var firstCancellationCount = 0;
    var fallbackRan = false;

    await runZonedGuarded<Future<void>>(
      () async {
        final first = Completer<void>();
        await AudioPlayerSourceHelper.debugRunStrategies(
          operations: <Future<void> Function()>[
            () => first.future,
            () async {
              fallbackRan = true;
            },
          ],
          cancellations: <FutureOr<void> Function()>[
            () async {
              firstCancellationCount += 1;
            },
            () {},
          ],
          deadlinePolicy: _fastDeadlines(),
        );
        first.completeError(StateError('late strategy failure'));
        await Future<void>.delayed(const Duration(milliseconds: 20));
      },
      (error, stackTrace) {
        uncaught.add(error);
      },
    );

    expect(fallbackRan, isTrue);
    expect(firstCancellationCount, 1);
    expect(uncaught, isEmpty);
  });
}

void _registerLateStrategyCompletionIsQuarantinedWithAnotherCancellation() {
  test(
    'late strategy completion is quarantined with another cancellation',
    () async {
      final first = Completer<void>();
      var firstCancellationCount = 0;

      await AudioPlayerSourceHelper.debugRunStrategies(
        operations: <Future<void> Function()>[() => first.future, () async {}],
        cancellations: <FutureOr<void> Function()>[
          () async {
            firstCancellationCount += 1;
          },
          () {},
        ],
        deadlinePolicy: _fastDeadlines(),
      );
      expect(firstCancellationCount, 1);

      first.complete();
      await Future<void>.delayed(const Duration(milliseconds: 20));

      expect(firstCancellationCount, 2);
    },
  );
}

void _registerProviderTotalDeadlineBoundsProgressAcrossBothStages() {
  test('provider total deadline bounds progress across both stages', () async {
    final neverReturns = Completer<void>();
    var cancellationCount = 0;
    const policy = AudioPlayerSourceDeadlinePolicy(
      creationIdleTimeout: Duration(milliseconds: 60),
      providerIdleTimeout: Duration(milliseconds: 200),
      providerTotalTimeout: Duration(milliseconds: 80),
      strategyIdleTimeout: Duration(milliseconds: 200),
      strategyTotalTimeout: Duration(milliseconds: 300),
      cancellationWaitTimeout: Duration(milliseconds: 30),
      metadataIdleTimeout: Duration(milliseconds: 40),
      metadataTotalTimeout: Duration(milliseconds: 120),
      fileReadIdleTimeout: Duration(milliseconds: 40),
      fileReadTotalTimeout: Duration(milliseconds: 140),
    );

    await expectLater(
      AudioPlayerSourceHelper.debugRunProviderStages(
        creationFuture: Future<void>.delayed(const Duration(milliseconds: 20)),
        providerOperation: () => neverReturns.future,
        cancel: () {
          cancellationCount += 1;
        },
        deadlinePolicy: policy,
      ),
      throwsA(
        predicate<Object>(
          (error) =>
              error is TimeoutException &&
              error.toString().contains('total deadline exceeded'),
        ),
      ),
    );

    expect(cancellationCount, 1);
  });
}

void _registerHungCancellationBarrierRemainsBoundedBeforeFallback() {
  test('hung cancellation barrier remains bounded before fallback', () async {
    final first = Completer<void>();
    final neverCancelled = Completer<void>();
    var cancellationCount = 0;
    var fallbackRan = false;

    await AudioPlayerSourceHelper.debugRunStrategies(
      operations: <Future<void> Function()>[
        () => first.future,
        () async {
          fallbackRan = true;
        },
      ],
      cancellations: <FutureOr<void> Function()>[
        () {
          cancellationCount += 1;
          return neverCancelled.future;
        },
        () {},
      ],
      deadlinePolicy: _fastDeadlines(),
    );

    expect(cancellationCount, 1);
    expect(fallbackRan, isTrue);
  });
}

void _registerStrategyTotalDeadlineSpansAllFallbackAttempts() {
  test('strategy total deadline spans all fallback attempts', () async {
    final neverReturns = Completer<void>();
    var secondStarted = false;
    const policy = AudioPlayerSourceDeadlinePolicy(
      creationIdleTimeout: Duration(milliseconds: 40),
      providerIdleTimeout: Duration(milliseconds: 40),
      providerTotalTimeout: Duration(milliseconds: 100),
      strategyIdleTimeout: Duration(milliseconds: 200),
      strategyTotalTimeout: Duration(milliseconds: 70),
      cancellationWaitTimeout: Duration(milliseconds: 10),
      metadataIdleTimeout: Duration(milliseconds: 40),
      metadataTotalTimeout: Duration(milliseconds: 120),
      fileReadIdleTimeout: Duration(milliseconds: 40),
      fileReadTotalTimeout: Duration(milliseconds: 140),
    );

    await expectLater(
      AudioPlayerSourceHelper.debugRunStrategies(
        operations: <Future<void> Function()>[
          () async {
            await Future<void>.delayed(const Duration(milliseconds: 20));
            throw StateError('first strategy rejected');
          },
          () {
            secondStarted = true;
            return neverReturns.future;
          },
        ],
        cancellations: <FutureOr<void> Function()>[() {}, () {}],
        deadlinePolicy: policy,
      ),
      throwsA(
        predicate<Object>(
          (error) =>
              error is TimeoutException &&
              error.toString().contains('total deadline exceeded'),
        ),
      ),
    );

    expect(secondStarted, isTrue);
  });
}

void _registerRejectsDeclaredOversizeBeforeOpeningTheStream() {
  test('rejects declared oversize before opening the stream', () async {
    final file = File(p.join(temporaryDirectory.path, 'oversize.wav'));
    await file.writeAsBytes(<int>[1, 2, 3, 4, 5], flush: true);
    var streamOpened = false;

    await expectLater(
      AudioPlayerSourceHelper.debugReadLocalFile(
        file,
        maximumBytes: 4,
        deadlinePolicy: _fastDeadlines(),
        streamFactory: (source, endExclusive) {
          streamOpened = true;
          return source.openRead(0, endExclusive);
        },
      ),
      throwsA(isA<FileSystemException>()),
    );

    expect(streamOpened, isFalse);
  });
}

void _registerRejectsAnInitialFileSymlinkWithoutReadingItsVictim() {
  test('rejects an initial file symlink without reading its victim', () async {
    if (!await _supportsFileSymlinks(temporaryDirectory)) {
      markTestSkipped('File symlink creation is unavailable on this host.');
      return;
    }
    final victim = File(p.join(temporaryDirectory.path, 'victim.wav'));
    final victimBytes = Uint8List.fromList(<int>[9, 8, 7, 6]);
    await victim.writeAsBytes(victimBytes, flush: true);
    final link = Link(p.join(temporaryDirectory.path, 'source.wav'));
    await link.create(victim.absolute.path);
    var streamOpened = false;

    await expectLater(
      AudioPlayerSourceHelper.debugReadLocalFile(
        File(link.path),
        maximumBytes: 16,
        deadlinePolicy: _fastDeadlines(),
        streamFactory: (source, endExclusive) {
          streamOpened = true;
          return source.openRead(0, endExclusive);
        },
      ),
      throwsA(isA<FileSystemException>()),
    );

    expect(streamOpened, isFalse);
    expect(await victim.readAsBytes(), orderedEquals(victimBytes));
  });
}

void _registerRejectsAPostMetadataSymlinkReplacement() {
  test('rejects a post-metadata symlink replacement', () async {
    if (!await _supportsFileSymlinks(temporaryDirectory)) {
      markTestSkipped('File symlink creation is unavailable on this host.');
      return;
    }
    final source = File(p.join(temporaryDirectory.path, 'source.wav'));
    await source.writeAsBytes(<int>[1, 2, 3, 4], flush: true);
    final victim = File(p.join(temporaryDirectory.path, 'victim.wav'));
    final victimBytes = Uint8List.fromList(<int>[5, 6, 7, 8]);
    await victim.writeAsBytes(victimBytes, flush: true);
    var streamOpened = false;

    await expectLater(
      AudioPlayerSourceHelper.debugReadLocalFile(
        source,
        maximumBytes: 16,
        deadlinePolicy: _fastDeadlines(),
        afterInitialMetadata: (file) async {
          await file.delete();
          await Link(file.path).create(victim.absolute.path);
        },
        streamFactory: (file, endExclusive) {
          streamOpened = true;
          return file.openRead(0, endExclusive);
        },
      ),
      throwsA(isA<FileSystemException>()),
    );

    expect(streamOpened, isFalse);
    expect(await victim.readAsBytes(), orderedEquals(victimBytes));
  });
}

void _registerRejectsActualLengthMismatchAndWipesEveryOwnedChunk() {
  test('rejects actual-length mismatch and wipes every owned chunk', () async {
    final source = File(p.join(temporaryDirectory.path, 'source.wav'));
    await source.writeAsBytes(<int>[1, 2, 3, 4], flush: true);
    final wipedChunks = <Uint8List>[];

    await expectLater(
      AudioPlayerSourceHelper.debugReadLocalFile(
        source,
        maximumBytes: 16,
        deadlinePolicy: _fastDeadlines(),
        streamFactory: (file, endExclusive) =>
            Stream<List<int>>.fromIterable(<List<int>>[
              <int>[1, 2],
            ]),
        onOwnedChunkWiped: (chunk) {
          wipedChunks.add(Uint8List.fromList(chunk));
        },
      ),
      throwsA(isA<FileSystemException>()),
    );

    expect(wipedChunks, hasLength(1));
    expect(wipedChunks.single, everyElement(0));
  });
}

void _registerIdleReadTimeoutDirectlyCancelsItsStreamSubscription() {
  test('idle read timeout directly cancels its stream subscription', () async {
    final source = File(p.join(temporaryDirectory.path, 'source.wav'));
    await source.writeAsBytes(<int>[1, 2, 3, 4], flush: true);
    var cancelled = false;
    late final StreamController<List<int>> controller;
    controller = StreamController<List<int>>(
      onCancel: () {
        cancelled = true;
      },
    );
    addTearDown(controller.close);

    await expectLater(
      AudioPlayerSourceHelper.debugReadLocalFile(
        source,
        maximumBytes: 16,
        deadlinePolicy: _fastDeadlines(),
        streamFactory: (file, endExclusive) => controller.stream,
      ),
      throwsA(isA<TimeoutException>()),
    );

    expect(cancelled, isTrue);
  });
}

void _registerExternalCancellationStopsAnActiveFileStream() {
  test('external cancellation stops an active file stream', () async {
    final source = File(p.join(temporaryDirectory.path, 'source.wav'));
    await source.writeAsBytes(<int>[1, 2, 3, 4], flush: true);
    final cancel = Completer<void>();
    final listening = Completer<void>();
    var cancelled = false;
    late final StreamController<List<int>> controller;
    controller = StreamController<List<int>>(
      onListen: listening.complete,
      onCancel: () {
        cancelled = true;
      },
    );
    addTearDown(controller.close);

    final read = AudioPlayerSourceHelper.debugReadLocalFile(
      source,
      maximumBytes: 16,
      deadlinePolicy: _fastDeadlines(),
      streamFactory: (file, endExclusive) => controller.stream,
      cancelWhen: cancel.future,
    );
    await listening.future;
    cancel.complete();

    await expectLater(
      read,
      throwsA(
        predicate<Object>(
          (error) => error.toString().contains('was cancelled'),
        ),
      ),
    );
    expect(cancelled, isTrue);
  });
}

AudioPlayerSourceDeadlinePolicy _fastDeadlines() {
  return const AudioPlayerSourceDeadlinePolicy(
    creationIdleTimeout: Duration(milliseconds: 40),
    providerIdleTimeout: Duration(milliseconds: 40),
    providerTotalTimeout: Duration(milliseconds: 100),
    strategyIdleTimeout: Duration(milliseconds: 40),
    strategyTotalTimeout: Duration(milliseconds: 140),
    cancellationWaitTimeout: Duration(milliseconds: 30),
    metadataIdleTimeout: Duration(milliseconds: 40),
    metadataTotalTimeout: Duration(milliseconds: 120),
    fileReadIdleTimeout: Duration(milliseconds: 40),
    fileReadTotalTimeout: Duration(milliseconds: 140),
  );
}

Future<bool> _supportsFileSymlinks(Directory directory) async {
  final suffix = DateTime.now().microsecondsSinceEpoch;
  final victim = File(p.join(directory.path, 'symlink-probe-$suffix.bin'));
  final link = Link(p.join(directory.path, 'symlink-probe-$suffix.link'));
  await victim.writeAsBytes(<int>[1], flush: true);
  try {
    await link.create(victim.absolute.path);
    return await FileSystemEntity.type(link.path, followLinks: false) ==
        FileSystemEntityType.link;
  } on FileSystemException {
    return false;
  } finally {
    final type = await FileSystemEntity.type(link.path, followLinks: false);
    if (type == FileSystemEntityType.link) {
      await link.delete();
    }
    if (await victim.exists()) {
      await victim.delete();
    }
  }
}
