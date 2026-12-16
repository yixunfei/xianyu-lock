import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_content_media_codec_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_image_to_web_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Content Media ingress admission', () {
    _registerPlainEncodedAndNetworkCapsFitBeforeAnyFullRead();

    _registerQueuedCancellationPerformsZeroStreamReads();

    _registerActualByteOverflowIsCheckedAndOwnedChunksAreWiped();

    _registerHostileEventCountAndRunningCancellationFailClosed();

    _registerIdleDeadlineBoundsANeverEventProviderOnCancel();

    _registerOwnedChunksAreWipedBeforeStalledProviderCleanup();

    _registerProgressCannotExtendTheIngressTotalDeadline();

    _registerCancellationWipesBeforeHostileCleanupReleasesSuccessorAndWipesLateOnData();

    _registerUploadCapRejectsBeforeAnUploadCopyRequestCanBeMade();

    _registerResidentProviderBytesWinOverReadStreamAndDiscardProviderMetadata();

    _registerStrictProviderNamesFailBeforeReadAndWipeResidentBytes();
  });
}

void _registerPlainEncodedAndNetworkCapsFitBeforeAnyFullRead() {
  test('plain, encoded, and network caps fit before any full read', () {
    final plain = buildContentMediaIngressWorkSpecForTesting(
      operationId: 'content-ingress-plain',
      maximumBytes: ToolboxContentMediaCodecService.maxMediaEnvelopeBytes,
    );
    final encoded = buildContentMediaIngressWorkSpecForTesting(
      operationId: 'content-ingress-encoded',
      maximumBytes: ToolboxContentMediaCodecService.maxEncodedMediaBytes,
    );
    final network = buildContentMediaIngressWorkSpecForTesting(
      operationId: 'content-ingress-network',
      maximumBytes: ToolboxContentMediaCodecService.maxNetworkImageBytes,
    );

    expect(plain.memoryHardBytes, 0);
    expect(plain.estimatedAdditionalPeakBytes, 72 * _mib);
    expect(encoded.estimatedAdditionalPeakBytes, 200 * _mib);
    expect(network.estimatedAdditionalPeakBytes, 136 * _mib);
  });
}

void _registerQueuedCancellationPerformsZeroStreamReads() {
  test('queued cancellation performs zero stream reads', () async {
    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: const ToolboxSecurityWorkSpec(
        operationId: 'content-ingress-blocker',
        estimatedAdditionalPeakBytes: 1,
        memoryHardBytes: 0,
        cpuSlots: 1,
      ),
      body: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    final cancellation = ToolboxSecurityWorkCancellationToken();
    var fullReads = 0;
    final queued = controller.schedule<void>(
      spec: buildContentMediaIngressWorkSpecForTesting(
        operationId: 'content-ingress-queued',
        maximumBytes: ToolboxContentMediaCodecService.maxMediaEnvelopeBytes,
      ),
      cancellationToken: cancellation,
      body: () => fullReads += 1,
    );
    expect(controller.queuedCount, 1);
    cancellation.cancel();
    await expectLater(
      queued,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(fullReads, 0);

    releaseBlocker.complete();
    await blocker;
  });
}

void _registerActualByteOverflowIsCheckedAndOwnedChunksAreWiped() {
  test('actual byte overflow is checked and owned chunks are wiped', () async {
    final first = Uint8List.fromList(<int>[1, 2, 3]);
    final second = Uint8List.fromList(<int>[4, 5, 6]);
    await expectLater(
      readContentMediaIngressStreamForTesting(
        Stream<List<int>>.fromIterable(<List<int>>[first, second]),
        maxBytes: 5,
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    expect(first, everyElement(0));
    expect(second, everyElement(0));
  });
}

void _registerHostileEventCountAndRunningCancellationFailClosed() {
  test('hostile event count and running cancellation fail closed', () async {
    final events = <Uint8List>[
      Uint8List.fromList(<int>[1]),
      Uint8List.fromList(<int>[2]),
      Uint8List.fromList(<int>[3]),
    ];
    await expectLater(
      readContentMediaIngressStreamForTesting(
        Stream<List<int>>.fromIterable(events),
        maxBytes: 16,
        maximumEvents: 2,
      ),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    for (final event in events) {
      expect(event, everyElement(0));
    }

    final controller = StreamController<List<int>>();
    final cancel = Completer<void>();
    final pending = readContentMediaIngressStreamForTesting(
      controller.stream,
      maxBytes: 16,
      cancelSignal: cancel.future,
    );
    final chunk = Uint8List.fromList(<int>[9, 8, 7]);
    controller.add(chunk);
    await Future<void>.delayed(Duration.zero);
    cancel.complete();
    await expectLater(
      pending,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(chunk, everyElement(0));
    await controller.close();
  });
}

void _registerIdleDeadlineBoundsANeverEventProviderOnCancel() {
  test('idle deadline bounds a never-event provider onCancel', () async {
    final cleanupGate = Completer<void>();
    var cancelCalls = 0;
    late StreamController<List<int>> controller;
    controller = StreamController<List<int>>(
      onCancel: () {
        cancelCalls += 1;
        return cleanupGate.future;
      },
    );
    addTearDown(() async {
      if (!cleanupGate.isCompleted) {
        cleanupGate.complete();
      }
      await controller.close();
    });

    await expectLater(
      readContentMediaIngressStreamForTesting(
        controller.stream,
        maxBytes: 16,
        totalTimeout: const Duration(milliseconds: 200),
        idleTimeout: const Duration(milliseconds: 25),
        cleanupTimeout: const Duration(milliseconds: 25),
      ).timeout(const Duration(seconds: 2)),
      throwsA(isA<ToolboxContentMediaException>()),
    );

    expect(cancelCalls, 1);
  });
}

void _registerOwnedChunksAreWipedBeforeStalledProviderCleanup() {
  test('owned chunks are wiped before stalled-provider cleanup', () async {
    final providerChunk = Uint8List.fromList(const <int>[41, 42, 43]);
    final cleanupGate = Completer<void>();
    final ownedSeen = Completer<void>();
    Uint8List? ownedChunk;
    var ownedWasWipedBeforeCleanup = false;
    late StreamController<List<int>> controller;
    controller = StreamController<List<int>>(
      sync: true,
      onListen: () => controller.add(providerChunk),
      onCancel: () {
        final owned = ownedChunk;
        ownedWasWipedBeforeCleanup =
            owned != null && owned.every((byte) => byte == 0);
        return cleanupGate.future;
      },
    );
    addTearDown(() async {
      if (!cleanupGate.isCompleted) {
        cleanupGate.complete();
      }
      await controller.close();
    });

    await expectLater(
      readContentMediaIngressStreamForTesting(
        controller.stream,
        maxBytes: 16,
        totalTimeout: const Duration(milliseconds: 200),
        idleTimeout: const Duration(milliseconds: 25),
        cleanupTimeout: const Duration(milliseconds: 25),
        onOwnedChunk: (owned) {
          ownedChunk = owned;
          if (!ownedSeen.isCompleted) {
            ownedSeen.complete();
          }
        },
      ).timeout(const Duration(seconds: 2)),
      throwsA(isA<ToolboxContentMediaException>()),
    );
    await ownedSeen.future;

    expect(ownedWasWipedBeforeCleanup, isTrue);
    expect(ownedChunk, isNotNull);
    expect(ownedChunk!, everyElement(0));
    expect(providerChunk, everyElement(0));
  });
}

void _registerProgressCannotExtendTheIngressTotalDeadline() {
  test('progress cannot extend the ingress total deadline', () async {
    final providerEvents = <Uint8List>[];
    final stream = Stream<List<int>>.periodic(const Duration(milliseconds: 5), (
      _,
    ) {
      final event = Uint8List.fromList(const <int>[17]);
      providerEvents.add(event);
      return event;
    });

    await expectLater(
      readContentMediaIngressStreamForTesting(
        stream,
        maxBytes: 1024,
        totalTimeout: const Duration(milliseconds: 80),
        idleTimeout: const Duration(milliseconds: 30),
        cleanupTimeout: const Duration(milliseconds: 25),
      ).timeout(const Duration(seconds: 2)),
      throwsA(isA<ToolboxContentMediaException>()),
    );

    expect(providerEvents.length, greaterThan(1));
    expect(providerEvents, everyElement(everyElement(0)));
  });
}

void
_registerCancellationWipesBeforeHostileCleanupReleasesSuccessorAndWipesLateOnData() {
  test('cancellation wipes before hostile cleanup, releases successor, and wipes late onData', () async {
    final admission = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    final cancelSignal = Completer<void>();
    final cleanupGate = Completer<void>();
    final ownedSeen = Completer<void>();
    Uint8List? ownedChunk;
    var ownedWasWipedBeforeCleanup = false;
    final stream = _HostileContentStream(
      cleanupGate: cleanupGate,
      onCancel: () {
        final owned = ownedChunk;
        ownedWasWipedBeforeCleanup =
            owned != null && owned.every((byte) => byte == 0);
      },
    );
    addTearDown(() {
      if (!cleanupGate.isCompleted) {
        cleanupGate.complete();
      }
    });

    final running = admission.schedule<Uint8List>(
      spec: buildContentMediaIngressWorkSpecForTesting(
        operationId: 'hostile-content-running',
        maximumBytes: 16,
      ),
      body: () => readContentMediaIngressStreamForTesting(
        stream,
        maxBytes: 16,
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 200),
        cleanupTimeout: const Duration(milliseconds: 25),
        cancelSignal: cancelSignal.future,
        onOwnedChunk: (owned) {
          ownedChunk = owned;
          if (!ownedSeen.isCompleted) {
            ownedSeen.complete();
          }
        },
      ),
    );
    final runningExpectation = expectLater(
      running,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await stream.listened;
    final firstProviderChunk = Uint8List.fromList(const <int>[51, 52]);
    stream.add(firstProviderChunk);
    await ownedSeen.future;

    final successorStarted = Completer<void>();
    final successor = admission.schedule<void>(
      spec: const ToolboxSecurityWorkSpec(
        operationId: 'hostile-content-successor',
        estimatedAdditionalPeakBytes: 1,
        memoryHardBytes: 0,
        cpuSlots: 1,
      ),
      body: () => successorStarted.complete(),
    );
    cancelSignal.complete();

    await runningExpectation.timeout(const Duration(seconds: 2));
    await successorStarted.future.timeout(const Duration(seconds: 2));
    await successor;
    expect(ownedWasWipedBeforeCleanup, isTrue);
    expect(ownedChunk, isNotNull);
    expect(ownedChunk!, everyElement(0));
    expect(firstProviderChunk, everyElement(0));
    _expectAdmissionIdle(admission);

    final lateProviderChunk = Uint8List.fromList(const <int>[61, 62, 63]);
    stream.add(lateProviderChunk);
    await Future<void>.delayed(Duration.zero);
    expect(lateProviderChunk, everyElement(0));
    cleanupGate.complete();
  });
}

void _registerUploadCapRejectsBeforeAnUploadCopyRequestCanBeMade() {
  test('upload cap rejects before an upload copy/request can be made', () {
    var workerCalls = 0;
    expect(() {
      final spec = buildContentMediaUploadWorkSpecForTesting(
        operationId: 'content-upload-oversized',
        imageBytes: ToolboxImageToWebService.maxUguuUploadBytes + 1,
      );
      workerCalls += spec.cpuSlots;
    }, throwsFormatException);
    expect(workerCalls, 0);
  });
}

void
_registerResidentProviderBytesWinOverReadStreamAndDiscardProviderMetadata() {
  test(
    'resident provider bytes win over readStream and discard provider metadata',
    () async {
      final providerBytes = Uint8List.fromList(const <int>[1, 2, 3, 4]);
      var streamListens = 0;
      final stream = Stream<List<int>>.multi((controller) {
        streamListens += 1;
        controller.close();
      });

      final result = await readContentMediaPlatformFileForTesting(
        PlatformFile(
          name: 'carrier.PNG',
          size: providerBytes.length,
          bytes: providerBytes,
          readStream: stream,
          path: r'C:\untrusted\provider-path.bin',
        ),
        maxBytes: 64,
      );
      addTearDown(() => result.bytes.fillRange(0, result.bytes.length, 0));

      expect(streamListens, 0);
      expect(providerBytes, everyElement(0));
      expect(result.bytes, const <int>[1, 2, 3, 4]);
      expect(result.name, 'carrier.PNG');
      expect(result.extension, 'png');
      expect(result.path, isNull);
    },
  );
}

void _registerStrictProviderNamesFailBeforeReadAndWipeResidentBytes() {
  test(
    'strict provider names fail before read and wipe resident bytes',
    () async {
      final hostileNames = <String>[
        '../escape.bin',
        'bidi\u202Egnp.bin',
        'control\u0085.bin',
        String.fromCharCode(0xd800),
      ];
      for (final name in hostileNames) {
        final providerBytes = Uint8List.fromList(const <int>[7, 8, 9]);
        var streamListens = 0;
        final stream = Stream<List<int>>.multi((controller) {
          streamListens += 1;
          controller.close();
        });
        await expectLater(
          readContentMediaPlatformFileForTesting(
            PlatformFile(
              name: name,
              size: providerBytes.length,
              bytes: providerBytes,
              readStream: stream,
            ),
            maxBytes: 64,
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
        expect(streamListens, 0, reason: name);
        expect(providerBytes, everyElement(0), reason: name);
      }
    },
  );
}

const int _mib = 1024 * 1024;

void _expectAdmissionIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}

final class _HostileContentStream extends Stream<List<int>> {
  _HostileContentStream({required this.cleanupGate, required this.onCancel});

  final Completer<void> cleanupGate;
  final void Function() onCancel;
  final Completer<void> _listened = Completer<void>();
  _HostileContentSubscription? _subscription;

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
    final subscription = _HostileContentSubscription(
      onData: onData,
      cleanupGate: cleanupGate,
      onCancel: onCancel,
    );
    _subscription = subscription;
    _listened.complete();
    return subscription;
  }
}

final class _HostileContentSubscription
    implements StreamSubscription<List<int>> {
  _HostileContentSubscription({
    required this._onData,
    required this.cleanupGate,
    required this.onCancel,
  });

  final Completer<void> cleanupGate;
  final void Function() onCancel;
  void Function(List<int> event)? _onData;
  bool _paused = false;
  bool _cancelStarted = false;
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
  Future<void> cancel() {
    if (!_cancelStarted) {
      _cancelStarted = true;
      onCancel();
    }
    return cleanupGate.future;
  }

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
