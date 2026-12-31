import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_controller.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_job_runner.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_session.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_session_owner.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerTextSteganographyEncodeControllerTests();
  _registerTextSteganographyDecodeControllerTests();
  _registerTextSteganographyImportControllerTests();
  _registerTextSteganographyTextImportControllerTests();
  _registerTextSteganographyTimeoutControllerTest();
  _registerTextSteganographyAdmissionControllerTest();
  _registerTextSteganographyCvc1ControllerTests();
}

void _registerTextSteganographyEncodeControllerTests() {
  test(
    'encode transfers only protected leases and publishes public output',
    () async {
      final encoded = TextSteganographyEncodeResult(
        carriers: _carriers(),
        bucket: TextSteganographyBucket.small,
        requiredCarriers: TextSteganographyBucket.small.requiredCarriers,
        eligibleCarriers: TextSteganographyBucket.small.requiredCarriers,
      );
      final job = _FakeEncodeJob(
        snapshots: <TextSteganographyJobSnapshot>[
          _snapshot(TextSteganographyJobStatus.queued),
          _snapshot(
            TextSteganographyJobStatus.running,
            phase: TextSteganographyJobPhase.rank,
            completed: 20,
            total: 100,
          ),
          _snapshot(TextSteganographyJobStatus.succeeded),
        ],
        result: encoded,
      );
      final session = _FakeSession(encodeJob: job);
      final keyProvider = _FakeKeyProvider();
      final controller = _controller(
        keyProvider: keyProvider,
        session: session,
      );
      final payload = _FakeCredentialHandle(length: 12);
      addTearDown(() {
        payload.dispose();
        controller.dispose();
      });

      await _import(controller, _carriers());
      await controller.encode(payload);

      expect(controller.state.stage, TextSteganographyWorkflowStage.succeeded);
      expect(controller.state.encodedOutputAvailable, isTrue);
      expect(controller.state.nativeOperationActive, isFalse);
      expect(controller.encodedCarriers, same(encoded.carriers));
      expect(payload.disposed, isFalse);
      expect(payload.duplicates, hasLength(1));
      expect(payload.duplicates.single.disposed, isTrue);
      expect(keyProvider.issued.single.disposed, isTrue);
      expect(job.consumeCalls, 1);
      expect(job.disposeCalls, 1);
    },
  );

  test(
    'user cancellation reaches the native job and ends as cancelled',
    () async {
      final firstPoll = Completer<void>();
      final job = _ControllableEncodeJob(firstPoll: firstPoll);
      final session = _FakeSession(encodeJob: job);
      final controller = _controller(session: session);
      final payload = _FakeCredentialHandle(length: 8);
      addTearDown(() {
        payload.dispose();
        controller.dispose();
      });
      await _import(controller, _carriers());

      final operation = controller.encode(payload);
      await firstPoll.future.timeout(const Duration(seconds: 2));
      expect(controller.cancel(), isTrue);
      await operation.timeout(const Duration(seconds: 2));

      expect(job.cancelCalls, 1);
      expect(job.consumeCalls, 0);
      expect(job.disposeCalls, 1);
      expect(controller.state.stage, TextSteganographyWorkflowStage.cancelled);
    },
  );

  test(
    'passphrase prompt cancellation is not reported as key failure',
    () async {
      final controller = _controller(keyProvider: _CancelledKeyProvider());
      final payload = _FakeCredentialHandle(length: 8);
      addTearDown(() {
        payload.dispose();
        controller.dispose();
      });
      await _import(controller, _carriers());

      await controller.encode(payload).timeout(const Duration(seconds: 2));

      expect(controller.state.stage, TextSteganographyWorkflowStage.cancelled);
      expect(controller.state.failure, isNull);
      expect(payload.duplicates.single.disposed, isTrue);
    },
  );
}

void _registerTextSteganographyDecodeControllerTests() {
  test('late decode result is destroyed after a mode boundary', () async {
    final firstPoll = Completer<void>();
    final restored = _FakeCredentialHandle(length: 5);
    final job = _ControllableDecodeJob(
      firstPoll: firstPoll,
      result: TextSteganographyDecodeResult(
        payload: restored,
        bucket: TextSteganographyBucket.medium,
        requiredCarriers: TextSteganographyBucket.medium.requiredCarriers,
      ),
      cancelAccepted: false,
    );
    final controller = _controller(session: _FakeSession(decodeJob: job));
    addTearDown(() {
      restored.dispose();
      controller.dispose();
    });
    await _import(controller, _carriers(TextSteganographyBucket.medium));
    controller.setMode(TextSteganographyMode.decode);

    final operation = controller.decode();
    await firstPoll.future.timeout(const Duration(seconds: 2));
    controller.setMode(TextSteganographyMode.encode);
    job.succeed();
    await operation.timeout(const Duration(seconds: 2));

    expect(restored.disposed, isFalse);
    expect(restored.duplicates.single.disposed, isTrue);
    expect(controller.state.mode, TextSteganographyMode.encode);
    expect(controller.state.decodedPayloadAvailable, isFalse);
    expect(job.consumeCalls, 1);
  });

  test(
    'successful decode keeps handle private and lifecycle clears it',
    () async {
      final restored = _FakeCredentialHandle(length: 5);
      final session = _FakeSession(
        decodeJob: _FakeDecodeJob(
          result: TextSteganographyDecodeResult(
            payload: restored,
            bucket: TextSteganographyBucket.medium,
            requiredCarriers: TextSteganographyBucket.medium.requiredCarriers,
          ),
        ),
      );
      final controller = _controller(session: session);
      addTearDown(() {
        restored.dispose();
        controller.dispose();
      });
      await _import(controller, _carriers(TextSteganographyBucket.medium));
      controller.setBucket(TextSteganographyBucket.large);
      controller.setMode(TextSteganographyMode.decode);

      await controller.decode();
      expect(controller.state.bucket, TextSteganographyBucket.medium);
      expect(controller.state.decodedPayloadAvailable, isTrue);
      final duplicate = controller.duplicateDecodedPayload();
      expect(duplicate, isA<_FakeCredentialHandle>());
      duplicate.dispose();

      controller.handleLifecycleInactive();
      expect(restored.disposed, isFalse);
      expect(restored.duplicates.first.disposed, isTrue);
      controller.setMode(TextSteganographyMode.encode);
      expect(controller.state.bucket, TextSteganographyBucket.large);
      expect(session.disposeCalls, 1);
      expect(controller.state.decodedPayloadAvailable, isFalse);
    },
  );
}

void _registerTextSteganographyImportControllerTests() {
  test('a newer import cancels and supersedes the older import', () async {
    final importer = _QueuedImporter();
    final controller = _controller(importer: importer);
    addTearDown(controller.dispose);
    const first = TextSteganographyCarrierImportRequest(
      path: 'first',
      displayName: 'first.txt',
      declaredBytes: 1,
    );
    const second = TextSteganographyCarrierImportRequest(
      path: 'second',
      displayName: 'second.txt',
      declaredBytes: 1,
    );

    final firstOperation = controller.importCarriers(first);
    await importer.started.first.future;
    final secondOperation = controller.importCarriers(second);
    await importer.started[1].future;
    expect(importer.cancellations.first.isCancelled, isTrue);
    importer.complete(1, <String>['second carrier']);
    await secondOperation;
    importer.complete(0, <String>['first carrier']);
    await firstOperation;

    expect(controller.state.sourceName, 'second.txt');
    expect(controller.state.carrierCount, 1);
  });

  test('user cancellation stops an active carrier import', () async {
    final importer = _QueuedImporter();
    final controller = _controller(importer: importer);
    addTearDown(controller.dispose);

    final operation = controller.importCarriers(
      const TextSteganographyCarrierImportRequest(
        path: 'carriers',
        displayName: 'carriers.txt',
        declaredBytes: 1,
      ),
    );
    await importer.started.single.future;

    expect(controller.cancel(), isTrue);
    expect(importer.cancellations.single.isCancelled, isTrue);
    expect(controller.state.stage, TextSteganographyWorkflowStage.cancelled);

    importer.complete(0, <String>['late carrier']);
    await operation;
    expect(controller.state.carrierCount, 0);
  });
}

void _registerTextSteganographyTextImportControllerTests() {
  test('text import publishes conservative adjustment facts', () async {
    const adjustments = TextSteganographyCarrierAdjustments(
      bomRemoved: true,
      blankLinesRemoved: 2,
      boundaryWhitespaceTrimmedLines: 1,
      nfcNormalizedLines: 1,
      normalizedLineEndings: 3,
    );
    final controller = _controller(
      textImporter: const _ImmediateTextImporter(
        carriers: <String>['first', 'second'],
        sourceBytes: 24,
        adjustments: adjustments,
      ),
    );
    addTearDown(controller.dispose);

    await controller.importCarrierText(
      const TextSteganographyCarrierTextImportRequest(
        text: 'first\nsecond',
        displayName: 'Manual input',
      ),
    );

    expect(controller.state.stage, TextSteganographyWorkflowStage.ready);
    expect(controller.state.sourceName, 'Manual input');
    expect(controller.state.sourceBytes, 24);
    expect(controller.state.carrierCount, 2);
    expect(controller.state.carrierAdjustments, same(adjustments));
  });

  test('a file import cancels and supersedes late text input', () async {
    final textImporter = _QueuedTextImporter();
    final controller = _controller(textImporter: textImporter);
    addTearDown(controller.dispose);

    final textOperation = controller.importCarrierText(
      const TextSteganographyCarrierTextImportRequest(
        text: 'late carrier',
        displayName: 'Manual input',
      ),
    );
    await textImporter.started.future;
    await controller.importCarriers(
      const TextSteganographyCarrierImportRequest(
        path: 'current',
        displayName: 'current.txt',
        declaredBytes: 1,
      ),
    );
    expect(textImporter.cancellation.isCancelled, isTrue);

    textImporter.complete(<String>['late carrier']);
    await textOperation;

    expect(controller.state.sourceName, 'current.txt');
    expect(controller.state.carrierCount, 1);
    expect(controller.state.carrierAdjustments.changed, isFalse);
  });
}

void _registerTextSteganographyTimeoutControllerTest() {
  test('job timeout cancels native work and reports bounded failure', () async {
    final job = _AlwaysRunningEncodeJob();
    final controller = _controller(
      session: _FakeSession(encodeJob: job),
      runner: TextSteganographyJobRunner(
        operationTimeout: const Duration(milliseconds: 2),
        pollInterval: const Duration(milliseconds: 1),
      ),
    );
    final payload = _FakeCredentialHandle(length: 8);
    addTearDown(() {
      payload.dispose();
      controller.dispose();
    });
    await _import(controller, _carriers());

    await controller.encode(payload).timeout(const Duration(seconds: 2));

    expect(job.cancelCalls, 1);
    expect(job.disposeCalls, 1);
    expect(controller.state.stage, TextSteganographyWorkflowStage.timedOut);
    expect(
      controller.state.failure,
      TextSteganographyFailureCode.operationTimedOut,
    );
  });
}

void _registerTextSteganographyAdmissionControllerTest() {
  test(
    'controller merges native output around public passthrough entries',
    () async {
      final source = List<String>.generate(
        TextSteganographyProfile.maximumCarriers + 1,
        (index) => 'carrier $index',
        growable: false,
      );
      final transformed = List<String>.generate(
        TextSteganographyProfile.maximumCarriers,
        (index) => 'encoded $index',
        growable: false,
      );
      final job = _FakeEncodeJob(
        snapshots: <TextSteganographyJobSnapshot>[
          _snapshot(TextSteganographyJobStatus.succeeded),
        ],
        result: TextSteganographyEncodeResult(
          carriers: transformed,
          bucket: TextSteganographyBucket.small,
          requiredCarriers: TextSteganographyBucket.small.requiredCarriers,
          eligibleCarriers: transformed.length,
        ),
      );
      final session = _FakeSession(encodeJob: job);
      final controller = _controller(
        session: session,
        admissionPlanner: const _FirstCarrierAdmissionPlanner(),
      );
      final payload = _FakeCredentialHandle(length: 8);
      addTearDown(() {
        payload.dispose();
        controller.dispose();
      });

      await _import(controller, source);
      await controller.encode(payload);

      expect(session.lastEncodeCarriers, hasLength(transformed.length));
      expect(controller.state.admittedCarrierCount, transformed.length);
      expect(controller.state.passthroughCarrierCount, 1);
      expect(controller.encodedCarriers!.first, 'encoded 0');
      expect(controller.encodedCarriers!.last, source.last);
    },
  );

  test(
    'profile switch clears carriers and closes the native session',
    () async {
      final session = _FakeSession();
      final keyProvider = _FakeKeyProvider();
      final controller = _controller(
        keyProvider: keyProvider,
        session: session,
      );
      final payload = _FakeCredentialHandle(length: 8);
      addTearDown(() {
        payload.dispose();
        controller.dispose();
      });
      await _import(controller, _carriers());
      await controller.encode(payload);

      controller.setProfile(TextSteganographyProfileId.chineseLongform);

      expect(
        controller.state.profile,
        TextSteganographyProfileId.chineseLongform,
      );
      expect(controller.state.hasCarriers, isFalse);
      expect(controller.state.encodedOutputAvailable, isFalse);
      expect(controller.encodedCarriers, isNull);
      expect(session.disposeCalls, 1);
      expect(keyProvider.requestedProfiles, <TextSteganographyProfileId>[
        TextSteganographyProfileId.technicalStatus,
      ]);
    },
  );
}

void _registerTextSteganographyCvc1ControllerTests() {
  test('CVC1 controller preserves actual cursor and selected class', () async {
    const profile = TextSteganographyProfileId.chineseLongformCvc1;
    final job = _cvc1EncodeJob(TextSteganographyBucket.medium, 34);
    final session = _FakeSession(encodeJob: job);
    final controller = _controller(session: session, initialProfile: profile);
    final payload = _FakeCredentialHandle(length: 34);
    addTearDown(() {
      payload.dispose();
      controller.dispose();
    });
    await _import(
      controller,
      List<String>.generate(3000, (index) => 'carrier $index'),
    );
    controller.setBucket(TextSteganographyBucket.medium);
    await controller.encode(payload);
    expect(session.lastEncodeBucket, TextSteganographyBucket.medium);
    expect(controller.state.stage, TextSteganographyWorkflowStage.succeeded);
    expect(controller.state.requiredCarriers, 952);
    expect(controller.state.bucket, TextSteganographyBucket.medium);
    controller.setBucket(TextSteganographyBucket.small);
    session.encodeJob = _cvc1EncodeJob(TextSteganographyBucket.small, 34);
    await controller.encode(payload);
    expect(session.lastEncodeBucket, TextSteganographyBucket.small);
  });

  test(
    'CVC1 decode publishes the authenticated class and actual cursor',
    () async {
      const profile = TextSteganographyProfileId.chineseLongformCvc1;
      final payload = _FakeCredentialHandle(length: 34);
      final result = TextSteganographyDecodeResult(
        payload: payload,
        bucket: TextSteganographyBucket.large,
        requiredCarriers: 952,
        profile: profile,
      );
      final controller = _controller(
        session: _FakeSession(decodeJob: _FakeDecodeJob(result: result)),
        initialProfile: profile,
      );
      controller.setMode(TextSteganographyMode.decode);
      addTearDown(() {
        payload.dispose();
        controller.dispose();
      });
      await _import(
        controller,
        List<String>.generate(952, (index) => 'carrier $index'),
      );
      await controller.decode();
      expect(controller.state.stage, TextSteganographyWorkflowStage.succeeded);
      expect(controller.state.decodedPayloadAvailable, isTrue);
      expect(controller.state.requiredCarriers, 952);
      expect(controller.state.bucket, TextSteganographyBucket.large);
    },
  );
}

_FakeEncodeJob _cvc1EncodeJob(TextSteganographyBucket bucket, int length) {
  const profile = TextSteganographyProfileId.chineseLongformCvc1;
  final required = profile.minimumCarriersForPayload(length);
  final result = TextSteganographyEncodeResult(
    carriers: List<String>.generate(3000, (index) => 'encoded $index'),
    bucket: bucket,
    requiredCarriers: required,
    eligibleCarriers: 3000,
    profile: profile,
  );
  return _FakeEncodeJob(
    snapshots: <TextSteganographyJobSnapshot>[
      _snapshot(
        TextSteganographyJobStatus.succeeded,
        requiredCarriers: required,
        bucket: bucket,
      ),
    ],
    result: result,
  );
}

TextSteganographyController _controller({
  TextSteganographyKeyProvider? keyProvider,
  _FakeSession? session,
  TextSteganographyCarrierImporter? importer,
  TextSteganographyCarrierTextImporter? textImporter,
  TextSteganographyCarrierAdmissionPlanner? admissionPlanner,
  TextSteganographyJobRunner? runner,
  TextSteganographyProfileId initialProfile =
      TextSteganographyProfileId.technicalStatus,
}) {
  final effectiveSession = session ?? _FakeSession();
  return TextSteganographyController(
    initialProfile: initialProfile,
    keyProvider: keyProvider ?? _FakeKeyProvider(),
    sessionFactory: _FakeSessionFactory(effectiveSession),
    carrierImporter: importer ?? _ImmediateImporter(),
    carrierTextImporter: textImporter ?? const _ImmediateTextImporter(),
    admissionPlanner: admissionPlanner ?? const _FirstCarrierAdmissionPlanner(),
    jobRunner:
        runner ??
        TextSteganographyJobRunner(
          delay: (_) async {},
          operationTimeout: const Duration(seconds: 2),
        ),
  );
}

Future<void> _import(
  TextSteganographyController controller,
  List<String> carriers,
) async {
  _ImmediateImporter.nextCarriers = carriers;
  await controller.importCarriers(
    const TextSteganographyCarrierImportRequest(
      path: 'carriers',
      displayName: 'carriers.txt',
      declaredBytes: 1,
    ),
  );
}

List<String> _carriers([
  TextSteganographyBucket bucket = TextSteganographyBucket.small,
]) {
  return List<String>.generate(
    bucket.requiredCarriers,
    (index) => 'carrier $index',
    growable: false,
  );
}

TextSteganographyJobSnapshot _snapshot(
  TextSteganographyJobStatus status, {
  TextSteganographyJobPhase phase = TextSteganographyJobPhase.complete,
  int completed = 0,
  int total = 0,
  int errorCode = 0,
  int? requiredCarriers,
  TextSteganographyBucket? bucket,
}) {
  return TextSteganographyJobSnapshot(
    operation: TextSteganographyJobOperation.encode,
    status: status,
    phase: phase,
    errorCode: errorCode,
    completed: completed,
    total: total,
    resultBytes: status == TextSteganographyJobStatus.succeeded ? 32 : 0,
    requiredCarriers: status == TextSteganographyJobStatus.succeeded
        ? requiredCarriers ?? TextSteganographyBucket.small.requiredCarriers
        : 0,
    eligibleCarriers: status == TextSteganographyJobStatus.succeeded
        ? TextSteganographyBucket.small.requiredCarriers
        : 0,
    bucket: status == TextSteganographyJobStatus.succeeded
        ? bucket ?? TextSteganographyBucket.small
        : null,
    payloadProtectionCode: 0,
  );
}

final class _ImmediateImporter implements TextSteganographyCarrierImporter {
  _ImmediateImporter();

  static List<String>? nextCarriers;

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    cancellation.throwIfCancelled();
    final carriers = nextCarriers ?? <String>['carrier'];
    nextCarriers = null;
    return TextSteganographyCarrierBatch(
      carriers: carriers,
      displayName: request.displayName,
      sourceBytes: request.declaredBytes,
    );
  }
}

final class _QueuedImporter implements TextSteganographyCarrierImporter {
  final List<Completer<void>> started = <Completer<void>>[];
  final List<Completer<List<String>>> _results = <Completer<List<String>>>[];
  final List<TextSteganographyCancellationSignal> cancellations =
      <TextSteganographyCancellationSignal>[];

  void complete(int index, List<String> carriers) {
    _results[index].complete(carriers);
  }

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    final entered = Completer<void>();
    final result = Completer<List<String>>();
    started.add(entered);
    _results.add(result);
    cancellations.add(cancellation);
    entered.complete();
    final carriers = await result.future;
    cancellation.throwIfCancelled();
    return TextSteganographyCarrierBatch(
      carriers: carriers,
      displayName: request.displayName,
      sourceBytes: request.declaredBytes,
    );
  }
}

final class _ImmediateTextImporter
    implements TextSteganographyCarrierTextImporter {
  const _ImmediateTextImporter({
    this.carriers = const <String>['carrier'],
    this.sourceBytes = 1,
    this.adjustments = const TextSteganographyCarrierAdjustments(),
  });

  final List<String> carriers;
  final int sourceBytes;
  final TextSteganographyCarrierAdjustments adjustments;

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierTextImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    cancellation.throwIfCancelled();
    return TextSteganographyCarrierBatch(
      carriers: carriers,
      displayName: request.displayName,
      sourceBytes: sourceBytes,
      adjustments: adjustments,
    );
  }
}

final class _QueuedTextImporter
    implements TextSteganographyCarrierTextImporter {
  final Completer<void> started = Completer<void>();
  final Completer<List<String>> _result = Completer<List<String>>();
  late TextSteganographyCancellationSignal cancellation;

  void complete(List<String> carriers) => _result.complete(carriers);

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierTextImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    this.cancellation = cancellation;
    started.complete();
    final carriers = await _result.future;
    cancellation.throwIfCancelled();
    return TextSteganographyCarrierBatch(
      carriers: carriers,
      displayName: request.displayName,
      sourceBytes: request.text.length,
    );
  }
}

final class _FakeKeyProvider implements TextSteganographyKeyProvider {
  final List<_FakeKeyHandle> issued = <_FakeKeyHandle>[];
  final List<TextSteganographyProfileId> requestedProfiles =
      <TextSteganographyProfileId>[];

  @override
  Future<CryptoNativeKeyHandle?> acquireKey(
    TextSteganographyProfileId profile,
  ) async {
    requestedProfiles.add(profile);
    final key = _FakeKeyHandle();
    issued.add(key);
    return key;
  }
}

final class _CancelledKeyProvider implements TextSteganographyKeyProvider {
  @override
  Future<CryptoNativeKeyHandle?> acquireKey(
    TextSteganographyProfileId profile,
  ) async {
    throw const TextSteganographyKeyAcquisitionCancelledException();
  }
}

final class _FakeSessionFactory implements TextSteganographySessionFactory {
  _FakeSessionFactory(this.session);

  final _FakeSession session;

  @override
  TextSteganographySession create(
    CryptoNativeKeyHandle key,
    TextSteganographyProfileId profile,
  ) => session;
}

final class _FakeSession implements TextSteganographySession {
  _FakeSession({this.encodeJob, this.decodeJob});

  TextSteganographyEncodeJob? encodeJob;
  final TextSteganographyDecodeJob? decodeJob;
  int disposeCalls = 0;
  List<String>? lastEncodeCarriers;
  TextSteganographyBucket? lastEncodeBucket;

  @override
  TextSteganographyEncodeResult encode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  }) => throw UnimplementedError();

  @override
  TextSteganographyDecodeResult decode(List<String> carriers) =>
      throw UnimplementedError();

  @override
  TextSteganographyEncodeJob startEncode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  }) {
    lastEncodeCarriers = List<String>.unmodifiable(carriers);
    lastEncodeBucket = bucket;
    return encodeJob ??
        _FakeEncodeJob(
          snapshots: <TextSteganographyJobSnapshot>[
            _snapshot(TextSteganographyJobStatus.succeeded),
          ],
          result: TextSteganographyEncodeResult(
            carriers: carriers,
            bucket: bucket ?? TextSteganographyBucket.small,
            requiredCarriers:
                (bucket ?? TextSteganographyBucket.small).requiredCarriers,
            eligibleCarriers: carriers.length,
          ),
        );
  }

  @override
  TextSteganographyDecodeJob startDecode(List<String> carriers) {
    return decodeJob ?? (throw StateError('No fake decode job configured.'));
  }

  @override
  void dispose() {
    disposeCalls += 1;
  }
}

final class _FirstCarrierAdmissionPlanner
    implements TextSteganographyCarrierAdmissionPlanner {
  const _FirstCarrierAdmissionPlanner();

  @override
  Future<TextSteganographyCarrierAdmissionPlan> plan(
    List<String> carriers, {
    required TextSteganographyProfileId profile,
    required int oversizedCarrierCount,
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    cancellation.throwIfCancelled();
    final admitted = carriers.length < TextSteganographyProfile.maximumCarriers
        ? carriers.length
        : TextSteganographyProfile.maximumCarriers;
    return TextSteganographyCarrierAdmissionPlan(
      profile: profile,
      sourceCount: carriers.length,
      admittedIndices: List<int>.generate(admitted, (index) => index),
      compatibleCarrierCount: admitted,
      oversizedCarrierCount: oversizedCarrierCount,
    );
  }
}

class _FakeEncodeJob implements TextSteganographyEncodeJob {
  _FakeEncodeJob({required this.snapshots, required this.result});

  final List<TextSteganographyJobSnapshot> snapshots;
  final TextSteganographyEncodeResult result;
  int _pollIndex = 0;
  int cancelCalls = 0;
  int consumeCalls = 0;
  int disposeCalls = 0;

  @override
  bool cancel() {
    cancelCalls += 1;
    return true;
  }

  @override
  TextSteganographyEncodeResult consume() {
    consumeCalls += 1;
    return result;
  }

  @override
  void dispose() {
    disposeCalls += 1;
  }

  @override
  TextSteganographyJobSnapshot poll() {
    final index = _pollIndex.clamp(0, snapshots.length - 1);
    _pollIndex += 1;
    return snapshots[index];
  }
}

final class _ControllableEncodeJob extends _FakeEncodeJob {
  _ControllableEncodeJob({required this.firstPoll})
    : super(
        snapshots: <TextSteganographyJobSnapshot>[
          _snapshot(
            TextSteganographyJobStatus.running,
            phase: TextSteganographyJobPhase.rank,
            completed: 1,
            total: 100,
          ),
        ],
        result: TextSteganographyEncodeResult(
          carriers: _carriers(),
          bucket: TextSteganographyBucket.small,
          requiredCarriers: TextSteganographyBucket.small.requiredCarriers,
          eligibleCarriers: TextSteganographyBucket.small.requiredCarriers,
        ),
      );

  final Completer<void> firstPoll;
  bool _cancelled = false;

  @override
  bool cancel() {
    super.cancel();
    _cancelled = true;
    return true;
  }

  @override
  TextSteganographyJobSnapshot poll() {
    if (!firstPoll.isCompleted) {
      firstPoll.complete();
    }
    return _cancelled
        ? _snapshot(TextSteganographyJobStatus.cancelled)
        : super.poll();
  }
}

final class _AlwaysRunningEncodeJob extends _FakeEncodeJob {
  _AlwaysRunningEncodeJob()
    : super(
        snapshots: <TextSteganographyJobSnapshot>[
          _snapshot(
            TextSteganographyJobStatus.running,
            phase: TextSteganographyJobPhase.rank,
            completed: 1,
            total: 100,
          ),
        ],
        result: TextSteganographyEncodeResult(
          carriers: _carriers(),
          bucket: TextSteganographyBucket.small,
          requiredCarriers: TextSteganographyBucket.small.requiredCarriers,
          eligibleCarriers: TextSteganographyBucket.small.requiredCarriers,
        ),
      );
}

class _FakeDecodeJob implements TextSteganographyDecodeJob {
  _FakeDecodeJob({required TextSteganographyDecodeResult result})
    : _pendingResult = result,
      _requiredCarriers = result.requiredCarriers,
      _bucket = result.bucket,
      _payloadProtectionCode = result.payload.protectionCode;

  TextSteganographyDecodeResult? _pendingResult;
  final int _requiredCarriers;
  final TextSteganographyBucket _bucket;
  final int _payloadProtectionCode;
  int consumeCalls = 0;
  int disposeCalls = 0;

  @override
  bool cancel() => true;

  @override
  TextSteganographyDecodeResult consume() {
    if (_disposed) throw StateError('Decode job is disposed.');
    consumeCalls += 1;
    final delivered = _pendingResult;
    if (delivered == null) throw StateError('Decode result already consumed.');
    _pendingResult = null;
    _consumed = true;
    return TextSteganographyDecodeResult(
      payload: delivered.payload.duplicate(),
      bucket: delivered.bucket,
      requiredCarriers: delivered.requiredCarriers,
      profile: delivered.profile,
    );
  }

  @override
  void dispose() {
    disposeCalls += 1;
    _pendingResult?.payload.dispose();
    _pendingResult = null;
    _disposed = true;
  }

  bool _disposed = false;
  bool _consumed = false;

  @override
  TextSteganographyJobSnapshot poll() {
    if (_disposed) throw StateError('Decode job is disposed.');
    if (_consumed) {
      return _snapshot(TextSteganographyJobStatus.consumed);
    }
    return TextSteganographyJobSnapshot(
      operation: TextSteganographyJobOperation.decode,
      status: TextSteganographyJobStatus.succeeded,
      phase: TextSteganographyJobPhase.complete,
      errorCode: 0,
      completed: 1,
      total: 1,
      resultBytes: 0,
      requiredCarriers: _requiredCarriers,
      eligibleCarriers: 0,
      bucket: _bucket,
      payloadProtectionCode: _payloadProtectionCode,
    );
  }
}

final class _ControllableDecodeJob extends _FakeDecodeJob {
  _ControllableDecodeJob({
    required this.firstPoll,
    required super.result,
    required this.cancelAccepted,
  });

  final Completer<void> firstPoll;
  final bool cancelAccepted;
  bool _succeeded = false;

  void succeed() {
    _succeeded = true;
  }

  @override
  bool cancel() => cancelAccepted;

  @override
  TextSteganographyJobSnapshot poll() {
    if (!firstPoll.isCompleted) {
      firstPoll.complete();
    }
    if (_succeeded) {
      return super.poll();
    }
    return TextSteganographyJobSnapshot(
      operation: TextSteganographyJobOperation.decode,
      status: TextSteganographyJobStatus.running,
      phase: TextSteganographyJobPhase.rank,
      errorCode: 0,
      completed: 1,
      total: 100,
      resultBytes: 0,
      requiredCarriers: 0,
      eligibleCarriers: 0,
      bucket: null,
      payloadProtectionCode: 0,
    );
  }
}

final class _FakeKeyHandle implements CryptoNativeKeyHandle {
  bool disposed = false;

  @override
  int get handleForNativePlatformUse =>
      disposed ? (throw StateError('disposed')) : 1;

  @override
  int get length => 32;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeKeyHandle duplicate() => _FakeKeyHandle();

  @override
  void dispose() {
    disposed = true;
  }
}

final class _FakeCredentialHandle implements TextSteganographyPayloadHandle {
  _FakeCredentialHandle({required this.length});

  final int length;
  final List<_FakeCredentialHandle> duplicates = <_FakeCredentialHandle>[];
  bool disposed = false;

  @override
  int get utf8Length => length;

  @override
  int get protectionCode => CryptoNativeMemoryProtection.locked.code;

  @override
  _FakeCredentialHandle duplicate() {
    final duplicate = _FakeCredentialHandle(length: length);
    duplicates.add(duplicate);
    return duplicate;
  }

  @override
  void dispose() {
    disposed = true;
  }
}
