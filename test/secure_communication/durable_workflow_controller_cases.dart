part of 'durable_session_use_cases_test.dart';

void _workflowControllerTests() {
  for (final changed in [false, true]) {
    test(
      'not-committed reconciliation ${changed ? 'retains mismatched command' : 'accepts unchanged completed command'}',
      () async {
        final fixture = _WorkflowFixture();
        fixture.catalog.entries = [_workflowEntry(completed: true)];
        final controller = fixture.controller(
          revalidate: () async {
            if (changed) {
              fixture.catalog.entries = [
                _workflowEntry(commandId: _bytes(16, 8)),
              ];
            }
            throw StateError('admission revoked');
          },
        );
        final key = await controller.attach(_binding());
        controller.markResultAdopted(key);
        await expectLater(
          controller.execute(
            sessionKey: key,
            operation: SecureCommunicationDurableJobOperation.commitPrepare,
            currentSlot: 12,
            updateSlot: 12,
          ),
          throwsA(isA<SecureCommunicationDurableJobFailure>()),
        );
        expect(controller.requiresRecovery(key), changed);
        expect(fixture.jobs.requests, isEmpty);
        controller.dispose();
      },
    );
  }
  _workflowRestartTest();
  _workflowTimeoutTest();
  _workflowRevocationTest();
  _workflowIdentityTest();
  _workflowConfirmationTest();
  _workflowExactOutboxTest();
  _workflowEpochCoordinatorTest();
  _workflowPreflightFailureTest();
}

void _workflowPreflightFailureTest() {
  test(
    'pre-start admission failure leaves no unrecoverable phantom command',
    () async {
      final fixture = _WorkflowFixture();
      var reject = true;
      final controller = fixture.controller(
        revalidate: () async {
          if (reject) throw StateError('revoked');
        },
      );
      final key = await controller.attach(_binding());
      await expectLater(
        controller.execute(
          sessionKey: key,
          operation: SecureCommunicationDurableJobOperation.commitPrepare,
          currentSlot: 12,
          updateSlot: 12,
        ),
        throwsA(isA<SecureCommunicationDurableJobFailure>()),
      );
      expect(fixture.jobs.requests, isEmpty);
      expect(controller.requiresRecovery(key), isFalse);
      reject = false;
      fixture.jobs.next = _FakeJob.succeeded(
        _resultFor(SecureCommunicationDurableJobOperation.commitPrepare),
      );
      fixture.jobs.onStart = (request) => fixture.catalog.entries = [
        _workflowEntry(commandId: request.commandId, completed: true),
      ];
      final result = await controller.execute(
        sessionKey: key,
        operation: SecureCommunicationDurableJobOperation.commitPrepare,
        currentSlot: 12,
        updateSlot: 12,
      );
      expect(fixture.jobs.requests, hasLength(1));
      expect(controller.requiresRecovery(key), isTrue);
      controller.markResultAdopted(key);
      expect(controller.requiresRecovery(key), isFalse);
      controller.requireResultRecovery(key);
      expect(controller.requiresRecovery(key), isTrue);
      result.dispose();
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _workflowEpochCoordinatorTest() {
  test('epoch coordinator alternates by the full certificate hash', () async {
    for (final localLastByte in [5, 6, 7]) {
      final fixture = _WorkflowFixture();
      fixture.identity.certificateHash = _bytes(32, 6)..[31] = localLastByte;
      final controller = fixture.controller();
      final key = await controller.attach(
        SecureCommunicationDurableSessionBinding(
          localIdentity: fixture.identity,
          admission: fixture.admission,
          databasePath: r'C:\cvt\session.db',
          conversationGeneration: _bytes(16, 9),
          role: SecureCommunicationDurableJobRole.recipient,
        ),
      );
      expect(controller.localCoordinatesEpoch(key, 0), isFalse);
      expect(controller.localCoordinatesEpoch(key, 1), localLastByte > 6);
      expect(controller.localCoordinatesEpoch(key, 2), localLastByte < 6);
      expect(controller.localCoordinatesEpoch(key, 3), localLastByte > 6);
      controller.dispose();
    }
  }, timeout: const Timeout(Duration(seconds: 5)));
}

void _workflowExactOutboxTest() {
  test(
    'exact outbox read keeps an uncertain command pending without another send',
    () async {
      final fixture = _WorkflowFixture();
      fixture.catalog.entries = [_workflowEntry()];
      final controller = fixture.controller();
      final key = await controller.attach(_binding());
      fixture.jobs.next = _FakeJob.succeeded(
        _resultFor(SecureCommunicationDurableJobOperation.outboxRead),
      );
      final result = await controller.readOutbox(
        sessionKey: key,
        currentSlot: 12,
        sequence: 1,
      );
      expect(
        fixture.jobs.requests.single.operation,
        SecureCommunicationDurableJobOperation.outboxRead,
      );
      expect(fixture.jobs.requests.single.commandId, Uint8List(16));
      expect(fixture.jobs.requests.single.plaintext, isNull);
      expect(controller.requiresRecovery(key), isTrue);
      result.dispose();
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _workflowRestartTest() {
  test(
    'restart discovers native command and recovers it before a new mutation',
    () async {
      final fixture = _WorkflowFixture();
      fixture.catalog.entries = [_workflowEntry()];
      final controller = fixture.controller();
      await controller.restore(
        identityDirectory: '/private/identity',
        currentSlot: 12,
      );
      final key = controller.sessionKeys.single;
      expect(controller.requiresRecovery(key), isTrue);
      await expectLater(
        controller.execute(
          sessionKey: key,
          operation: SecureCommunicationDurableJobOperation.commitPrepare,
          currentSlot: 12,
          updateSlot: 12,
        ),
        throwsStateError,
      );
      expect(fixture.jobs.requests, isEmpty);
      fixture.jobs.next = _FakeJob.succeeded(_recoveredResult());
      fixture.jobs.onStart = (_) =>
          fixture.catalog.entries = [_workflowEntry(completed: true)];
      final recovered = await controller.recoverCommand(
        sessionKey: key,
        currentSlot: 12,
      );
      expect(fixture.jobs.requests.single.commandId, _bytes(16, 9));
      expect(
        fixture.jobs.requests.single.operation,
        SecureCommunicationDurableJobOperation.commandResultRead,
      );
      expect(fixture.jobs.requests.single.input, [0, 0, 0, 7]);
      expect(fixture.jobs.requests.single.plaintext, isNull);
      expect(controller.requiresRecovery(key), isTrue);
      controller.markResultAdopted(key);
      expect(controller.requiresRecovery(key), isFalse);
      recovered.dispose();
      controller.dispose();
      expect(fixture.identity.disposed, isTrue);
      expect(fixture.admission.disposed, isTrue);
      expect(fixture.identities.creates, 0);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _workflowTimeoutTest() {
  test(
    'timeout and concurrent calls preserve one command ID for recovery',
    () async {
      final fixture = _WorkflowFixture();
      final controller = fixture.controller(
        timeout: const Duration(milliseconds: 20),
      );
      final key = await controller.attach(_binding());
      fixture.jobs.next = _FakeJob.running(
        SecureCommunicationDurableJobOperation.commitPrepare,
        SecureCommunicationDurableJobCancellation.tooLate,
      );
      fixture.jobs.onStart = (request) => fixture.catalog.entries = [
        _workflowEntry(commandId: request.commandId),
      ];
      final pending = controller.execute(
        sessionKey: key,
        operation: SecureCommunicationDurableJobOperation.commitPrepare,
        currentSlot: 12,
        updateSlot: 12,
      );
      await expectLater(
        controller.execute(
          sessionKey: key,
          operation: SecureCommunicationDurableJobOperation.commitPrepare,
          currentSlot: 12,
          updateSlot: 12,
        ),
        throwsStateError,
      );
      await expectLater(
        pending,
        throwsA(isA<SecureCommunicationDurableJobTimeout>()),
      );
      final id = fixture.jobs.requests.single.commandId;
      expect(controller.requiresRecovery(key), isTrue);
      fixture.jobs.next = _FakeJob.succeeded(_recoveredResult());
      fixture.jobs.onStart = (_) => fixture.catalog.entries = [
        _workflowEntry(commandId: id, completed: true),
      ];
      final recovered = await controller.recoverCommand(
        sessionKey: key,
        currentSlot: 12,
      );
      expect(fixture.jobs.requests.last.commandId, id);
      expect(fixture.jobs.requests.length, 2);
      recovered.dispose();
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _workflowRevocationTest() {
  test(
    'runtime revocation disposes protected results and keeps recovery required',
    () async {
      final fixture = _WorkflowFixture();
      final controller = fixture.controller();
      final key = await controller.attach(_binding());
      final protected = TestProtectedMessageHandle();
      fixture.jobs.next = _FakeJob.succeeded(
        _resultFor(
          SecureCommunicationDurableJobOperation.applicationReceive,
          protectedMessage: protected,
        ),
      );
      fixture.jobs.onStart = (request) {
        fixture.catalog.entries = [
          _workflowEntry(
            commandId: request.commandId,
            operation: request.operation,
            completed: true,
          ),
        ];
        fixture.admitted = false;
      };
      await expectLater(
        controller.execute(
          sessionKey: key,
          operation: SecureCommunicationDurableJobOperation.applicationReceive,
          currentSlot: 12,
          wire: _bytes(32, 1),
        ),
        throwsStateError,
      );
      expect(protected.disposed, isTrue);
      expect(controller.requiresRecovery(key), isTrue);
      controller.dispose();
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _workflowIdentityTest() {
  test('missing identity never creates a replacement; mismatched restored admission closes handles', () async {
    final fixture = _WorkflowFixture();
    fixture.identities.missing = true;
    final controller = fixture.controller();
    await expectLater(
      controller.restore(
        identityDirectory: '/private/identity',
        currentSlot: 12,
      ),
      throwsStateError,
    );
    expect(fixture.identities.creates, 0);
    fixture.identities.missing = false;
    fixture.catalog.entries = [_workflowEntry(admissionId: _bytes(16, 8))];
    await expectLater(
      controller.restore(
        identityDirectory: '/private/identity',
        currentSlot: 12,
      ),
      throwsStateError,
    );
    expect(controller.sessionKeys, isEmpty);
    expect(fixture.identity.disposed, isTrue);
    expect(fixture.admission.disposed, isTrue);
    controller.dispose();
  });
}

void _workflowConfirmationTest() {
  test(
    'confirmation requires explicit nonzero values and owns immutable copies',
    () {
      final root = _bytes(32, 1);
      final digest = _bytes(32, 2);
      final value = SecureCommunicationPairingConfirmation(
        identityGeneration: 3,
        confirmedPeerRoot: root,
        confirmedInvitationDigest: digest,
      );
      root[0] = 0;
      digest[0] = 0;
      expect(value.confirmedPeerRoot.first, 1);
      expect(value.confirmedInvitationDigest.first, 2);
      expect(
        () => SecureCommunicationPairingConfirmation(
          identityGeneration: 0,
          confirmedPeerRoot: root,
          confirmedInvitationDigest: digest,
        ),
        throwsArgumentError,
      );
    },
  );
}

SecureCommunicationDurableWorkflowEntry _workflowEntry({
  Uint8List? commandId,
  Uint8List? admissionId,
  bool completed = false,
  SecureCommunicationDurableJobOperation operation =
      SecureCommunicationDurableJobOperation.commitPrepare,
}) {
  final binding = _binding();
  return SecureCommunicationDurableWorkflowEntry(
    conversationGeneration: binding.conversationGeneration,
    admissionId: admissionId ?? binding.admission.facts.admissionId,
    commandId: commandId ?? _bytes(16, 9),
    operation: operation,
    role: binding.role,
    databasePath: binding.databasePath,
    completed: completed,
    aborted: false,
  );
}

SecureCommunicationDurableJobResult _recoveredResult() {
  final source = _resultFor(
    SecureCommunicationDurableJobOperation.commitPrepare,
  );
  return SecureCommunicationDurableJobResult(
    operation: SecureCommunicationDurableJobOperation.commandResultRead,
    resultFlags: source.resultFlags,
    output: source.output,
    receipt: source.receipt,
    primaryObjectId: source.primaryObjectId,
    secondaryObjectId: source.secondaryObjectId,
    protocolDigest: source.protocolDigest,
    keyPackageReference: source.keyPackageReference,
    epoch: source.epoch,
    sessionPhase: 0,
  );
}

final class _WorkflowCatalog
    implements SecureCommunicationDurableWorkflowGateway {
  List<SecureCommunicationDurableWorkflowEntry> entries = [];
  @override
  bool get durableWorkflowSupported => true;
  @override
  Future<List<SecureCommunicationDurableWorkflowEntry>> readWorkflows({
    required CommunicationIdentityHandle identity,
  }) async => List.of(entries);
}

final class _WorkflowJobs implements SecureCommunicationDurableJobGateway {
  _FakeJob? next;
  void Function(SecureCommunicationDurableJobRequest)? onStart;
  final List<SecureCommunicationDurableJobRequest> requests = [];
  @override
  bool get durableJobsSupported => true;
  @override
  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  ) {
    requests.add(request);
    onStart?.call(request);
    return next ?? (throw StateError('Missing job fixture.'));
  }
}

final class _WorkflowIdentity
    implements SecureCommunicationDurableIdentityHandle {
  bool disposed = false;
  Uint8List certificateHash = _bytes(32, 5);
  @override
  SecureCommunicationDurableIdentityFacts get facts =>
      SecureCommunicationDurableIdentityFacts.fromNative(
        recoveryGeneration: 1,
        certificateSerial: 1,
        rootPublicKey: _bytes(32, 1),
        mlsLeafSignaturePublicKey: _bytes(32, 2),
        certificateHash: certificateHash,
      );
  @override
  void dispose() {
    disposed = true;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnimplementedError();
}

final class _WorkflowIdentities
    implements SecureCommunicationDurableIdentityGateway {
  _WorkflowIdentities(this.identity);
  final _WorkflowIdentity identity;
  bool missing = false;
  int creates = 0;
  @override
  bool get durableIdentitySupported => true;
  @override
  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  }) => missing ? (throw StateError('Missing identity.')) : identity;
  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnimplementedError();
}

final class _WorkflowAdmission
    implements SecureCommunicationDurableAdmissionHandle {
  bool disposed = false;
  @override
  SecureCommunicationDurablePairingFacts get facts => _TestAdmission().facts;
  @override
  void dispose() {
    disposed = true;
  }
}

final class _WorkflowPairing
    implements SecureCommunicationDurablePairingGateway {
  _WorkflowPairing(this.admission);
  final _WorkflowAdmission admission;
  @override
  bool get durablePairingSupported => true;
  @override
  SecureCommunicationDurableAdmissionHandle recoverAdmission({
    required CommunicationIdentityHandle identity,
    required Uint8List admissionId,
    required int currentSlot,
  }) => admission;
  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnimplementedError();
}

final class _WorkflowFixture {
  final identity = _WorkflowIdentity();
  final admission = _WorkflowAdmission();
  late final identities = _WorkflowIdentities(identity);
  final catalog = _WorkflowCatalog();
  final jobs = _WorkflowJobs();
  bool admitted = true;
  SecureCommunicationDurableWorkflowController controller({
    Duration timeout = const Duration(seconds: 1),
    Future<void> Function()? revalidate,
  }) => SecureCommunicationDurableWorkflowController(
    identities: SecureCommunicationDurableIdentityUseCases(identities),
    pairing: SecureCommunicationDurablePairingUseCases(
      _WorkflowPairing(admission),
    ),
    sessions: SecureCommunicationDurableSessionUseCases(
      jobs,
      timeout: timeout,
      revalidate: revalidate,
    ),
    catalog: catalog,
    runtimeAdmitted: () => admitted,
  );
}
