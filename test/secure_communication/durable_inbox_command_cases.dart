part of 'durable_session_use_cases_test.dart';

void _inboxCommandTests() {
  _inboxExecutionCases();
  _inboxBindingCases();
}

void _inboxExecutionCases() {
  test('prepared inbox ID reaches native receive and exact recovery uses only original digest', () async {
    final fixture = _WorkflowFixture();
    final controller = fixture.controller();
    addTearDown(controller.dispose);
    final key = await controller.attach(_inboxBinding(fixture));
    final artifact = _inboxArtifact();
    var accepted = 0;
    final adapter = SecureCommunicationDurableInboxCommands(
      workflow: controller,
      sessionKey: () => key,
      currentSlot: () => 12,
      revalidate: () async {},
      acceptResult: (result, operation) async {
        expect(
          operation,
          SecureCommunicationDurableJobOperation.applicationReceive,
        );
        expect(result.hasProtectedMessage, isTrue);
        accepted++;
      },
    );
    final command = await adapter.prepare(artifact);
    expect(fixture.jobs.requests, isEmpty);
    final originalMessage = TestProtectedMessageHandle();
    fixture.jobs.next = _FakeJob.succeeded(
      _resultFor(
        SecureCommunicationDurableJobOperation.applicationReceive,
        protectedMessage: originalMessage,
      ),
    );
    fixture.jobs.onStart = (request) => fixture.catalog.entries = [
      _workflowEntry(
        commandId: request.commandId,
        completed: true,
        operation: SecureCommunicationDurableJobOperation.applicationReceive,
      ),
    ];
    await adapter.receive(artifact, command);
    expect(originalMessage.disposed, isTrue);
    expect(fixture.jobs.requests.single.commandId, command.id);
    expect(fixture.jobs.requests.single.input, artifact.bytes);
    controller.requireResultRecovery(key);
    final recovered = TestProtectedMessageHandle();
    fixture.jobs.next = _FakeJob.succeeded(_inboxRecoveredResult(recovered));
    fixture.jobs.onStart = null;
    await adapter.recover(artifact, command);
    expect(accepted, 2);
    expect(recovered.disposed, isTrue);
    expect(
      fixture.jobs.requests.last.operation,
      SecureCommunicationDurableJobOperation.inboxResultRead,
    );
    expect(fixture.jobs.requests.last.commandId, command.id);
    expect(fixture.jobs.requests.last.input, [
      0,
      0,
      0,
      6,
      ...command.wireDigest,
    ]);
    expect(fixture.jobs.requests.last.plaintext, isNull);
    expect(controller.requiresRecovery(key), isTrue);
    await adapter.consumed(command);
    expect(controller.requiresRecovery(key), isFalse);
  });
}

void _inboxBindingCases() {
  test('old inbox result leaves unrelated pending workflow intact', () async {
    final fixture = _WorkflowFixture();
    final controller = fixture.controller();
    final key = await controller.attach(_inboxBinding(fixture));
    final command = controller.prepareInboxCommand(
      sessionKey: key,
      artifact: _inboxArtifact(),
    );
    controller.dispose();
    fixture.catalog.entries = [_workflowEntry()];
    final reopened = fixture.controller();
    addTearDown(reopened.dispose);
    await reopened.attach(_inboxBinding(fixture));
    fixture.jobs.next = _FakeJob.succeeded(
      _inboxRecoveredResult(TestProtectedMessageHandle()),
    );
    final result = await reopened.recoverInboxCommand(
      sessionKey: key,
      currentSlot: 12,
      artifact: _inboxArtifact(),
      command: command,
    );
    result.dispose();
    expect(reopened.requiresRecovery(key), isTrue);
    expect(
      reopened.lastOperationForSession(key),
      SecureCommunicationDurableJobOperation.commitPrepare,
    );
    expect(fixture.catalog.entries.single.commandId, _bytes(16, 9));
  });
  test('changed admission identity role generation kind or wire rejects recovery before native start', () async {
    final fixture = _WorkflowFixture();
    final controller = fixture.controller();
    addTearDown(controller.dispose);
    final key = await controller.attach(_inboxBinding(fixture));
    final artifact = _inboxArtifact();
    final original = controller.prepareInboxCommand(
      sessionKey: key,
      artifact: artifact,
    );
    for (final field in [
      'admissionId',
      'identityHash',
      'generation',
      'wireDigest',
      'role',
      'operation',
    ]) {
      final json = original.toJson();
      json[field] = switch (field) {
        'role' => 1,
        'operation' => 8,
        'identityHash' || 'wireDigest' => base64Url.encode(_bytes(32, 99)),
        _ => base64Url.encode(_bytes(16, 99)),
      };
      await expectLater(
        controller.recoverInboxCommand(
          sessionKey: key,
          currentSlot: 12,
          artifact: artifact,
          command: SecureCommunicationInboxCommand.fromJson(json),
        ),
        throwsStateError,
      );
    }
    expect(fixture.jobs.requests, isEmpty);
  });
  test(
    'product callback failure disposes recovered protected result',
    () async {
      final fixture = _WorkflowFixture();
      final controller = fixture.controller();
      addTearDown(controller.dispose);
      final key = await controller.attach(_inboxBinding(fixture));
      final command = controller.prepareInboxCommand(
        sessionKey: key,
        artifact: _inboxArtifact(),
      );
      final protected = TestProtectedMessageHandle();
      fixture.jobs.next = _FakeJob.succeeded(_inboxRecoveredResult(protected));
      final adapter = SecureCommunicationDurableInboxCommands(
        workflow: controller,
        sessionKey: () => key,
        currentSlot: () => 12,
        revalidate: () async {},
        acceptResult: (_, operation) async =>
            throw StateError('surface unavailable'),
      );
      await expectLater(
        adapter.recover(_inboxArtifact(), command),
        throwsStateError,
      );
      expect(protected.disposed, isTrue);
    },
  );
}

SecureCommunicationDurableSessionBinding _inboxBinding(
  _WorkflowFixture fixture,
) => SecureCommunicationDurableSessionBinding(
  localIdentity: fixture.identity,
  admission: fixture.admission,
  databasePath: _binding().databasePath,
  conversationGeneration: _binding().conversationGeneration,
  role: _binding().role,
);

SecureCommunicationArtifact _inboxArtifact() => SecureCommunicationArtifact(
  kind: 'message',
  generation: _binding().conversationGeneration,
  senderRole: 1,
  slot: 12,
  bytes: _bytes(20, 7),
);

SecureCommunicationDurableJobResult _inboxRecoveredResult(
  TestProtectedMessageHandle protected,
) => SecureCommunicationDurableJobResult(
  operation: SecureCommunicationDurableJobOperation.inboxResultRead,
  resultFlags: _flagsFor(
    SecureCommunicationDurableJobOperation.applicationReceive,
  ),
  output: Uint8List(0),
  receipt: _bytes(48, 1),
  primaryObjectId: _bytes(32, 2),
  secondaryObjectId: Uint8List(32),
  protocolDigest: Uint8List(32),
  keyPackageReference: Uint8List(32),
  epoch: 0,
  sessionPhase: 0,
  protectedMessage: protected,
);
