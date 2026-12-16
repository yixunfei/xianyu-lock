import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_runner.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_session_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_identity_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_workflow_controller.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_workflow_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_message_ports.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support.dart';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_command.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_inbox_commands.dart';
part 'durable_workflow_controller_cases.dart';
part 'durable_inbox_command_cases.dart';

void main() {
  _workflowControllerTests();
  _inboxCommandTests();
  _registerTestsPart1();
  _registerTestsPart2();
  _registerTestsPart3();
  _registerTestsPart4();
}

void _registerTestsPart1() {
  test(
    'post-commit revalidation failure preserves commit outcome and closes job',
    () async {
      final job = _FakeJob.succeeded(
        _resultFor(SecureCommunicationDurableJobOperation.commitPrepare),
      );
      final gateway = _FakeDurableJobGateway()..enqueue(job);
      var checks = 0;
      final runner = SecureCommunicationDurableJobRunner(
        SecureCommunicationDurableJobUseCases(gateway),
        revalidate: () async {
          if (++checks == 2) throw StateError('revoked');
        },
      );
      await expectLater(
        runner.run(
          _binding().request(
            operation: SecureCommunicationDurableJobOperation.commitPrepare,
            currentSlot: 10,
            updateSlot: 10,
            commandId: _bytes(16, 9),
          ),
        ),
        throwsA(
          isA<SecureCommunicationDurableJobFailure>()
              .having(
                (error) => error.commitOutcome,
                'commit',
                SecureCommunicationCommitOutcome.committed,
              )
              .having((error) => error.requiresRecovery, 'recovery', isTrue),
        ),
      );
      expect(checks, 2);
      expect(job._taken, isFalse);
      expect(job.disposeCalls, 1);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
  test(
    'command recovery preserves the protected result ownership and stable ID',
    () async {
      final protected = TestProtectedMessageHandle();
      final gateway = _FakeDurableJobGateway()
        ..enqueue(
          _FakeJob.succeeded(
            SecureCommunicationDurableJobResult(
              operation:
                  SecureCommunicationDurableJobOperation.commandResultRead,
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
            ),
          ),
        );
      final commandId = _bytes(16, 7);
      final result = await SecureCommunicationDurableSessionUseCases(gateway)
          .recoverCommand(
            binding: _binding(),
            currentSlot: 12,
            commandId: commandId,
            originalOperation:
                SecureCommunicationDurableJobOperation.applicationReceive,
          );
      commandId[0] = 0;
      expect(gateway.requests.single.commandId.first, 7);
      expect(gateway.requests.single.input, [0, 0, 0, 6]);
      expect(gateway.requests.single.plaintext, isNull);
      expect(result.output, isEmpty);
      expect(result.hasProtectedMessage, isTrue);
      result.dispose();
      expect(protected.disposed, isTrue);
    },
  );
}

void _registerTestsPart2() {
  test(
    'completion racing cancellation cannot be reported as rolled back',
    () async {
      final gateway = _FakeDurableJobGateway()
        ..enqueue(
          _FakeJob.running(
            SecureCommunicationDurableJobOperation.commitPrepare,
            SecureCommunicationDurableJobCancellation.terminal,
          ),
        );
      final runner = SecureCommunicationDurableJobRunner(
        SecureCommunicationDurableJobUseCases(gateway),
      );
      await expectLater(
        runner.run(
          _binding().request(
            operation: SecureCommunicationDurableJobOperation.commitPrepare,
            commandId: _bytes(16, 9),
            currentSlot: 10,
            updateSlot: 10,
          ),
          timeout: Duration.zero,
        ),
        throwsA(
          isA<SecureCommunicationDurableJobTimeout>().having(
            (error) => error.outcomeMayHaveCommitted,
            'may have committed',
            isTrue,
          ),
        ),
      );
    },
  );
  test(
    'outbox read uses the public job without plaintext or ratchet send',
    () async {
      final gateway = _FakeDurableJobGateway()
        ..enqueue(
          _FakeJob.succeeded(
            _resultFor(SecureCommunicationDurableJobOperation.outboxRead),
          ),
        );
      final useCases = SecureCommunicationDurableSessionUseCases(gateway);
      final result = await useCases.readOutbox(
        binding: _binding(),
        currentSlot: 10,
        sequence: 3,
      );
      expect(result.output, [12]);
      expect(result.hasProtectedMessage, isFalse);
      expect(gateway.started, [
        SecureCommunicationDurableJobOperation.outboxRead,
      ]);
      result.dispose();
    },
  );

  test(
    'uncertain commit error remains distinct from authentication failure',
    () {
      const failure = SecureCommunicationDurableJobFailure(
        operation: SecureCommunicationDurableJobOperation.applicationSend,
        status: SecureCommunicationDurableJobStatus.failed,
        errorCode: 17,
      );
      expect(failure.requiresRecovery, isTrue);
    },
  );
  test(
    'session binding copies generation and rejects unsafe database paths',
    () {
      final generation = _bytes(16, 7);
      final binding = _binding(generation: generation);
      generation[0] = 0;

      expect(binding.conversationGeneration.first, 7);
      expect(
        () => _binding(databasePath: 'relative/session.db'),
        throwsArgumentError,
      );
      expect(() => _binding(generation: Uint8List(16)), throwsArgumentError);
    },
  );
}

void _registerTestsPart3() {
  _registerCompleteDurableSessionTest();
}

void _registerCompleteDurableSessionTest() {
  test(
    'typed façade drives the complete durable session operation order',
    _completeDurableSessionTest,
  );
}

Future<void> _completeDurableSessionTest() async {
  final gateway = _FakeDurableJobGateway();
  final fakeReceivedMessage = TestProtectedMessageHandle();
  _enqueueCompleteSessionJobs(gateway, fakeReceivedMessage);
  final useCases = SecureCommunicationDurableSessionUseCases(
    gateway,
    delay: (_) async {},
  );
  final recipientBinding = _binding();
  final initiatorBinding = _binding(
    role: SecureCommunicationDurableJobRole.initiator,
  );
  final plaintext = TestNativePlaintextSource(12);
  final results = await _runCompleteSessionOperations(
    useCases,
    recipientBinding,
    initiatorBinding,
    plaintext,
  );
  _assertCompleteSessionResults(
    results,
    gateway,
    fakeReceivedMessage,
    plaintext,
  );
}

void _enqueueCompleteSessionJobs(
  _FakeDurableJobGateway gateway,
  TestProtectedMessageHandle fakeReceivedMessage,
) {
  for (final operation in <SecureCommunicationDurableJobOperation>[
    SecureCommunicationDurableJobOperation.recipientKeyPackage,
    SecureCommunicationDurableJobOperation.initiatorBootstrap,
    SecureCommunicationDurableJobOperation.recipientJoin,
    SecureCommunicationDurableJobOperation.initiatorBootstrapAck,
    SecureCommunicationDurableJobOperation.applicationSend,
    SecureCommunicationDurableJobOperation.applicationReceive,
    SecureCommunicationDurableJobOperation.commitPrepare,
    SecureCommunicationDurableJobOperation.commitReceive,
    SecureCommunicationDurableJobOperation.commitAck,
    SecureCommunicationDurableJobOperation.snapshotExport,
    SecureCommunicationDurableJobOperation.snapshotRestore,
  ]) {
    gateway.enqueue(
      _FakeJob.succeeded(
        _resultFor(
          operation,
          protectedMessage:
              operation ==
                  SecureCommunicationDurableJobOperation.applicationReceive
              ? fakeReceivedMessage
              : null,
        ),
      ),
    );
  }
}

Future<List<SecureCommunicationDurableJobResult>> _runCompleteSessionOperations(
  SecureCommunicationDurableSessionUseCases useCases,
  SecureCommunicationDurableSessionBinding recipientBinding,
  SecureCommunicationDurableSessionBinding initiatorBinding,
  TestNativePlaintextSource plaintext,
) async {
  final results = <SecureCommunicationDurableJobResult>[];
  results.add(
    await useCases.publishRecipientKeyPackage(
      localIdentity: recipientBinding.localIdentity,
      databasePath: recipientBinding.databasePath,
      conversationGeneration: recipientBinding.conversationGeneration,
      currentSlot: 10,
      initialEpoch: 1,
    ),
  );
  results.add(
    await useCases.prepareInitiatorBootstrap(
      commandId: _bytes(16, 1),
      binding: initiatorBinding,
      currentSlot: 10,
      initialEpoch: 1,
    ),
  );
  results.add(
    await useCases.joinRecipientBootstrap(
      commandId: _bytes(16, 2),
      binding: recipientBinding,
      currentSlot: 10,
      updateSlot: 10,
      bootstrap: _bytes(4, 2),
    ),
  );
  results.add(
    await useCases.acceptInitiatorBootstrapAck(
      commandId: _bytes(16, 3),
      binding: initiatorBinding,
      currentSlot: 10,
      bootstrapAck: _bytes(4, 3),
    ),
  );
  results.add(
    await useCases.sendApplication(
      commandId: _bytes(16, 4),
      binding: initiatorBinding,
      currentSlot: 10,
      plaintext: plaintext,
    ),
  );
  results.add(
    await useCases.receiveApplication(
      commandId: _bytes(16, 5),
      binding: recipientBinding,
      currentSlot: 10,
      wire: _bytes(4, 4),
    ),
  );
  return _runCompleteSessionCommitAndSnapshot(
    useCases,
    initiatorBinding,
    recipientBinding,
    results,
  );
}

Future<List<SecureCommunicationDurableJobResult>>
_runCompleteSessionCommitAndSnapshot(
  SecureCommunicationDurableSessionUseCases useCases,
  SecureCommunicationDurableSessionBinding initiatorBinding,
  SecureCommunicationDurableSessionBinding recipientBinding,
  List<SecureCommunicationDurableJobResult> results,
) async {
  results.add(
    await useCases.prepareCommit(
      commandId: _bytes(16, 6),
      binding: initiatorBinding,
      currentSlot: 10,
      updateSlot: 10,
    ),
  );
  results.add(
    await useCases.receiveCommit(
      commandId: _bytes(16, 7),
      binding: recipientBinding,
      currentSlot: 10,
      updateSlot: 10,
      commit: _bytes(4, 5),
    ),
  );
  results.add(
    await useCases.acceptCommitAck(
      commandId: _bytes(16, 8),
      binding: initiatorBinding,
      currentSlot: 10,
      commitAck: _bytes(4, 6),
    ),
  );
  results.add(
    await useCases.exportSnapshot(binding: initiatorBinding, currentSlot: 10),
  );
  results.add(
    await useCases.restoreSnapshot(
      binding: initiatorBinding,
      currentSlot: 10,
      recoveryToken: _bytes(128, 8),
    ),
  );
  return results;
}

void _assertCompleteSessionResults(
  List<SecureCommunicationDurableJobResult> results,
  _FakeDurableJobGateway gateway,
  TestProtectedMessageHandle fakeReceivedMessage,
  TestNativePlaintextSource plaintext,
) {
  final keyPackage = results[0];
  final bootstrap = results[1];
  final join = results[2];
  final bootstrapAck = results[3];
  final sent = results[4];
  final received = results[5];
  final preparedCommit = results[6];
  final receivedCommit = results[7];
  final commitAck = results[8];
  final snapshot = results[9];
  final restored = results[10];
  expect(keyPackage.output, orderedEquals(<int>[1]));
  expect(bootstrap.output, orderedEquals(<int>[2]));
  expect(join.output, orderedEquals(<int>[3]));
  expect(bootstrapAck.output, isEmpty);
  expect(sent.output, orderedEquals(<int>[5]));
  expect(received.hasProtectedMessage, isTrue);
  final protectedMessage = received.takeProtectedMessage();
  expect(protectedMessage.byteLength, 12);
  protectedMessage.dispose();
  expect(fakeReceivedMessage.disposed, isTrue);
  received.dispose();
  expect(preparedCommit.output, orderedEquals(<int>[7]));
  expect(receivedCommit.output, orderedEquals(<int>[8]));
  expect(commitAck.output, isEmpty);
  expect(snapshot.output, orderedEquals(List<int>.filled(1, 10)));
  expect(restored.output, isEmpty);
  expect(plaintext.disposed, isFalse);
  _assertCompleteSessionOperationOrder(gateway);
}

void _assertCompleteSessionOperationOrder(_FakeDurableJobGateway gateway) {
  expect(
    gateway.started,
    orderedEquals(<SecureCommunicationDurableJobOperation>[
      SecureCommunicationDurableJobOperation.recipientKeyPackage,
      SecureCommunicationDurableJobOperation.initiatorBootstrap,
      SecureCommunicationDurableJobOperation.recipientJoin,
      SecureCommunicationDurableJobOperation.initiatorBootstrapAck,
      SecureCommunicationDurableJobOperation.applicationSend,
      SecureCommunicationDurableJobOperation.applicationReceive,
      SecureCommunicationDurableJobOperation.commitPrepare,
      SecureCommunicationDurableJobOperation.commitReceive,
      SecureCommunicationDurableJobOperation.commitAck,
      SecureCommunicationDurableJobOperation.snapshotExport,
      SecureCommunicationDurableJobOperation.snapshotRestore,
    ]),
  );
}

void _registerTestsPart4() {
  test(
    'malformed protected result is disposed before it reaches Flutter',
    () async {
      final message = TestProtectedMessageHandle();
      final gateway = _FakeDurableJobGateway()
        ..enqueue(
          _FakeJob.succeeded(
            _resultFor(
              SecureCommunicationDurableJobOperation.applicationReceive,
              protectedMessage: message,
              resultFlags:
                  SecureCommunicationDurableJobResultFlag.hasReceipt |
                  SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
            ),
          ),
        );
      final useCases = SecureCommunicationDurableSessionUseCases(
        gateway,
        delay: (_) async {},
      );

      await expectLater(
        useCases.receiveApplication(
          commandId: _bytes(16, 5),
          binding: _binding(),
          currentSlot: 10,
          wire: _bytes(2, 1),
        ),
        throwsStateError,
      );
      expect(message.disposed, isTrue);
    },
  );

  test(
    'timeout marks too-late cancellation as potentially committed',
    () async {
      final job = _FakeJob.running(
        SecureCommunicationDurableJobOperation.snapshotExport,
        SecureCommunicationDurableJobCancellation.tooLate,
      );
      final gateway = _FakeDurableJobGateway()..enqueue(job);
      final runner = SecureCommunicationDurableJobRunner(
        SecureCommunicationDurableJobUseCases(gateway),
        defaultTimeout: const Duration(milliseconds: 10),
        delay: (_) async {},
      );

      await expectLater(
        runner.run(
          _binding().request(
            operation: SecureCommunicationDurableJobOperation.snapshotExport,
            currentSlot: 10,
          ),
          timeout: Duration.zero,
        ),
        throwsA(
          isA<SecureCommunicationDurableJobTimeout>()
              .having(
                (error) => error.outcomeMayHaveCommitted,
                'unknown',
                isTrue,
              )
              .having(
                (error) => error.cancelDisposition,
                'disposition',
                SecureCommunicationDurableJobCancellation.tooLate,
              ),
        ),
      );
      expect(job.cancelCalls, 1);
      expect(job.disposeCalls, 1);
    },
  );
}

SecureCommunicationDurableSessionBinding _binding({
  String databasePath = r'C:\cvt\session.db',
  Uint8List? generation,
  SecureCommunicationDurableJobRole role =
      SecureCommunicationDurableJobRole.recipient,
}) => SecureCommunicationDurableSessionBinding(
  localIdentity: TestIdentity(),
  admission: _TestAdmission(),
  databasePath: databasePath,
  conversationGeneration: generation ?? _bytes(16, 9),
  role: role,
);

SecureCommunicationDurableJobResult _resultFor(
  SecureCommunicationDurableJobOperation operation, {
  int? resultFlags,
  ProtectedMessageHandle? protectedMessage,
}) {
  final flags = resultFlags ?? _flagsFor(operation);
  final hasWire =
      (flags & SecureCommunicationDurableJobResultFlag.hasWire) != 0;
  final hasEpoch =
      (flags & SecureCommunicationDurableJobResultFlag.hasEpoch) != 0;
  final hasPhase =
      (flags & SecureCommunicationDurableJobResultFlag.hasSessionPhase) != 0;
  return SecureCommunicationDurableJobResult(
    operation: operation,
    resultFlags: flags,
    output: hasWire
        ? Uint8List.fromList(<int>[operation.nativeId])
        : Uint8List(0),
    receipt: _bytes(48, 1),
    primaryObjectId: _bytes(32, 2),
    secondaryObjectId: _bytes(32, 3),
    protocolDigest: _bytes(32, 4),
    keyPackageReference: _bytes(32, 5),
    epoch: hasEpoch ? 2 : 0,
    sessionPhase: hasPhase ? 4 : 0,
    protectedMessage: protectedMessage,
  );
}

int _flagsFor(SecureCommunicationDurableJobOperation operation) =>
    switch (operation) {
      SecureCommunicationDurableJobOperation.outboxList =>
        SecureCommunicationDurableJobResultFlag.hasOutboxHistory |
            SecureCommunicationDurableJobResultFlag.hasReceipt,
      SecureCommunicationDurableJobOperation.recipientKeyPackage =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasKeyPackageReference,
      SecureCommunicationDurableJobOperation.initiatorBootstrap =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
            SecureCommunicationDurableJobResultFlag.hasEpoch,
      SecureCommunicationDurableJobOperation.recipientJoin =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId,
      SecureCommunicationDurableJobOperation.initiatorBootstrapAck =>
        SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
      SecureCommunicationDurableJobOperation.applicationSend ||
      SecureCommunicationDurableJobOperation.updateRequestSend ||
      SecureCommunicationDurableJobOperation.outboxRead =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
      SecureCommunicationDurableJobOperation.applicationReceive =>
        SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasProtectedMessage,
      SecureCommunicationDurableJobOperation.commandResultRead ||
      SecureCommunicationDurableJobOperation.inboxResultRead =>
        throw StateError(
          'Recovery fixtures must specify the original outcome flags.',
        ),
      SecureCommunicationDurableJobOperation.commitPrepare =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
            SecureCommunicationDurableJobResultFlag.hasEpoch,
      SecureCommunicationDurableJobOperation.commitReceive =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasEpoch,
      SecureCommunicationDurableJobOperation.updateRequestReceive =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
            SecureCommunicationDurableJobResultFlag.hasEpoch,
      SecureCommunicationDurableJobOperation.commitAck =>
        SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
      SecureCommunicationDurableJobOperation.snapshotExport =>
        SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasEpoch |
            SecureCommunicationDurableJobResultFlag.hasSessionPhase |
            SecureCommunicationDurableJobResultFlag.isRecoveryToken,
      SecureCommunicationDurableJobOperation.snapshotRestore =>
        SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasEpoch |
            SecureCommunicationDurableJobResultFlag.hasSessionPhase,
    };

Uint8List _bytes(int length, int value) =>
    Uint8List.fromList(List<int>.filled(length, value));

final class _TestAdmission
    implements SecureCommunicationDurableAdmissionHandle {
  _TestAdmission()
    : facts = SecureCommunicationDurablePairingFacts.fromNative(
        identityGeneration: 1,
        certificateSerial: 1,
        invitationId: _bytes(16, 1),
        invitationDigest: _bytes(32, 8),
        admissionId: _bytes(16, 2),
        keyPackageReference: _bytes(32, 3),
        keyPackageHash: _bytes(32, 4),
        rootPublicKey: _bytes(32, 5),
        certificateHash: _bytes(32, 6),
        mlsLeafSignaturePublicKey: _bytes(32, 7),
        bindingDigest: _bytes(32, 9),
        suiteId: 0x0003,
        trustMethod: 1,
        handleKind: SecureCommunicationDurablePairingKind.admission.nativeId,
        verificationFlags:
            SecureInvitationVerificationFlags.envelopeSignatureVerified |
            SecureInvitationVerificationFlags.certificateSignatureVerified |
            SecureInvitationVerificationFlags.validityWindowVerified |
            SecureInvitationVerificationFlags.certificateLineageComplete |
            SecureInvitationVerificationFlags.mlsLeafKeyBound |
            SecureInvitationVerificationFlags.trustAnchorVerified,
      );

  @override
  final SecureCommunicationDurablePairingFacts facts;

  @override
  void dispose() {}
}

final class _FakeDurableJobGateway
    implements SecureCommunicationDurableJobGateway {
  final Queue<_FakeJob> _jobs = Queue<_FakeJob>();
  final List<SecureCommunicationDurableJobRequest> requests = [];
  final List<SecureCommunicationDurableJobOperation> started =
      <SecureCommunicationDurableJobOperation>[];

  @override
  bool get durableJobsSupported => true;

  void enqueue(_FakeJob job) => _jobs.add(job);

  @override
  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  ) {
    started.add(request.operation);
    requests.add(request);
    if (_jobs.isEmpty) {
      throw StateError('No fake durable job queued.');
    }
    return _jobs.removeFirst();
  }
}

final class _FakeJob implements SecureCommunicationDurableJob {
  _FakeJob.succeeded(SecureCommunicationDurableJobResult result)
    : _result = result,
      _operation = result.operation,
      _status = SecureCommunicationDurableJobStatus.succeeded,
      _cancelDisposition = SecureCommunicationDurableJobCancellation.terminal;

  _FakeJob.running(this._operation, this._cancelDisposition)
    : _result = null,
      _status = SecureCommunicationDurableJobStatus.running;

  final SecureCommunicationDurableJobOperation _operation;
  final SecureCommunicationDurableJobCancellation _cancelDisposition;
  final SecureCommunicationDurableJobResult? _result;
  final SecureCommunicationDurableJobStatus _status;
  bool _taken = false;
  int cancelCalls = 0;
  int disposeCalls = 0;

  @override
  SecureCommunicationDurableJobSnapshot poll() =>
      SecureCommunicationDurableJobSnapshot(
        operation: _operation,
        status: _status,
        phase: _status == SecureCommunicationDurableJobStatus.succeeded
            ? SecureCommunicationDurableJobPhase.complete
            : SecureCommunicationDurableJobPhase.preflight,
        errorCode: 0,
        resultFlags: _result?.resultFlags ?? 0,
        resultBytes: _result?.output.length ?? 0,
        commitOutcome: _status == SecureCommunicationDurableJobStatus.succeeded
            ? SecureCommunicationCommitOutcome.committed
            : SecureCommunicationCommitOutcome.notCommitted,
      );

  @override
  SecureCommunicationDurableJobCancellation cancel() {
    cancelCalls += 1;
    return _cancelDisposition;
  }

  @override
  SecureCommunicationDurableJobResult takeResult() {
    final result = _result;
    if (_taken || result == null) {
      throw StateError('Fake result is unavailable.');
    }
    _taken = true;
    return result;
  }

  @override
  void dispose() {
    disposeCalls += 1;
  }
}
