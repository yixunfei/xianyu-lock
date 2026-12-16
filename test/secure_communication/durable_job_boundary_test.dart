import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/message_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_durable_job.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_workflow_bindings.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'shipped native job ABI agrees with Dart including update operations',
    () {
      expect(
        cvtSecureCommunicationDurableJobAbiVersion(),
        secureCommunicationDurableJobAbiVersion,
      );
      expect(
        SecureCommunicationDurableJobOperation.fromNative(16).journalsResult,
        isTrue,
      );
      expect(
        SecureCommunicationDurableJobOperation.fromNative(17).journalsResult,
        isTrue,
      );
    },
  );
  _registerHistoryBoundaryTests();
  _registerTestsPart1();
  _registerTestsPart2();
  _registerTestsPart3();
  _registerTestsPart4();
}

void _registerTestsPart1() {
  test('workflow export resolves and rejects an absent native identity', () {
    final request = calloc<CvtDurableWorkflowReadRequestV1>();
    final result = calloc<CvtDurableWorkflowReadResultV1>();
    try {
      request.ref.header
        ..structSize = sizeOf<CvtDurableWorkflowReadRequestV1>()
        ..abiVersion = 1;
      request.ref.identityHandle = 1;
      result.ref.header
        ..structSize = sizeOf<CvtDurableWorkflowReadResultV1>()
        ..abiVersion = 1;
      result.ref.found = 1;
      // Flutter's hook links the candidate provider. Provider-free builds
      // reject at availability; candidate builds reject the absent handle.
      expect(cvtDurableWorkflowRead(request, result), anyOf(9, 12));
      expect(result.ref.found, 0);
      expect(result.ref.databasePathLength, 0);
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  });
  test(
    'local publication has no peer admission; outbox cursors are bounded',
    () {
      expect(_request().admission, isNull);
      final cursor = Uint8List(8);
      final request = _request(
        operation: SecureCommunicationDurableJobOperation.outboxRead,
        input: cursor,
      );
      expect(request.admission, isNotNull);
      cursor[0] = 128;
      expect(request.input!.first, 0);
      expect(
        () => _request(
          operation: SecureCommunicationDurableJobOperation.outboxRead,
          input: cursor,
        ),
        throwsArgumentError,
      );
      expect(
        () => _request(
          operation: SecureCommunicationDurableJobOperation.outboxRead,
          input: Uint8List(7),
        ),
        throwsArgumentError,
      );
    },
  );
  test('durable job ABI structs have a stable 64-bit layout', () {
    expect(sizeOf<CvtSecureCommunicationDurableInvitationBindRequestV1>(), 48);
    expect(
      sizeOf<CvtSecureCommunicationDurableInvitationRecoverRequestV1>(),
      48,
    );
    expect(sizeOf<CvtSecureCommunicationDurablePeerAdmitRequestV1>(), 120);
    expect(
      sizeOf<CvtSecureCommunicationDurableAdmissionRecoverRequestV1>(),
      48,
    );
    expect(sizeOf<CvtSecureCommunicationDurablePairingInspectRequestV1>(), 32);
    expect(sizeOf<CvtSecureCommunicationDurablePairingDestroyRequestV1>(), 24);
    expect(sizeOf<CvtSecureCommunicationDurablePairingResultV1>(), 304);
    expect(sizeOf<CvtDurableWorkflowReadRequestV1>(), 40);
    expect(sizeOf<CvtDurableWorkflowReadResultV1>(), 4184);
    expect(sizeOf<CvtSecureCommunicationDurableJobStartRequestV1>(), 128);
    expect(sizeOf<CvtSecureCommunicationDurableJobStartResultV1>(), 24);
    expect(sizeOf<CvtSecureCommunicationDurableJobRequestV1>(), 24);
    expect(sizeOf<CvtSecureCommunicationDurableJobPollResultV1>(), 48);
    expect(sizeOf<CvtSecureCommunicationDurableJobCancelResultV1>(), 24);
    expect(sizeOf<CvtSecureCommunicationDurableJobTakeResultRequestV1>(), 48);
    expect(sizeOf<CvtSecureCommunicationDurableJobTakeResultV1>(), 232);
  });
}

void _registerTestsPart2() {
  test('operation and lifecycle enums reject unknown native values', () {
    expect(
      () => SecureCommunicationDurableJobOperation.fromNative(0),
      throwsArgumentError,
    );
    expect(
      () => SecureCommunicationDurableJobRole.fromNative(9),
      throwsArgumentError,
    );
    expect(
      () => SecureCommunicationDurableJobStatus.fromNative(99),
      throwsArgumentError,
    );
    expect(
      () => SecureCommunicationDurableJobPhase.fromNative(0),
      throwsArgumentError,
    );
    expect(
      () => SecureCommunicationDurableJobCancellation.fromNative(5),
      throwsArgumentError,
    );
    expect(SecureCommunicationDurableJobStatus.resultTaken.isTerminal, isTrue);
    expect(SecureCommunicationDurableJobStatus.committing.isTerminal, isFalse);
  });

  test('durable pairing facts require complete trusted admission flags', () {
    const structural =
        SecureInvitationVerificationFlags.envelopeSignatureVerified |
        SecureInvitationVerificationFlags.certificateSignatureVerified |
        SecureInvitationVerificationFlags.validityWindowVerified;
    const lineage =
        SecureInvitationVerificationFlags.certificateLineageComplete;
    const leaf = SecureInvitationVerificationFlags.mlsLeafKeyBound;
    const anchor = SecureInvitationVerificationFlags.trustAnchorVerified;

    expect(
      () => _pairingFacts(flags: structural | lineage | leaf),
      throwsArgumentError,
    );
    expect(
      () => _pairingFacts(flags: structural | lineage | anchor),
      throwsArgumentError,
    );
    expect(
      _pairingFacts(flags: structural | lineage | leaf | anchor).kind,
      SecureCommunicationDurablePairingKind.admission,
    );
    final facts = _pairingFacts(flags: structural | lineage | leaf | anchor);
    final digest = facts.bindingDigest;
    expect(digest, everyElement(9));
    digest[0] = 0;
    expect(facts.bindingDigest.first, 9);
    expect(
      () => _pairingFacts(
        flags: structural | lineage | leaf | anchor,
        bindingDigest: Uint8List(32),
      ),
      throwsArgumentError,
    );
  });

  test('invitation facts cannot self-promote admission trust', () {
    const structural =
        SecureInvitationVerificationFlags.envelopeSignatureVerified |
        SecureInvitationVerificationFlags.certificateSignatureVerified |
        SecureInvitationVerificationFlags.validityWindowVerified;
    expect(
      () => _pairingFacts(
        kind: SecureCommunicationDurablePairingKind.invitation,
        flags: structural | SecureInvitationVerificationFlags.mlsLeafKeyBound,
      ),
      throwsArgumentError,
    );
    expect(
      () => _pairingFacts(
        kind: SecureCommunicationDurablePairingKind.invitation,
        flags: structural | (1 << 31),
      ),
      throwsArgumentError,
    );
    expect(
      _pairingFacts(
        kind: SecureCommunicationDurablePairingKind.invitation,
        flags: structural,
      ).admissionId,
      everyElement(isZero),
    );
  });

  test('durable pairing facts reject unknown native handle kinds', () {
    expect(() => _pairingFacts(handleKind: 99), throwsArgumentError);
  });
}

void _registerTestsPart3() {
  test('request copies byte inputs and enforces operation-specific shapes', () {
    final generation = _bytes(16, 4);
    final request = SecureCommunicationDurableJobRequest(
      operation: SecureCommunicationDurableJobOperation.initiatorBootstrap,
      commandId: _bytes(16, 9),
      role: SecureCommunicationDurableJobRole.initiator,
      localIdentity: _TestIdentity(),
      admission: _TestAdmission(),
      databasePath: r'C:\cvt\session.db',
      conversationGeneration: generation,
      currentSlot: 10,
      updateSlot: 0,
      initialEpoch: 1,
    );

    generation[0] = 0;
    expect(request.conversationGeneration.first, 4);
    expect(request.input, isNull);

    expect(
      () => _request(
        operation: SecureCommunicationDurableJobOperation.recipientJoin,
        role: SecureCommunicationDurableJobRole.recipient,
        initialEpoch: 0,
        updateSlot: 9,
        currentSlot: 10,
        input: _bytes(4, 1),
      ),
      throwsArgumentError,
    );
    expect(
      () => _request(
        operation: SecureCommunicationDurableJobOperation.initiatorBootstrap,
        role: SecureCommunicationDurableJobRole.recipient,
        initialEpoch: 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => _request(
        operation: SecureCommunicationDurableJobOperation.snapshotRestore,
        role: SecureCommunicationDurableJobRole.recipient,
        input: _bytes(127, 1),
      ),
      throwsArgumentError,
    );
    expect(
      () => _request(
        operation: SecureCommunicationDurableJobOperation.applicationReceive,
        role: SecureCommunicationDurableJobRole.recipient,
        input: null,
      ),
      throwsArgumentError,
    );
  });

  test('request rejects relative and oversized UTF-8 database paths', () {
    expect(() => _request(databasePath: 'session.db'), throwsArgumentError);
    expect(() => _request(databasePath: r'\session.db'), throwsArgumentError);
    expect(() => _request(databasePath: 'é' * 2049), throwsArgumentError);
    expect(
      _request(databasePath: r'\\server\share\session.db').databasePath,
      r'\\server\share\session.db',
    );
  });
}

void _registerTestsPart4() {
  test('result metadata and byte outputs are defensively copied', () {
    final output = _bytes(3, 1);
    final receipt = _bytes(48, 2);
    final primary = _bytes(32, 3);
    final secondary = _bytes(32, 4);
    final digest = _bytes(32, 5);
    final keyPackageReference = _bytes(32, 6);
    final result = SecureCommunicationDurableJobResult(
      operation: SecureCommunicationDurableJobOperation.commitPrepare,
      resultFlags:
          SecureCommunicationDurableJobResultFlag.hasWire |
          SecureCommunicationDurableJobResultFlag.hasReceipt,
      output: output,
      receipt: receipt,
      primaryObjectId: primary,
      secondaryObjectId: secondary,
      protocolDigest: digest,
      keyPackageReference: keyPackageReference,
      epoch: 2,
      sessionPhase: 5,
    );

    output[0] = 0;
    receipt[0] = 0;
    final outputRead = result.output;
    outputRead[0] = 0;
    expect(result.output.first, 1);
    expect(result.receipt.first, 2);
    expect(result.primaryObjectId.first, 3);
    expect(result.has(SecureCommunicationDurableJobResultFlag.hasWire), isTrue);
    expect(
      result.has(SecureCommunicationDurableJobResultFlag.hasProtectedMessage),
      isFalse,
    );
    expect(
      () => SecureCommunicationDurableJobResult(
        operation: SecureCommunicationDurableJobOperation.commitPrepare,
        resultFlags: 1 << 31,
        output: Uint8List(0),
        receipt: _bytes(48, 1),
        primaryObjectId: _bytes(32, 1),
        secondaryObjectId: _bytes(32, 1),
        protocolDigest: _bytes(32, 1),
        keyPackageReference: _bytes(32, 1),
        epoch: 0,
        sessionPhase: 1,
      ),
      throwsArgumentError,
    );
  });

  test('default native gateway keeps durable jobs unavailable', () {
    const gateway = SecureCommunicationNativeGateway();
    expect(gateway.durableJobsSupported, isFalse);
    expect(gateway.durableWorkflowSupported, isFalse);
    final request = _request();
    expect(
      () => SecureCommunicationDurableJobUseCases(gateway).start(request),
      throwsStateError,
    );
    expect(
      () => gateway.start(request),
      throwsA(
        isA<SecureCommunicationNativeException>().having(
          (error) => error.isUnavailable,
          'isUnavailable',
          isTrue,
        ),
      ),
    );
  });

  test('job ownership contract makes dispose idempotent and terminal take one-shot', () {
    final job = _RecordingJob();
    expect(job.poll().status, SecureCommunicationDurableJobStatus.succeeded);
    final result = job.takeResult();
    expect(result.output, orderedEquals(<int>[1, 2]));
    expect(() => job.takeResult(), throwsStateError);
    job.dispose();
    job.dispose();
    expect(job.disposeCalls, 1);
  });
}

void _registerHistoryBoundaryTests() {
  test('history cursor requires admission, no command and bounded input', () {
    const operation = SecureCommunicationDurableJobOperation.outboxList;
    final cursor = Uint8List(8);
    final request = _request(operation: operation, input: cursor);
    expect(request.commandId.every((byte) => byte == 0), isTrue);
    expect(request.admission, isNotNull);
    for (final input in [
      Uint8List(7),
      Uint8List(9),
      Uint8List.fromList([128, 0, 0, 0, 0, 0, 0, 0]),
    ]) {
      expect(
        () => _request(operation: operation, input: input),
        throwsArgumentError,
      );
    }
  });
}

SecureCommunicationDurableJobRequest _request({
  SecureCommunicationDurableJobOperation operation =
      SecureCommunicationDurableJobOperation.recipientKeyPackage,
  SecureCommunicationDurableJobRole role =
      SecureCommunicationDurableJobRole.recipient,
  String databasePath = r'C:\cvt\session.db',
  int currentSlot = 10,
  int updateSlot = 0,
  int initialEpoch = 1,
  Uint8List? input,
  NativePlaintextSourceHandle? plaintext,
}) => SecureCommunicationDurableJobRequest(
  operation: operation,
  commandId: operation.journalsResult ? _bytes(16, 9) : null,
  role: role,
  localIdentity: _TestIdentity(),
  admission:
      operation == SecureCommunicationDurableJobOperation.recipientKeyPackage
      ? null
      : _TestAdmission(),
  databasePath: databasePath,
  conversationGeneration: _bytes(16, 4),
  currentSlot: currentSlot,
  updateSlot: updateSlot,
  initialEpoch:
      operation == SecureCommunicationDurableJobOperation.recipientKeyPackage ||
          operation == SecureCommunicationDurableJobOperation.initiatorBootstrap
      ? initialEpoch
      : 0,
  input: input,
  plaintext: plaintext,
);

Uint8List _bytes(int length, int value) =>
    Uint8List.fromList(List<int>.filled(length, value));

final class _TestIdentity implements CommunicationIdentityHandle {
  @override
  Uint8List exportCertificate() => _bytes(64, 9);

  @override
  Uint8List exportRootPublicKey() => _bytes(32, 9);

  @override
  void dispose() {}
}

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

SecureCommunicationDurablePairingFacts _pairingFacts({
  SecureCommunicationDurablePairingKind kind =
      SecureCommunicationDurablePairingKind.admission,
  int? handleKind,
  int? flags,
  Uint8List? bindingDigest,
}) => SecureCommunicationDurablePairingFacts.fromNative(
  identityGeneration: 1,
  certificateSerial: 1,
  invitationId: _bytes(16, 1),
  invitationDigest: _bytes(32, 8),
  admissionId: kind == SecureCommunicationDurablePairingKind.admission
      ? _bytes(16, 2)
      : Uint8List(16),
  keyPackageReference: _bytes(32, 3),
  keyPackageHash: _bytes(32, 4),
  rootPublicKey: _bytes(32, 5),
  certificateHash: _bytes(32, 6),
  mlsLeafSignaturePublicKey: _bytes(32, 7),
  bindingDigest:
      bindingDigest ??
      (kind == SecureCommunicationDurablePairingKind.admission
          ? _bytes(32, 9)
          : Uint8List(32)),
  suiteId: 0x0003,
  trustMethod: kind == SecureCommunicationDurablePairingKind.admission ? 1 : 0,
  handleKind: handleKind ?? kind.nativeId,
  verificationFlags:
      flags ??
      SecureInvitationVerificationFlags.envelopeSignatureVerified |
          SecureInvitationVerificationFlags.certificateSignatureVerified |
          SecureInvitationVerificationFlags.validityWindowVerified |
          SecureInvitationVerificationFlags.certificateLineageComplete |
          SecureInvitationVerificationFlags.mlsLeafKeyBound |
          SecureInvitationVerificationFlags.trustAnchorVerified,
);

final class _RecordingJob implements SecureCommunicationDurableJob {
  bool _taken = false;
  int disposeCalls = 0;

  @override
  SecureCommunicationDurableJobSnapshot poll() {
    if (_taken) {
      throw StateError('job result already taken');
    }
    return const SecureCommunicationDurableJobSnapshot(
      operation: SecureCommunicationDurableJobOperation.snapshotExport,
      status: SecureCommunicationDurableJobStatus.succeeded,
      phase: SecureCommunicationDurableJobPhase.complete,
      errorCode: 0,
      resultFlags:
          SecureCommunicationDurableJobResultFlag.hasWire |
          SecureCommunicationDurableJobResultFlag.hasReceipt,
      resultBytes: 2,
    );
  }

  @override
  SecureCommunicationDurableJobCancellation cancel() =>
      SecureCommunicationDurableJobCancellation.terminal;

  @override
  SecureCommunicationDurableJobResult takeResult() {
    if (_taken) {
      throw StateError('job result already taken');
    }
    _taken = true;
    return SecureCommunicationDurableJobResult(
      operation: SecureCommunicationDurableJobOperation.snapshotExport,
      resultFlags:
          SecureCommunicationDurableJobResultFlag.hasWire |
          SecureCommunicationDurableJobResultFlag.hasReceipt,
      output: Uint8List.fromList(<int>[1, 2]),
      receipt: _bytes(48, 2),
      primaryObjectId: _bytes(32, 3),
      secondaryObjectId: _bytes(32, 4),
      protocolDigest: _bytes(32, 5),
      keyPackageReference: _bytes(32, 6),
      epoch: 1,
      sessionPhase: 4,
    );
  }

  @override
  void dispose() {
    if (disposeCalls == 0) {
      disposeCalls = 1;
    }
  }
}
