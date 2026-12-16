import 'dart:ffi';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/mls_session_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_message_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/message_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support.dart';

void main() {
  _registerTestsPart1();
  _registerTestsPart2();
  _registerTestsPart3();
  _registerTestsPart4();
  _registerTestsPart5();
  _registerTestsPart6();
}

void _registerTestsPart1() {
  test('native session provider and session capability remain fail-closed', () {
    const gateway = SecureCommunicationNativeGateway();
    expect(gateway.mlsSessionSupported, isFalse);
    expect(gateway.capabilitySnapshot.mlsSession, isFalse);
  });

  test(
    'known disabled capability bits are structurally valid but unusable',
    () {
      const snapshot = SecureCommunicationNativeCapabilities(
        abiVersion: 1,
        bits:
            SecureCommunicationNativeCapability.mlsSession |
            SecureCommunicationNativeCapability.encryptedStorage |
            SecureCommunicationNativeCapability.rollbackProtection,
        probeSucceeded: true,
      );
      expect(snapshot.structurallyValid, isTrue);
      expect(snapshot.mlsSession, isTrue);
      expect(snapshot.encryptedStorage, isTrue);
      expect(snapshot.unknownBits, 0);
    },
  );
}

void _registerTestsPart2() {
  test('session ABI structs have a stable 64-bit host layout', () {
    expect(sizeOf<CvtSecureCommunicationMlsSessionCreateRequestV1>(), 104);
    expect(sizeOf<CvtSecureCommunicationMlsSessionCreateResultV1>(), 40);
    expect(sizeOf<CvtSecureCommunicationMlsSessionStatusRequestV1>(), 24);
    expect(sizeOf<CvtSecureCommunicationMlsSessionStatusResultV1>(), 32);
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionKeyPackageExportRequestV1>(),
      48,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionKeyPackageExportResultV1>(),
      48,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1>(),
      80,
    );
    // `currentSlot` was added to bind sends to the durable update window.
    expect(sizeOf<CvtSecureCommunicationMlsSessionSendRequestV1>(), 72);
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionSendProtectedRequestV1>(),
      64,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionReceiveProtectedRequestV1>(),
      40,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionReceiveProtectedResultV1>(),
      40,
    );
    expect(sizeOf<CvtSecureCommunicationMlsSessionCommitPrepareResultV1>(), 80);
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionCommitConfirmRequestV1>(),
      40,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionCommitAckPrepareRequestV1>(),
      48,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1>(),
      56,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsSessionCommitAckConfirmRequestV1>(),
      40,
    );
    expect(sizeOf<CvtSecureCommunicationMlsSessionRestoreResultV1>(), 40);
    expect(
      sizeOf<CvtSecureCommunicationMlsProviderSnapshotExportRequestV1>(),
      64,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsProviderSnapshotExportResultV1>(),
      64,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsProviderSnapshotRestoreRequestV1>(),
      136,
    );
    expect(
      sizeOf<CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1>(),
      40,
    );
  });
}

void _registerTestsPart3() {
  test(
    'use-case admission rejects malformed session input before the gateway',
    () {
      final gateway = _FakeSessionGateway();
      final useCases = MlsSessionUseCases(gateway);
      final identity = TestIdentity();
      expect(
        () => useCases.createSession(
          localIdentity: identity,
          peerCertificate: Uint8List(512),
          peerLeafSignaturePublicKey: _bytes(32, 1),
          trustedRootPublicKey: _bytes(32, 2),
          conversationGeneration: _bytes(16, 3),
          currentSlot: 1,
          initialEpoch: 0,
          role: MlsSessionRole.initiator,
        ),
        throwsArgumentError,
      );
      expect(gateway.createCalls, 0);
      identity.dispose();
    },
  );

  test('snapshot value copies caller buffers and enforces bounded receipt', () {
    final bytes = _bytes(4, 7);
    final receipt = _bytes(3, 8);
    final snapshot = MlsSessionSnapshot(bytes: bytes, receipt: receipt);
    bytes[0] = 0;
    receipt[0] = 0;
    expect(snapshot.bytes.first, 7);
    expect(snapshot.receipt.first, 8);
    expect(
      () => MlsSessionSnapshot(bytes: _bytes(1, 1), receipt: Uint8List(0)),
      throwsArgumentError,
    );
  });

  test('live session status validates epoch and phase bounds', () {
    final status = MlsSessionStatus(epoch: 7, phase: 5);
    expect(status.epoch, 7);
    expect(status.phase, 5);
    expect(() => MlsSessionStatus(epoch: 7, phase: 0), throwsArgumentError);
    expect(() => MlsSessionStatus(epoch: -1, phase: 1), throwsArgumentError);
  });

  test('provider snapshot artifact is distinct and defensively copied', () {
    final bytes = _bytes(5, 7);
    final digest = _bytes(32, 8);
    final receipt = _bytes(3, 9);
    final artifact = MlsProviderSnapshot(
      bytes: bytes,
      digest: digest,
      trustedReceipt: receipt,
      epoch: 2,
      phase: 4,
    );
    bytes[0] = 0;
    digest[0] = 0;
    receipt[0] = 0;
    expect(artifact.bytes.first, 7);
    expect(artifact.digest.first, 8);
    expect(artifact.trustedReceipt.first, 9);
    expect(
      () => MlsProviderSnapshot(
        bytes: _bytes(1, 1),
        digest: Uint8List(32),
        trustedReceipt: _bytes(1, 2),
        epoch: 1,
        phase: 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerTestsPart4() {
  test(
    'key package artifact copies public bytes and rejects zero reference',
    () {
      final bytes = _bytes(3, 7);
      final reference = _bytes(32, 8);
      final artifact = MlsKeyPackageArtifact(
        bytes: bytes,
        reference: reference,
      );
      bytes[0] = 0;
      reference[0] = 0;
      expect(artifact.bytes.first, 7);
      expect(artifact.reference.first, 8);
      expect(
        () => MlsKeyPackageArtifact(
          bytes: _bytes(1, 1),
          reference: Uint8List(32),
        ),
        throwsArgumentError,
      );
    },
  );
}

void _registerTestsPart5() {
  test(
    'bundle and commit digests enforce width without identity non-zero policy',
    () {
      final zeroDigest = Uint8List(32);
      final bundle = _bytes(2, 1);
      final bootstrap = MlsBootstrapPreparation(
        bundle: bundle,
        digest: zeroDigest,
        epoch: 0,
      );
      bundle[0] = 9;
      final bootstrapRead = bootstrap.bundle;
      bootstrapRead[0] = 8;
      expect(bootstrap.bundle.first, 1);
      final bootstrapDigest = bootstrap.digest;
      bootstrapDigest[0] = 8;
      expect(bootstrap.digest, orderedEquals(zeroDigest));

      final commitBytes = _bytes(2, 2);
      final commit = MlsCommitPreparation(
        commit: commitBytes,
        digest: zeroDigest,
        epoch: 0,
      );
      commitBytes[0] = 9;
      final commitRead = commit.commit;
      commitRead[0] = 8;
      expect(commit.commit.first, 2);
      final commitDigest = commit.digest;
      commitDigest[0] = 8;
      expect(commit.digest, orderedEquals(zeroDigest));
      expect(
        () => MlsBootstrapPreparation(
          bundle: _bytes(1, 1),
          digest: zeroDigest,
          epoch: -1,
        ),
        throwsArgumentError,
      );
      expect(
        () => MlsCommitPreparation(
          commit: _bytes(1, 1),
          digest: zeroDigest,
          epoch: -1,
        ),
        throwsArgumentError,
      );
      final ackWire = _bytes(2, 3);
      final ack = MlsCommitAckPreparation(
        wire: ackWire,
        digest: _bytes(32, 4),
        epoch: 1,
      );
      ackWire[0] = 9;
      expect(ack.wire.first, 3);
      expect(
        () => MlsCommitAckPreparation(
          wire: _bytes(1, 1),
          digest: Uint8List(32),
          epoch: 1,
        ),
        throwsArgumentError,
      );
    },
  );
}

void _registerTestsPart6() {
  test('protected MLS use cases preserve opaque ownership and bounds', () {
    final source = TestNativePlaintextSource(12);
    final received = TestProtectedMessageHandle();
    final gateway = _FakeProtectedGateway(received: received);
    final useCases = ProtectedMlsMessageUseCases(gateway);
    final session = _FakeSessionHandle();

    final wire = useCases.send(session: session, plaintext: source);
    gateway.sendResult[0] = 0;
    expect(wire, orderedEquals(<int>[7, 8, 9]));
    expect(source.disposed, isFalse);
    expect(gateway.sendCalls, 1);

    final inbound = _bytes(3, 4);
    expect(useCases.receive(session: session, wire: inbound), same(received));
    inbound[0] = 0;
    expect(gateway.receivedWire, orderedEquals(<int>[4, 4, 4]));
    expect(received.disposed, isFalse);
  });

  test('protected MLS use cases fail closed and dispose malformed output', () {
    final malformed = _VariableProtectedMessageHandle(0);
    final gateway = _FakeProtectedGateway(received: malformed);
    final useCases = ProtectedMlsMessageUseCases(gateway);
    final session = _FakeSessionHandle();

    expect(
      () => useCases.send(
        session: session,
        plaintext: TestNativePlaintextSource(0),
      ),
      throwsArgumentError,
    );
    expect(gateway.sendCalls, 0);
    expect(
      () => useCases.receive(session: session, wire: _bytes(1, 1)),
      throwsArgumentError,
    );
    expect(malformed.disposed, isTrue);

    gateway.supported = false;
    expect(
      () => useCases.send(
        session: session,
        plaintext: TestNativePlaintextSource(1),
      ),
      throwsStateError,
    );
  });
}

Uint8List _bytes(int length, int value) =>
    Uint8List.fromList(List<int>.filled(length, value));

final class _FakeSessionGateway implements MlsSessionGateway {
  int createCalls = 0;

  @override
  bool get mlsSessionSupported => true;

  @override
  MlsSessionHandle createSession({
    required CommunicationIdentityHandle localIdentity,
    required Uint8List peerCertificate,
    required Uint8List peerLeafSignaturePublicKey,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int initialEpoch,
    required MlsSessionRole role,
  }) {
    createCalls += 1;
    return _FakeSessionHandle();
  }

  @override
  MlsKeyPackageArtifact exportKeyPackage({required MlsSessionHandle session}) =>
      throw UnimplementedError();

  @override
  MlsBootstrapPreparation prepareBootstrap({
    required MlsSessionHandle session,
    required Uint8List peerKeyPackage,
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
  }) => throw UnimplementedError();

  @override
  void joinBootstrap({
    required MlsSessionHandle session,
    required Uint8List bundle,
  }) => throw UnimplementedError();

  @override
  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  }) => throw UnimplementedError();

  @override
  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => throw UnimplementedError();

  @override
  MlsCommitPreparation prepareCommit({required MlsSessionHandle session}) =>
      throw UnimplementedError();

  @override
  MlsCommitDisposition receiveCommit({
    required MlsSessionHandle session,
    required Uint8List commit,
  }) => throw UnimplementedError();

  @override
  void acknowledgeCommit({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => throw UnimplementedError();

  @override
  Uint8List exportSnapshot({required MlsSessionHandle session}) =>
      throw UnimplementedError();

  @override
  MlsSessionHandle restoreSession({
    required CommunicationIdentityHandle localIdentity,
    required MlsSessionSnapshot snapshot,
  }) => throw UnimplementedError();
}

final class _FakeSessionHandle implements MlsSessionHandle {
  @override
  int epoch = 0;

  @override
  int phase = 1;

  @override
  void dispose() {}
}

final class _FakeProtectedGateway implements ProtectedMlsMessageGateway {
  _FakeProtectedGateway({required this.received});

  bool supported = true;
  int sendCalls = 0;
  final Uint8List sendResult = Uint8List.fromList(<int>[7, 8, 9]);
  final ProtectedMessageHandle received;
  Uint8List? receivedWire;

  @override
  bool get protectedMessageIoSupported => supported;

  @override
  ProtectedMessageHandle receiveProtected({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) {
    receivedWire = wire;
    return received;
  }

  @override
  Uint8List sendProtected({
    required MlsSessionHandle session,
    required NativePlaintextSourceHandle plaintext,
  }) {
    sendCalls += 1;
    return sendResult;
  }
}

final class _VariableProtectedMessageHandle implements ProtectedMessageHandle {
  _VariableProtectedMessageHandle(this.byteLength);

  @override
  final int byteLength;

  bool disposed = false;

  @override
  void dispose() {
    disposed = true;
  }
}
