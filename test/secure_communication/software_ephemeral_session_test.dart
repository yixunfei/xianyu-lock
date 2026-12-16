import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/mls_session_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('requires explicit risk acknowledgement before creating a session', () {
    final gateway = _FakeGateway();
    final workflow = _workflow(gateway);

    expect(
      () => workflow.start(
        notBeforeSlot: 1,
        notAfterSlot: 2,
        peerCertificate: _bytes(32, 1),
        peerLeafSignaturePublicKey: _bytes(32, 2),
        trustedRootPublicKey: _bytes(32, 3),
        conversationGeneration: _bytes(16, 4),
        currentSlot: 1,
        initialEpoch: 0,
        role: MlsSessionRole.initiator,
      ),
      throwsStateError,
    );
    expect(gateway.identityCreates, 0);
  });

  test('creates an ephemeral identity and delegates send/receive', () {
    final gateway = _FakeGateway();
    final workflow = _workflow(gateway)..lifecycle.acknowledgeRisk();

    final session = workflow.start(
      notBeforeSlot: 1,
      notAfterSlot: 2,
      peerCertificate: _bytes(32, 1),
      peerLeafSignaturePublicKey: _bytes(32, 2),
      trustedRootPublicKey: _bytes(32, 3),
      conversationGeneration: _bytes(16, 4),
      currentSlot: 1,
      initialEpoch: 0,
      role: MlsSessionRole.initiator,
    );

    expect(workflow.active, isTrue);
    expect(gateway.identityCreates, 1);
    expect(gateway.sessionCreates, 1);
    expect(workflow.send(Uint8List.fromList(<int>[8])), <int>[9]);
    expect(workflow.receive(Uint8List.fromList(<int>[9])), <int>[8]);
    expect(gateway.lastSession, same(session));
  });

  test('focus loss revokes handles and risk acknowledgement', () {
    final gateway = _FakeGateway();
    final workflow = _workflow(gateway)..lifecycle.acknowledgeRisk();
    workflow.start(
      notBeforeSlot: 1,
      notAfterSlot: 2,
      peerCertificate: _bytes(32, 1),
      peerLeafSignaturePublicKey: _bytes(32, 2),
      trustedRootPublicKey: _bytes(32, 3),
      conversationGeneration: _bytes(16, 4),
      currentSlot: 1,
      initialEpoch: 0,
      role: MlsSessionRole.initiator,
    );

    workflow.lifecycle.onViewFocusChanged(false);

    expect(workflow.active, isFalse);
    expect(workflow.lifecycle.riskAcknowledged, isFalse);
    expect(gateway.lastSession!.disposed, isTrue);
    expect(gateway.lastIdentity!.disposed, isTrue);
    expect(() => workflow.send(Uint8List.fromList(<int>[8])), throwsStateError);
  });

  test('close destroys an active session and prevents further use', () {
    final gateway = _FakeGateway();
    final workflow = _workflow(gateway)..lifecycle.acknowledgeRisk();
    workflow.start(
      notBeforeSlot: 1,
      notAfterSlot: 2,
      peerCertificate: _bytes(32, 1),
      peerLeafSignaturePublicKey: _bytes(32, 2),
      trustedRootPublicKey: _bytes(32, 3),
      conversationGeneration: _bytes(16, 4),
      currentSlot: 1,
      initialEpoch: 0,
      role: MlsSessionRole.recipient,
    );

    workflow.close();

    expect(workflow.active, isFalse);
    expect(gateway.lastSession!.disposed, isTrue);
    expect(gateway.lastIdentity!.disposed, isTrue);
    expect(
      () => workflow.receive(Uint8List.fromList(<int>[9])),
      throwsStateError,
    );
  });
}

SoftwareEphemeralSessionWorkflow _workflow(_FakeGateway gateway) {
  final lifecycle = SoftwareEphemeralSessionController();
  return SoftwareEphemeralSessionWorkflow(
    identityGateway: gateway,
    sessionGateway: gateway,
    lifecycle: lifecycle,
  );
}

Uint8List _bytes(int length, int value) =>
    Uint8List.fromList(List<int>.filled(length, value));

final class _FakeGateway
    implements
        SecureCommunicationIdentityGateway,
        SecureCommunicationIdentityCapabilityPort,
        MlsSessionGateway,
        MlsSessionCapabilityPort {
  int identityCreates = 0;
  int sessionCreates = 0;
  _FakeIdentity? lastIdentity;
  _FakeSession? lastSession;

  @override
  bool get supported => true;

  @override
  bool get identitySupported => true;

  @override
  bool get invitationSupported => false;

  @override
  bool get mlsSessionSupported => true;

  @override
  CommunicationIdentityHandle createIdentity({
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    identityCreates += 1;
    return lastIdentity = _FakeIdentity();
  }

  @override
  PrivateInvitationHandle createInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List keyPackageReference,
    required Uint8List keyPackage,
    required int createdSlot,
    required int expiresSlot,
    required int capabilities,
    required Uint8List transportOffer,
  }) => throw UnimplementedError();

  @override
  AuthenticatedInvitationMetadata authenticateInvitation(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
  }) => throw UnimplementedError();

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
    sessionCreates += 1;
    return lastSession = _FakeSession();
  }

  @override
  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  }) => Uint8List.fromList(<int>[plaintext.single + 1]);

  @override
  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => Uint8List.fromList(<int>[wire.single - 1]);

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

final class _FakeIdentity implements CommunicationIdentityHandle {
  bool disposed = false;

  @override
  void dispose() => disposed = true;

  @override
  Uint8List exportCertificate() => _bytes(32, 7);

  @override
  Uint8List exportRootPublicKey() => _bytes(32, 8);
}

final class _FakeSession implements MlsSessionHandle {
  bool disposed = false;

  @override
  int get epoch => 0;

  @override
  int get phase => 1;

  @override
  void dispose() => disposed = true;
}
