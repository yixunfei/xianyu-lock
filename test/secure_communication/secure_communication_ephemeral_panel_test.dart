import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/mls_session_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_ephemeral_panel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('ephemeral panel exposes risk re-acknowledgement lifecycle', (
    tester,
  ) async {
    final lifecycle = SoftwareEphemeralSessionController();
    final workflow = SoftwareEphemeralSessionWorkflow(
      identityGateway: _PanelIdentityGateway(),
      sessionGateway: _PanelSessionGateway(),
      lifecycle: lifecycle,
    );
    var riskAcknowledged = false;
    var closed = false;

    await tester.pumpWidget(
      MaterialApp(
        home: StatefulBuilder(
          builder: (context, setState) => Scaffold(
            body: SecureCommunicationEphemeralPanel(
              workflow: workflow,
              runtimeAdmitted: true,
              riskAcknowledged: riskAcknowledged,
              onAcknowledge: () => setState(() {
                riskAcknowledged = true;
                lifecycle.acknowledgeRisk();
              }),
              onClosed: () => setState(() {
                closed = true;
                riskAcknowledged = false;
                lifecycle.revoke(reason: 'test');
              }),
            ),
          ),
        ),
      ),
    );

    expect(
      find.byKey(const ValueKey('secure_ephemeral_acknowledge')),
      findsOneWidget,
    );
    expect(
      tester
          .widget<OutlinedButton>(
            find.byKey(const ValueKey('secure_ephemeral_close')),
          )
          .onPressed,
      isNull,
    );
    expect(find.byKey(const ValueKey('secure_durable_recovery')), findsNothing);
    expect(find.text('恢复包'), findsNothing);

    await tester.tap(
      find.byKey(const ValueKey('secure_ephemeral_acknowledge')),
    );
    await tester.pump();
    expect(
      find.byKey(const ValueKey('secure_ephemeral_acknowledge')),
      findsNothing,
    );
    expect(
      tester
          .widget<OutlinedButton>(
            find.byKey(const ValueKey('secure_ephemeral_close')),
          )
          .onPressed,
      isNotNull,
    );

    await tester.tap(find.byKey(const ValueKey('secure_ephemeral_close')));
    await tester.pump();
    expect(closed, isTrue);
    expect(
      find.byKey(const ValueKey('secure_ephemeral_acknowledge')),
      findsOneWidget,
    );
  });
}

final class _PanelIdentityGateway
    implements SecureCommunicationIdentityGateway {
  @override
  bool get supported => true;

  @override
  CommunicationIdentityHandle createIdentity({
    required int notBeforeSlot,
    required int notAfterSlot,
  }) => throw UnimplementedError();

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
}

final class _PanelSessionGateway
    implements MlsSessionGateway, MlsSessionCapabilityPort {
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
  }) => _unsupported();

  @override
  MlsKeyPackageArtifact exportKeyPackage({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsBootstrapPreparation prepareBootstrap({
    required MlsSessionHandle session,
    required Uint8List peerKeyPackage,
    required Uint8List invitationId,
    required Uint8List keyPackageReference,
  }) => _unsupported();

  @override
  void joinBootstrap({
    required MlsSessionHandle session,
    required Uint8List bundle,
  }) => _unsupported();

  @override
  Uint8List send({
    required MlsSessionHandle session,
    required Uint8List plaintext,
  }) => _unsupported();

  @override
  Uint8List receive({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => _unsupported();

  @override
  MlsCommitPreparation prepareCommit({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsCommitDisposition receiveCommit({
    required MlsSessionHandle session,
    required Uint8List commit,
  }) => _unsupported();

  @override
  void acknowledgeCommit({
    required MlsSessionHandle session,
    required Uint8List wire,
  }) => _unsupported();

  @override
  Uint8List exportSnapshot({required MlsSessionHandle session}) =>
      _unsupported();

  @override
  MlsSessionHandle restoreSession({
    required CommunicationIdentityHandle localIdentity,
    required MlsSessionSnapshot snapshot,
  }) => _unsupported();

  Never _unsupported() => throw UnimplementedError();
}
