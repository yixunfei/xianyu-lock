import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support.dart';

void main() {
  test('trusted admission rejects malformed inputs before the gateway', () {
    final gateway = _TrustedGateway(_readyMetadata());
    final useCase = AuthenticateTrustedInvitationUseCase(gateway);
    final invitation = TestPrivateInvitation();

    expect(
      () => useCase(
        invitation,
        currentSlot: 1,
        trustedRootPublicKey: Uint8List(32),
        expectedMlsLeafSignaturePublicKey: _bytes(7),
      ),
      throwsArgumentError,
    );
    expect(
      () => useCase(
        invitation,
        currentSlot: 1,
        trustedRootPublicKey: _bytes(5),
        expectedMlsLeafSignaturePublicKey: Uint8List(32),
        predecessorCertificate: Uint8List(513),
      ),
      throwsArgumentError,
    );
    expect(gateway.calls, 0);
  });

  test('trusted admission rejects a structural preview result', () {
    final preview = _readyMetadata(
      flags:
          SecureInvitationVerificationFlags.envelopeSignatureVerified |
          SecureInvitationVerificationFlags.certificateSignatureVerified |
          SecureInvitationVerificationFlags.validityWindowVerified,
    );
    final gateway = _TrustedGateway(preview);

    expect(
      () => AuthenticateTrustedInvitationUseCase(gateway)(
        TestPrivateInvitation(),
        currentSlot: 1,
        trustedRootPublicKey: _bytes(5),
        expectedMlsLeafSignaturePublicKey: _bytes(7),
      ),
      throwsStateError,
    );
    expect(gateway.calls, 1);
  });

  test('trusted admission rejects a result bound to another root or leaf', () {
    final rootMismatch = _TrustedGateway(_readyMetadata(root: 9));
    final useCase = AuthenticateTrustedInvitationUseCase(rootMismatch);
    expect(
      () => useCase(
        TestPrivateInvitation(),
        currentSlot: 1,
        trustedRootPublicKey: _bytes(5),
        expectedMlsLeafSignaturePublicKey: _bytes(7),
      ),
      throwsStateError,
    );

    final leafMismatch = _TrustedGateway(_readyMetadata(leaf: 10));
    expect(
      () => AuthenticateTrustedInvitationUseCase(leafMismatch)(
        TestPrivateInvitation(),
        currentSlot: 1,
        trustedRootPublicKey: _bytes(5),
        expectedMlsLeafSignaturePublicKey: _bytes(7),
      ),
      throwsStateError,
    );
  });

  test(
    'trusted admission accepts only complete, exact facts and copies inputs',
    () {
      final gateway = _TrustedGateway(_readyMetadata());
      final root = _bytes(5);
      final leaf = _bytes(7);
      final result = AuthenticateTrustedInvitationUseCase(gateway)(
        TestPrivateInvitation(),
        currentSlot: 1,
        trustedRootPublicKey: root,
        expectedMlsLeafSignaturePublicKey: leaf,
      );

      root[0] = 99;
      leaf[0] = 99;
      expect(result.readyForMlsAdmission, isTrue);
      expect(gateway.receivedRoot.first, 5);
      expect(gateway.receivedLeaf.first, 7);
    },
  );
}

final class _TrustedGateway
    implements SecureCommunicationTrustedInvitationGateway {
  _TrustedGateway(this.response);

  final AuthenticatedInvitationMetadata response;
  int calls = 0;
  Uint8List receivedRoot = Uint8List(0);
  Uint8List receivedLeaf = Uint8List(0);

  @override
  AuthenticatedInvitationMetadata authenticateInvitationTrusted(
    PrivateInvitationHandle invitation, {
    required int currentSlot,
    required Uint8List trustedRootPublicKey,
    Uint8List? predecessorCertificate,
    required Uint8List expectedMlsLeafSignaturePublicKey,
  }) {
    calls += 1;
    receivedRoot = trustedRootPublicKey;
    receivedLeaf = expectedMlsLeafSignaturePublicKey;
    return response;
  }
}

AuthenticatedInvitationMetadata _readyMetadata({
  int root = 5,
  int leaf = 7,
  int? flags,
}) => AuthenticatedInvitationMetadata.forTesting(
  invitationId: _bytes(3, length: 16),
  keyPackageReference: _bytes(4),
  rootPublicKey: _bytes(root),
  certificateHash: _bytes(6),
  predecessorHash: Uint8List(32),
  mlsLeafSignaturePublicKey: _bytes(leaf),
  keyPackageHash: _bytes(8),
  certificateSerial: 1,
  suiteId: 0x0003,
  verificationFlags:
      flags ??
      SecureInvitationVerificationFlags.envelopeSignatureVerified |
          SecureInvitationVerificationFlags.certificateSignatureVerified |
          SecureInvitationVerificationFlags.validityWindowVerified |
          SecureInvitationVerificationFlags.certificateLineageComplete |
          SecureInvitationVerificationFlags.mlsLeafKeyBound |
          SecureInvitationVerificationFlags.trustAnchorVerified,
);

Uint8List _bytes(int value, {int length = 32}) =>
    Uint8List.fromList(List<int>.filled(length, value));
