import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/pairing_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/message_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support.dart';

void main() {
  group('pairing admission', _pairingTests);
  group('bounded communication models', _boundsTests);
}

void _pairingTests() {
  _registerConsumedInvitationTest();
  _registerHostileLocalIdTest();
  _registerUint64PairingTest();
  _registerUnboundMetadataTest();
  _registerUnreadyActivationTest();
  _registerOversizedInvitationTest();
  _registerZeroReferenceTest();
}

void _registerConsumedInvitationTest() {
  test('inspection rejects an already consumed invitation', () {
    final repository = TestPairingRepository(consumed: true);
    final invitation = TestPrivateInvitation();
    final useCase = InspectPairingInvitationUseCase(
      verifier: AuthenticateInvitationUseCase(TestIdentityGateway()),
      repository: repository,
    );
    expect(
      () =>
          useCase(localId: 'candidate', invitation: invitation, currentSlot: 1),
      throwsStateError,
    );
    expect(repository.staged, isNull);
    expect(invitation.disposed, isTrue);
  });
}

void _registerHostileLocalIdTest() {
  test(
    'inspection rejects hostile local ids and still disposes invitation',
    () {
      final repository = TestPairingRepository(consumed: false);
      final invitation = TestPrivateInvitation();
      final useCase = InspectPairingInvitationUseCase(
        verifier: AuthenticateInvitationUseCase(TestIdentityGateway()),
        repository: repository,
      );
      expect(
        () => useCase(
          localId: 'candidate\u202ehidden',
          invitation: invitation,
          currentSlot: 1,
        ),
        throwsArgumentError,
      );
      expect(invitation.disposed, isTrue);
      expect(repository.staged, isNull);
    },
  );
}

void _registerUint64PairingTest() {
  test('identity and invitation time fields reject negative uint64 inputs', () {
    final gateway = TestIdentityGateway();
    expect(
      () => CreateIdentityUseCase(gateway)(notBeforeSlot: -1, notAfterSlot: 2),
      throwsArgumentError,
    );
    final identity = TestIdentity();
    final reference = Uint8List(
      SecureCommunicationLimits.keyPackageReferenceBytes,
    )..[0] = 1;
    expect(
      () => CreateInvitationUseCase(gateway)(
        identity: identity,
        keyPackageReference: reference,
        keyPackage: Uint8List.fromList(<int>[1]),
        createdSlot: 1,
        expiresSlot: 2,
        capabilities: -1,
      ),
      throwsArgumentError,
    );
    expect(
      () => AuthenticateInvitationUseCase(gateway)(
        TestPrivateInvitation(),
        currentSlot: -1,
      ),
      throwsArgumentError,
    );
    identity.dispose();
  });
}

void _registerUnboundMetadataTest() {
  test('signed metadata is not activation-ready before MLS leaf binding', () {
    final repository = TestPairingRepository(consumed: false);
    final candidate =
        InspectPairingInvitationUseCase(
          verifier: AuthenticateInvitationUseCase(TestIdentityGateway()),
          repository: repository,
        )(
          localId: 'candidate',
          invitation: TestPrivateInvitation(),
          currentSlot: 1,
        );
    expect(candidate.authenticatedMetadata.certificateLineageComplete, isTrue);
    expect(candidate.authenticatedMetadata.mlsLeafKeyBound, isFalse);
    expect(candidate.readyForActivation, isFalse);
    candidate.dispose();
  });
}

void _registerUnreadyActivationTest() {
  test(
    'activation rejects an unready candidate and disposes its invitation',
    () {
      final repository = TestPairingRepository(consumed: false);
      final invitation = TestPrivateInvitation();
      final candidate = InspectPairingInvitationUseCase(
        verifier: AuthenticateInvitationUseCase(TestIdentityGateway()),
        repository: repository,
      )(localId: 'candidate', invitation: invitation, currentSlot: 1);

      expect(
        () => ActivatePairingUseCase(repository)(candidate),
        throwsStateError,
      );
      expect(repository.consumeCalls, 0);
      expect(candidate.isActive, isFalse);
      expect(invitation.disposed, isTrue);
    },
  );
}

void _registerOversizedInvitationTest() {
  test('invitation creation rejects oversized inputs before native code', () {
    final gateway = TestIdentityGateway();
    final useCase = CreateInvitationUseCase(gateway);
    final reference = Uint8List(
      SecureCommunicationLimits.keyPackageReferenceBytes,
    )..[0] = 1;
    expect(
      () => useCase(
        identity: TestIdentity(),
        keyPackageReference: reference,
        keyPackage: Uint8List(SecureCommunicationLimits.maxKeyPackageBytes + 1),
        createdSlot: 1,
        expiresSlot: 2,
        capabilities: 0,
      ),
      throwsArgumentError,
    );
    expect(gateway.createInvitationCalls, 0);
  });
}

void _registerZeroReferenceTest() {
  test(
    'invitation creation rejects an all-zero key package reference early',
    () {
      final gateway = TestIdentityGateway();
      final identity = TestIdentity();
      expect(
        () => CreateInvitationUseCase(gateway)(
          identity: identity,
          keyPackageReference: Uint8List(
            SecureCommunicationLimits.keyPackageReferenceBytes,
          ),
          keyPackage: Uint8List.fromList(<int>[1]),
          createdSlot: 1,
          expiresSlot: 2,
          capabilities: 0,
        ),
        throwsArgumentError,
      );
      expect(gateway.createInvitationCalls, 0);
      identity.dispose();
    },
  );
}

void _boundsTests() {
  test('bounded byte models reject oversized or empty inputs', () {
    expect(
      () => OpaqueDeliveryCapsule(
        Uint8List(SecureCommunicationLimits.maxCapsuleBytes + 1),
      ),
      throwsArgumentError,
    );
    expect(
      () => SecureMessageDraft.balancedOpaque(
        conversationId: ConversationId('bounded'),
        kind: SecureMessageKind.control,
        payload: Uint8List(SecureCommunicationLimits.maxApplicationBytes + 1),
      ),
      throwsArgumentError,
    );
  });

  test('invalid native plaintext handles are disposed during admission', () {
    final source = TestNativePlaintextSource(0);
    expect(
      () => SecureMessageDraft.native(
        conversationId: ConversationId('bounded'),
        kind: SecureMessageKind.text,
        source: source,
      ),
      throwsArgumentError,
    );
    expect(source.disposed, isTrue);
  });
}
