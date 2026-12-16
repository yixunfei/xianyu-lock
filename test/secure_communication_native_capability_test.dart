import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_time_slot.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'host native asset exposes and exercises the secure communication ABI',
    () {
      const gateway = SecureCommunicationNativeGateway();
      final snapshot = gateway.capabilitySnapshot;
      expect(snapshot.probeSucceeded, isTrue);
      expect(snapshot.abiCompatible, isTrue);
      expect(snapshot.allCoreCapabilities, isTrue);

      final now = SecureTimeSlot.now();
      final identity = CreateIdentityUseCase(gateway)(
        notBeforeSlot: now - 30,
        notAfterSlot: now + 100,
      );
      try {
        expect(identity.exportCertificate(), isNotEmpty);
        expect(identity.exportRootPublicKey(), hasLength(32));
        final keyPackage = Uint8List.fromList(<int>[1, 2, 3]);
        final invitation = CreateInvitationUseCase(gateway)(
          identity: identity,
          keyPackageReference: Uint8List.fromList(
            sha256.convert(<int>[
              28,
              ...utf8.encode('MLS 1.0 KeyPackage Reference'),
              3,
              ...keyPackage,
            ]).bytes,
          ),
          keyPackage: keyPackage,
          createdSlot: now - 10,
          expiresSlot: now + 50,
          capabilities: 0,
        );
        try {
          expect(invitation.toString(), 'PrivateInvitationHandle(<opaque>)');
          final authenticate = AuthenticateInvitationUseCase(gateway);
          expect(
            () => authenticate(invitation, currentSlot: now - 8),
            throwsA(
              isA<SecureCommunicationNativeException>().having(
                (e) => e.code,
                'invalid clock slot',
                4,
              ),
            ),
          );
          final authenticated = authenticate(invitation, currentSlot: now);
          expect(authenticated.invitationId, hasLength(16));
          expect(authenticated.keyPackageReference, hasLength(32));
          expect(authenticated.rootPublicKey, hasLength(32));
          expect(authenticated.certificateHash, hasLength(32));
          expect(authenticated.certificateLineageComplete, isTrue);
          expect(authenticated.mlsLeafKeyBound, isFalse);
        } finally {
          invitation.dispose();
        }
      } finally {
        identity.dispose();
      }
    },
    timeout: const Timeout(Duration(seconds: 20)),
  );
}
