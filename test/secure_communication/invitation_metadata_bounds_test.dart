import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('native invitation metadata rejects zero security material', () {
    final invalid = <AuthenticatedInvitationMetadata Function()>[
      () => _metadata(invitationId: Uint8List(16)),
      () => _metadata(keyPackageReference: Uint8List(32)),
      () => _metadata(rootPublicKey: Uint8List(32)),
      () => _metadata(certificateHash: Uint8List(32)),
      () => _metadata(mlsLeafSignaturePublicKey: Uint8List(32)),
      () => _metadata(keyPackageHash: Uint8List(32)),
    ];

    for (final constructor in invalid) {
      expect(constructor, throwsArgumentError);
    }
  });

  test('certificate serial and predecessor sentinel must agree', () {
    expect(
      () => _metadata(
        predecessorHash: Uint8List.fromList(List<int>.filled(32, 9)),
      ),
      throwsArgumentError,
    );
    expect(() => _metadata(certificateSerial: 2), throwsArgumentError);
    expect(
      _metadata(
        certificateSerial: 2,
        predecessorHash: Uint8List.fromList(List<int>.filled(32, 9)),
      ).certificateSerial,
      2,
    );
  });
}

AuthenticatedInvitationMetadata _metadata({
  Uint8List? invitationId,
  Uint8List? keyPackageReference,
  Uint8List? rootPublicKey,
  Uint8List? certificateHash,
  Uint8List? predecessorHash,
  Uint8List? mlsLeafSignaturePublicKey,
  Uint8List? keyPackageHash,
  int certificateSerial = 1,
}) => AuthenticatedInvitationMetadata.fromNative(
  invitationId: invitationId ?? _filled(16, 1),
  keyPackageReference: keyPackageReference ?? _filled(32, 2),
  rootPublicKey: rootPublicKey ?? _filled(32, 3),
  certificateHash: certificateHash ?? _filled(32, 4),
  predecessorHash: predecessorHash ?? Uint8List(32),
  mlsLeafSignaturePublicKey: mlsLeafSignaturePublicKey ?? _filled(32, 5),
  keyPackageHash: keyPackageHash ?? _filled(32, 6),
  certificateSerial: certificateSerial,
  suiteId: 0x0003,
  verificationFlags:
      SecureInvitationVerificationFlags.envelopeSignatureVerified |
      SecureInvitationVerificationFlags.certificateSignatureVerified |
      SecureInvitationVerificationFlags.validityWindowVerified,
);

Uint8List _filled(int length, int value) =>
    Uint8List.fromList(List<int>.filled(length, value));
