import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/pending_pairing_setup.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List _id(int value) => Uint8List.fromList(List.filled(16, value));

void main() {
  test(
    'public card recovery is recipient-only and bound to its local entry',
    () {
      expect(
        () => SecureCommunicationPendingPairingSetup(
          revision: 1,
          generation: _id(1),
          role: 1,
          publicCardRecipient: true,
        ),
        throwsFormatException,
      );
      expect(
        () => SecureCommunicationPendingPairingSetup(
          revision: 1,
          generation: _id(1),
          role: 2,
          publicCardRecipient: true,
          localInvitation: _id(2),
        ),
        throwsFormatException,
      );
      final pending = SecureCommunicationPendingPairingSetup(
        revision: 1,
        generation: _id(1),
        role: 2,
        publicCardRecipient: true,
        localInvitation: _id(1),
      );
      expect(pending.publicCardRecipient, isTrue);
      expect(pending.localInvitation, pending.generation);
    },
  );
}
