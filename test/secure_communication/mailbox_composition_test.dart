import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_composition.dart';

void main() {
  test(
    'verified mailbox composition rejects malformed trust anchors early',
    () async {
      final capability = BlindMailboxCapability(
        endpoint: Uri.parse('https://mail.example/v1/objects'),
        routeTag: Uint8List.fromList(List<int>.filled(16, 1)),
        bucketBytes: 1024,
      );

      await expectLater(
        SecureCommunicationTransportComposition.createWithVerifiedMailbox(
          capability: capability,
          trustAnchorsPem: <Uint8List>[
            Uint8List.fromList(<int>[1, 2, 3]),
          ],
        ),
        throwsArgumentError,
      );
    },
  );
}
