import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:flutter_test/flutter_test.dart';

import 'authorized_relay_support.dart';
import 'authorized_relay_tls_support.dart';

void main() {
  test(
    'Dart pinned TLS interoperates with Python scoped grants and revocation',
    () async {
      final service = await LocalAuthorizedRelay.start();
      addTearDown(service.close);
      final sender = await service.connect(service.sender);
      addTearDown(sender.close);
      final recipient = await service.connect(service.recipient);
      addTearDown(recipient.close);
      expect((await sender.capability()).usable, isTrue);
      expect((await recipient.capability()).usable, isFalse);
      expect(
        await recipient.receive(timeout: const Duration(seconds: 3)),
        isNull,
      );
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4]));
      final receipt = await sender.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 3),
        idleTimeout: const Duration(seconds: 2),
      );
      expect(receipt.accepted, isTrue);
      expect(receipt.capsuleDigest, capsule.sha256Digest);
      await sender.close();
      expect(
        (await recipient.receive(timeout: const Duration(seconds: 3)))!.bytes,
        capsule.bytes,
      );
      await recipient.revokeAuthorization();
      await expectLater(
        service.connect(service.sender),
        throwsA(isA<SecureMailboxException>()),
      );
    },
  );

  test(
    'Python rejects an invalid binding during authenticated HEAD admission',
    () async {
      final service = await LocalAuthorizedRelay.start();
      addTearDown(service.close);
      await expectLater(
        service.connect({
          ...service.sender,
          'bindingDigest': relayEncoding(32, 8),
        }),
        throwsA(isA<SecureMailboxException>()),
      );
      final sender = await service.connect(service.sender);
      addTearDown(sender.close);
      expect((await sender.capability()).usable, isTrue);
    },
  );

  test(
    'cancelling a direct send revokes the server grant for late peers',
    () async {
      final service = await LocalAuthorizedRelay.start();
      addTearDown(service.close);
      final sender = await service.connect(service.sender);
      addTearDown(sender.close);
      final receipt = await sender.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4])),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 3),
        idleTimeout: const Duration(seconds: 2),
      );
      await sender.cancel(receipt.operationId);
      await expectLater(
        service.connect(service.recipient),
        throwsA(isA<SecureMailboxException>()),
      );
    },
  );
}
