import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ciphertext_relay.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';

import 'channel_session_support.dart';

void main() {
  test('relay cannot elevate an unverified deployment', () async {
    final adapter = SecureCiphertextRelayAdapter.fromVerifiedMailbox(
      BlindMailboxHttpAdapter(capability: channelSettings().capability),
    );
    addTearDown(adapter.close);
    expect((await adapter.capability()).usable, isFalse);
    await expectLater(
      adapter.receive(timeout: const Duration(seconds: 1)),
      throwsA(isA<SecureMailboxException>()),
    );
  });

  test('relay receipt and progress retain operation and exact bytes', () async {
    final client = ChannelMailboxClient();
    final settings = channelSettings();
    final verifier = BlindMailboxDeploymentVerifier.withClient(client);
    addTearDown(verifier.close);
    final adapter = SecureCiphertextRelayAdapter.fromVerifiedMailbox(
      await verifier.verifyAndCreateAdapter(capability: settings.capability),
    );
    addTearDown(adapter.close);
    final capsule = OpaqueDeliveryCapsule(channelArtifact().encode());
    final id = adapter.operationIdFor(capsule);
    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.relay,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
    );
    expect(receipt.operationId, id);
    expect(receipt.transport, SecureTransportKind.relay);
    expect(receipt.capsuleDigest, capsule.sha256Digest);
    expect(client.stored, capsule.bytes);
    expect(
      (await adapter.receive(timeout: const Duration(seconds: 2)))!.bytes,
      capsule.bytes,
    );
    expect(client.deletes, 0);
  });

  test(
    'relay reception passes through persistent inbox and protocol verification',
    () async {
      final client = ChannelMailboxClient()
        ..stored = channelArtifact().encode();
      var received = 0;
      final session = channelSession(
        client: client,
        receive: (_) async => received++,
      );
      addTearDown(session.dispose);
      await session.configureCiphertextRelay(channelSettings());
      await session.receiveCiphertextRelay();
      expect(received, 1);
      expect(client.gets, 1);
      expect(client.deletes, 0);
      expect(session.pending, isFalse);
      await session.suspend();
      expect(session.relay, isNull);
    },
  );

  test('late relay handshake cannot install after page revocation', () async {
    final hold = Completer<void>();
    final client = ChannelMailboxClient()..holdStatus = hold;
    var current = true;
    final session = channelSession(client: client, isCurrent: () => current);
    addTearDown(session.dispose);
    final operation = session.configureCiphertextRelay(channelSettings());
    final failure = expectLater(operation, throwsA(isA<Exception>()));
    await Future<void>.delayed(Duration.zero);
    current = false;
    hold.complete();
    await failure;
    expect(session.relay, isNull);
    expect(session.requiresReopen, isTrue);
  });
}
