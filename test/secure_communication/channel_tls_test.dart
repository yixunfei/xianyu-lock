import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_mailbox_settings.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'channel_session_support.dart';
import 'mailbox_tls_support.dart';
import 'inbox_support.dart';

void main() {
  test(
    'page channel session completes a real pinned TLS envelope round trip',
    () async {
      final artifact = channelArtifact();
      final fixture = await LocalTlsMailbox.start(
        objectBytes: artifact.encode().length,
      );
      addTearDown(fixture.close);
      final client = fixture.client();
      addTearDown(client.close);
      var received = 0;
      final session = SecureCommunicationChannelSession.withMailboxVerifier(
        inboxStore: inboxStore(),
        revalidate: () async {},
        isCurrent: () => true,
        receive: (result) async {
          expect(result.encode(), orderedEquals(artifact.encode()));
          received++;
        },
        inboxCommands: InboxCommandsFixture(
          onReceive: (result) async {
            expect(result.encode(), orderedEquals(artifact.encode()));
            received++;
          },
        ),
        mailboxVerifier: (_) =>
            BlindMailboxDeploymentVerifier.withClient(client),
      );
      addTearDown(session.dispose);
      await session.configureMailbox(
        SecureCommunicationMailboxSettings(
          capability: fixture.capability,
          certificatePem: fixture.certificate,
        ),
      );
      await session.send(
        artifact: artifact,
        selection: channelMailboxSelection,
      );
      await session.receiveMailbox();
      expect(received, 1);
      expect(fixture.stored, orderedEquals(artifact.encode()));
      expect(fixture.paths, [
        '/v1/status',
        fixture.capability.objectUri().path,
        fixture.capability.objectUri().path,
      ]);
    },
    timeout: const Timeout(Duration(seconds: 15)),
  );
}
