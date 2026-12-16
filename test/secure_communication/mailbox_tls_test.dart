import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'mailbox_lifecycle_support.dart';
import 'mailbox_tls_support.dart';

void main() {
  _MailboxTlsTests().register();
}

final class _MailboxTlsTests {
  late LocalTlsMailbox server;
  void register() {
    setUp(() async => server = await LocalTlsMailbox.start());
    tearDown(() => server.close());
    _registerTransferTests();
    _registerAdmissionTests();
  }

  Future<BlindMailboxHttpAdapter> connect() async {
    final client = server.client();
    addTearDown(client.close);
    final adapter = await BlindMailboxDeploymentVerifier.withClient(client)
        .verifyAndCreateAdapter(
          capability: server.capability,
          timeout: const Duration(seconds: 3),
        );
    addTearDown(adapter.close);
    return adapter;
  }

  void _registerTransferTests() {
    test(
      'pinned TLS mailbox handshake, exact PUT/GET, conflict and DELETE',
      () async {
        final adapter = await connect();
        final first = await dispatchMailbox(adapter);
        expect(first.accepted, isTrue);
        expect(server.stored, mailboxCapsule.bytes);
        final received = await adapter.take(
          mailboxCapability: server.capability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 2),
        );
        expect(received!.bytes, mailboxCapsule.bytes);
        await expectLater(
          dispatchMailbox(adapter),
          throwsA(
            isA<SecureMailboxException>().having(
              (e) => e.statusCode,
              'status',
              412,
            ),
          ),
        );
        await adapter.deleteBestEffort(timeout: const Duration(seconds: 2));
        expect(
          await adapter.take(
            mailboxCapability: server.capability,
            maximumBytes: 4,
            timeout: const Duration(seconds: 2),
          ),
          isNull,
        );
        final retry = await dispatchMailbox(adapter);
        expect(retry.operationId, isNot(first.operationId));
        expect(
          server.paths.every(
            (value) =>
                value == '/v1/status' ||
                value == server.capability.objectUri().path,
          ),
          isTrue,
        );
      },
    );

    for (final mode in [
      LocalMailboxMode.holdHeaders,
      LocalMailboxMode.holdBody,
    ]) {
      test(
        'real TLS cancellation releases $mode and leaves the client reusable',
        () async {
          final adapter = await connect();
          server.mode = mode;
          final id = adapter.operationIdFor(mailboxCapsule);
          final pending = dispatchMailbox(adapter);
          final result = expectLater(
            pending,
            throwsA(isA<SecureTransportCancelledException>()),
          );
          await server.waiting.future.timeout(const Duration(seconds: 2));
          await adapter.cancel(id).timeout(const Duration(seconds: 1));
          await result;
          server.mode = LocalMailboxMode.normal;
          expect((await dispatchMailbox(adapter)).accepted, isTrue);
        },
      );
    }
  }

  void _registerAdmissionTests() {
    test('untrusted TLS certificate fails before HTTP admission', () async {
      final client = server.client(trustServer: false);
      addTearDown(client.close);
      final verifier = BlindMailboxDeploymentVerifier.withClient(client);
      addTearDown(verifier.close);
      await expectLater(
        verifier.verifyAndCreateAdapter(
          capability: server.capability,
          timeout: const Duration(seconds: 3),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (e) => e.code,
            'code',
            SecureMailboxFailureCode.certificateRejected,
          ),
        ),
      );
      expect(server.paths, isEmpty);
    });

    test('pinned TLS requests never follow redirects', () async {
      final adapter = await connect();
      server.mode = LocalMailboxMode.redirect;
      await expectLater(
        dispatchMailbox(adapter),
        throwsA(
          isA<SecureMailboxException>().having(
            (e) => e.statusCode,
            'status',
            307,
          ),
        ),
      );
      expect(server.paths, isNot(contains('/redirect-target')));
    });
  }
}
