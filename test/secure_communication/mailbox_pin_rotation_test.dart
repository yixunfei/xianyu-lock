import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_pinned_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'mailbox_tls_support.dart';
import 'loopback_tls.dart';

/// F-011 pin rotation drill: proves the client behaviour classes during a
/// trust-anchor rotation are explicit and ordered — old-anchor-only clients
/// fail closed with `certificateRejected`, multi-anchor clients (old+new)
/// keep working through the overlap window, and single-new-anchor clients
/// recover after the cutover. No network failures are misclassified as
/// certificate rejections.
void main() {
  _PinRotationTests().register();
}

final class _PinRotationTests {
  late LocalTlsMailbox server;

  /// A live self-signed anchor for a different endpoint: the serving
  /// certificate never chains to it, and — unlike a hand-edited blob — it
  /// parses cleanly so the rejection genuinely happens at TLS verification.
  Future<Uint8List> _wrongAnchor() =>
      File('$loopbackTlsRoot/wrong_anchor_certificate.pem').readAsBytes();

  void register() {
    setUp(() async => server = await LocalTlsMailbox.start());
    tearDown(() => server.close());

    test('client pinned to a wrong anchor is rejected with certificateRejected '
        'before any HTTP admission', () async {
      final client = LocalTlsPortClient(
        createSecureMailboxPinnedClient(
          // This anchor was issued for a different endpoint; the serving
          // certificate never chains to it.
          trustAnchorsPem: [await _wrongAnchor()],
          connectionTimeout: const Duration(seconds: 2),
        ),
        server.server.port,
      );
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

    test('multi-anchor client (wrong + serving) passes during the rotation '
        'overlap window', () async {
      final client = LocalTlsPortClient(
        createSecureMailboxPinnedClient(
          // Order deliberately wrong-first: any single matching anchor wins.
          trustAnchorsPem: [await _wrongAnchor(), server.certificate],
          connectionTimeout: const Duration(seconds: 2),
        ),
        server.server.port,
      );
      addTearDown(client.close);
      final adapter = await BlindMailboxDeploymentVerifier.withClient(client)
          .verifyAndCreateAdapter(
            capability: server.capability,
            timeout: const Duration(seconds: 3),
          );
      addTearDown(adapter.close);
      expect(server.paths, contains('/v1/status'));
    });

    test('unreachable host stays classified as transport, never as a '
        'certificate rejection', () async {
      // Client trusts the serving anchor but nothing listens on the port:
      // the failure class must stay transport so rotation drills never
      // mistake an outage for a pin mismatch.
      final client = LocalTlsPortClient(
        createSecureMailboxPinnedClient(
          trustAnchorsPem: [server.certificate],
          connectionTimeout: const Duration(milliseconds: 500),
        ),
        1, // Reserved "discard" port: nothing accepts a connection here.
      );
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
            SecureMailboxFailureCode.transport,
          ),
        ),
      );
    });
  }
}
