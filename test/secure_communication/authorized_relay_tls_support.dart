import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/relay_authorization.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/authorized_relay_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ciphertext_relay.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_pinned_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'mailbox_tls_support.dart';
import 'loopback_tls.dart';

final class LocalAuthorizedRelay {
  LocalAuthorizedRelay._(this.process, this.port, this.sender, this.recipient);
  final Process process;
  final int port;
  final Map<String, dynamic> sender;
  final Map<String, dynamic> recipient;
  final _clients = <AuthorizedRelayClient>[];
  bool _closed = false;

  static Future<LocalAuthorizedRelay> start() async {
    final process = await Process.start('python', [
      '-u',
      'test/secure_communication/fixtures/authorized_relay_service.py',
    ]);
    // Drain diagnostics without printing authorization material to test logs.
    process.stderr.drain<void>();
    try {
      final line = await process.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first
          .timeout(const Duration(seconds: 8));
      final value = jsonDecode(line) as Map<String, dynamic>;
      return LocalAuthorizedRelay._(
        process,
        value['port'] as int,
        value['sender'] as Map<String, dynamic>,
        value['recipient'] as Map<String, dynamic>,
      );
    } on Object {
      process.kill();
      await process.exitCode.timeout(const Duration(seconds: 3));
      rethrow;
    }
  }

  Future<SecureCiphertextRelayAdapter> connect(
    Map<String, dynamic> grant,
  ) async {
    final authorization = RelayAuthorization.decode(jsonEncode(grant));
    final capability = BlindMailboxCapability(
      endpoint: Uri.parse('https://localhost/relay/v1/objects'),
      routeTag: authorization.routeTag,
      bucketBytes: authorization.objectBytes,
    );
    final certificate = await File('$loopbackTlsRoot/localhost_certificate.pem')
        .readAsBytes();
    final client = AuthorizedRelayClient(
      LocalTlsPortClient(
        createSecureMailboxPinnedClient(
          trustAnchorsPem: [certificate],
          connectionTimeout: const Duration(seconds: 2),
        ),
        port,
      ),
      authorization: authorization,
      capability: capability,
      isCurrent: () => !_closed,
    );
    final verifier = BlindMailboxDeploymentVerifier.withClient(client);
    _clients.add(client);
    try {
      final mailbox = await verifier.verifyAndCreateAdapter(
        capability: capability,
      );
      return SecureCiphertextRelayAdapter.authorized(
        mailbox,
        authorization,
        () => !_closed,
      );
    } on Object {
      client.close();
      rethrow;
    } finally {
      verifier.close();
    }
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    for (final client in _clients) {
      client.close();
    }
    _clients.clear();
    await process.stdin.close();
    try {
      await process.exitCode.timeout(const Duration(seconds: 4));
    } on Object {
      process.kill();
      await process.exitCode.timeout(const Duration(seconds: 3));
      rethrow;
    }
  }
}
