import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_exchange.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_pinned_client.dart';
import 'online_bridge.dart';

/// Uses the shipped pinned HTTP/exchange implementation for actual MLS bytes.
/// Mailbox slot allocation is the deployment's explicit local administration.
/// This does not exercise the mailbox chooser or its default-port-only parser.
final class OnlineFlowMailbox {
  OnlineFlowMailbox(this.bridge, this.service);
  final OnlineBridge bridge;
  final OnlineCardService service;

  Future<void> transfer(int role, String stage) async {
    final file = bridge.file('$role-$stage');
    final bytes = await file.readAsBytes();
    final process = await Process.start('docker', [
      'compose',
      '--project-directory',
      Platform.environment['CVT_DEPLOY_ROOT']!,
      'exec',
      '-T',
      'ciphertext',
      'python',
      '-c',
      'from pathlib import Path; from store import CiphertextStore; '
          'print(CiphertextStore(Path("/data/ciphertext.sqlite3")).provision(${bytes.length}, 600))',
    ]);
    final output = process.stdout.transform(utf8.decoder).join();
    final errors = process.stderr.drain<void>();
    try {
      require(
        await process.exitCode.timeout(const Duration(seconds: 10)) == 0,
        'Mailbox allocation failed',
      );
    } on TimeoutException {
      process.kill();
      rethrow;
    }
    final route = (await output).trim();
    await errors;
    require(
      RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(route),
      'Invalid allocated mailbox route',
    );
    final uri = service.endpoint.replace(path: '/mailbox/v1/objects/$route');
    final client = createSecureMailboxPinnedClient(
      trustAnchorsPem: [service.certificatePem],
      connectionTimeout: const Duration(seconds: 5),
    );
    Future<Uint8List> request(
      String method,
      int expected, {
      Uint8List? body,
    }) async {
      final response = await SecureMailboxExchange().run(
        client: client,
        method: method,
        uri: uri,
        body: body,
        timeout: const Duration(seconds: 10),
        idleTimeout: const Duration(seconds: 5),
        headers: {
          'accept-encoding': 'identity',
          'cache-control': 'no-store',
          if (body != null) 'content-type': 'application/octet-stream',
          if (body != null) 'if-none-match': '*',
        },
        maximumBytes: 768 * 1024,
        exactBytes: (_) => expected == 200 ? bytes.length : 0,
        validate: (response) => require(
          response.statusCode == expected,
          'Mailbox $method failed: ${response.statusCode}',
        ),
      );
      return response.body;
    }

    var uploaded = false;
    try {
      await request('PUT', 201, body: bytes);
      uploaded = true;
      await file.delete();
      final received = await request('GET', 200);
      require(
        base64Url.encode(received) == base64Url.encode(bytes),
        'TLS mailbox ciphertext mismatch',
      );
      await file.writeAsBytes(received, flush: true);
      await request('DELETE', 204);
      uploaded = false;
      await request('GET', 410);
    } finally {
      if (uploaded) {
        try {
          await request('DELETE', 204);
        } on Object {
          /* Original failure retained. */
        }
      }
      client.close();
    }
    stdout.writeln('pinned TLS mailbox role=$role artifact=$stage passed');
  }
}
