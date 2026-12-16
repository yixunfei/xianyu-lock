import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_pinned_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'loopback_tls.dart';

void main() {
  test(
    'product pinned TLS client interoperates with the self-hosted service',
    () async {
      final fixture = await _Fixture.start();
      addTearDown(fixture.close);
      final verifier = BlindMailboxDeploymentVerifier.withClient(
        fixture.client,
      );
      addTearDown(verifier.close);
      final adapter = await verifier.verifyAndCreateAdapter(
        capability: fixture.capability,
      );
      addTearDown(adapter.close);
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([8, 7, 6, 5]));
      await adapter.putExact(
        mailboxCapability: fixture.capability,
        capsule: capsule,
        timeout: const Duration(seconds: 3),
      );
      for (var read = 0; read < 2; read++) {
        final received = await adapter.take(
          mailboxCapability: fixture.capability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 3),
        );
        expect(received!.bytes, capsule.bytes);
      }
      await expectLater(
        adapter.putExact(
          mailboxCapability: fixture.capability,
          capsule: capsule,
          timeout: const Duration(seconds: 3),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (v) => v.statusCode,
            'status',
            412,
          ),
        ),
      );
      await adapter.deleteBestEffort(timeout: const Duration(seconds: 3));
      await expectLater(
        adapter.take(
          mailboxCapability: fixture.capability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 3),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (v) => v.statusCode,
            'status',
            410,
          ),
        ),
      );
    },
  );
}

final class _Fixture {
  _Fixture(this.process, this.capability, this.client, this.errors);
  final Process process;
  final BlindMailboxCapability capability;
  final http.Client client;
  final Future<void> errors;

  static Future<_Fixture> start() async {
    final process = await Process.start(
      Platform.environment['CVT_TEST_PYTHON'] ?? 'python',
      ['services/secure_ciphertext_service/tests/flutter_fixture.py'],
    );
    final errors = process.stderr.drain<void>();
    try {
      final configuration = jsonDecode(
        await process.stdout
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first
            .timeout(const Duration(seconds: 8)),
      ) as Map;
      final certificate = await File(
        '$loopbackTlsRoot/localhost_certificate.pem',
      ).readAsBytes();
      final client = _PortClient(
        createSecureMailboxPinnedClient(
          trustAnchorsPem: [certificate],
          connectionTimeout: const Duration(seconds: 3),
        ),
        configuration['port'] as int,
      );
      return _Fixture(
        process,
        BlindMailboxCapability(
          endpoint: Uri.parse('https://localhost/v1/objects'),
          routeTag: base64Url.decode(
            base64Url.normalize(configuration['route'] as String),
          ),
          bucketBytes: 4,
        ),
        client,
        errors,
      );
    } on Object {
      process.kill();
      await process.exitCode.timeout(const Duration(seconds: 5));
      rethrow;
    }
  }

  Future<void> close() async {
    client.close();
    await process.stdin.close();
    final code = await process.exitCode.timeout(
      const Duration(seconds: 5),
      onTimeout: () {
        process.kill();
        return -1;
      },
    );
    await errors;
    expect(code, 0, reason: 'The isolated TLS fixture must stop cleanly.');
  }
}

/// Only redirects the fixture port, retaining the actual product TLS policy,
/// abort ownership and every protocol header. Production forbids custom ports.
final class _PortClient extends http.BaseClient {
  _PortClient(this.inner, this.port);
  final http.Client inner;
  final int port;
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final forwarded =
        http.AbortableRequest(
            request.method,
            request.url.replace(port: port),
            abortTrigger: (request as http.Abortable).abortTrigger,
          )
          ..headers.addAll(request.headers)
          ..followRedirects = request.followRedirects
          ..maxRedirects = request.maxRedirects
          ..persistentConnection = request.persistentConnection
          ..bodyBytes = await request.finalize().toBytes();
    return inner.send(forwarded);
  }

  @override
  void close() => inner.close();
}
