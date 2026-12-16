import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/public_carrier_reference.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_relay_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'mailbox_lifecycle_support.dart';

void main() {
  _opaqueUploadTests();
  _refreshTests();
  _cancelRefresh();
  _closeBeforeRefresh();
  _profileAndParsingTests();
}

void _opaqueUploadTests() {
  test('mailbox slow upload exceeds idle and preserves exact bytes', () async {
    final adapter = await admittedMailbox(
      LifecycleMailboxClient((request) async {
        final bytes = await request.finalize().toBytes();
        expect(bytes, mailboxCapsule.bytes);
        await Future<void>.delayed(const Duration(milliseconds: 120));
        return mailboxResponse(201);
      }),
    );
    addTearDown(adapter.close);
    final receipt = await dispatchMailbox(
      adapter,
      idle: const Duration(milliseconds: 20),
    );
    expect(receipt.accepted, isTrue);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('relay slow upload exceeds idle and preserves exact bytes', () async {
    final client = LifecycleMailboxClient((request) async {
      expect(await request.finalize().toBytes(), mailboxCapsule.bytes);
      await Future<void>.delayed(const Duration(milliseconds: 120));
      return mailboxResponse(204);
    });
    final adapter = SecureRelayHttpAdapter.verified(
      capability: SecureRelayCapability(
        endpoint: Uri.parse('https://relay.example/v1'),
        routeTag: Uint8List.fromList(List.filled(16, 1)),
        bucketBytes: 4,
      ),
      client: client,
    );
    addTearDown(adapter.close);
    final receipt = await adapter.sendExact(
      capsule: mailboxCapsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.relay,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(milliseconds: 20),
    );
    expect(receipt.accepted, isTrue);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('PUT response body still enforces idle after a slow upload', () async {
    var cancelled = false;
    final body = StreamController<List<int>>(onCancel: () => cancelled = true);
    final adapter = await admittedMailbox(
      LifecycleMailboxClient((_) async {
        await Future<void>.delayed(const Duration(milliseconds: 100));
        return http.StreamedResponse(body.stream, 201);
      }),
    );
    addTearDown(adapter.close);
    await expectLater(
      dispatchMailbox(adapter, idle: const Duration(milliseconds: 20)),
      throwsA(
        isA<SecureMailboxException>().having(
          (e) => e.code,
          'code',
          SecureMailboxFailureCode.timeout,
        ),
      ),
    );
    expect(cancelled, isTrue);
    await body.close();
  }, timeout: const Timeout(Duration(seconds: 5)));
}

void _refreshTests() {
  test(
    'expired mailbox refresh shares a handshake and retries failed admission',
    () async {
      final client = _RefreshClient();
      final adapter = await BlindMailboxDeploymentVerifier.withClient(client)
          .verifyAndCreateAdapter(
            capability: mailboxCapability,
            evidenceLifetime: const Duration(milliseconds: 50),
          );
      addTearDown(adapter.close);
      await Future<void>.delayed(const Duration(milliseconds: 80));
      client.reject = true;
      await expectLater(
        adapter.refreshAdmission(),
        throwsA(isA<SecureMailboxException>()),
      );
      expect(client.puts, 0);
      client.reject = false;
      client.gate = Completer<void>();
      final first = adapter.refreshAdmission();
      final second = adapter.refreshAdmission();
      expect(identical(first, second), isTrue);
      client.gate!.complete();
      await Future.wait([first, second]);
      expect(client.handshakes, 3);
      expect((await dispatchMailbox(adapter)).accepted, isTrue);
      expect(client.puts, 1);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );

  test(
    'close during refresh cannot restore evidence or admit a send',
    () async {
      final client = _RefreshClient();
      final adapter = await BlindMailboxDeploymentVerifier.withClient(client)
          .verifyAndCreateAdapter(
            capability: mailboxCapability,
            evidenceLifetime: const Duration(milliseconds: 20),
          );
      await Future<void>.delayed(const Duration(milliseconds: 50));
      client.gate = Completer<void>();
      final refresh = expectLater(
        adapter.refreshAdmission(),
        throwsA(isA<SecureMailboxException>()),
      );
      await Future<void>.delayed(Duration.zero);
      final close = adapter.close();
      client.gate!.complete();
      await close;
      await refresh;
      expect((await adapter.capability()).usable, isFalse);
      expect(client.puts, 0);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

void _profileAndParsingTests() {
  test('malformed carrier fingerprints always reject as FormatException', () {
    for (final value in [null, 1, true, [], {}, 'bad']) {
      expect(
        () => SecurePublicCarrierReference.fromJson({
          'uri': 'https://example.test/carrier',
          'fingerprint': value,
          'verified': true,
        }),
        throwsFormatException,
      );
    }
  });
}

final class _RefreshClient extends http.BaseClient {
  int handshakes = 0, puts = 0;
  bool reject = false;
  Completer<void>? gate;
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (request.url.path == '/v1/status') {
      handshakes++;
      await gate?.future;
      return http.StreamedResponse(
        const Stream.empty(),
        reject ? 503 : 204,
        headers: {
          'x-cvt-mailbox-protocol': '1',
          'x-cvt-mailbox-max-object-bytes': '4',
          'cache-control': 'no-store',
        },
      );
    }
    puts++;
    return mailboxResponse(201);
  }
}

void _cancelRefresh() {
  test(
    'cancelling reserved send during refresh never revives its PUT',
    () async {
      final client = _RefreshClient();
      final adapter = await BlindMailboxDeploymentVerifier.withClient(client)
          .verifyAndCreateAdapter(
            capability: mailboxCapability,
            evidenceLifetime: const Duration(milliseconds: 20),
          );
      addTearDown(adapter.close);
      final id = adapter.operationIdFor(mailboxCapsule);
      await Future<void>.delayed(const Duration(milliseconds: 50));
      client.gate = Completer<void>();
      final pending = expectLater(
        dispatchMailbox(adapter),
        throwsA(
          anyOf(
            isA<SecureMailboxException>(),
            isA<SecureTransportCancelledException>(),
          ),
        ),
      );
      await Future<void>.delayed(Duration.zero);
      final cancel = adapter.cancel(id);
      client.gate!.complete();
      await cancel;
      await pending;
      expect(client.puts, 0);
      client.gate = null;
      expect((await dispatchMailbox(adapter)).accepted, isTrue);
      expect(client.puts, 1);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

void _closeBeforeRefresh() {
  test(
    'close before scheduled refresh starts prevents additional network I/O',
    () async {
      final client = _RefreshClient();
      final adapter = await BlindMailboxDeploymentVerifier.withClient(client)
          .verifyAndCreateAdapter(
            capability: mailboxCapability,
            evidenceLifetime: const Duration(milliseconds: 20),
          );
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final refresh = expectLater(
        adapter.refreshAdmission(),
        throwsA(isA<SecureMailboxException>()),
      );
      await adapter.close();
      await refresh;
      expect(client.handshakes, 1);
      expect(client.puts, 0);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}
