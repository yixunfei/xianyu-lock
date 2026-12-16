import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_card_invitation_reception.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_card_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_return_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';

OnlineCardService _service() => OnlineCardService(
  endpoint: 'https://example.test/public-card/v1',
  certificate:
      '-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n',
);
Uint8List _route() => Uint8List.fromList(List.filled(16, 1));
String _token() => base64Url.encode(List.filled(32, 2)).replaceAll('=', '');

void main() {
  _resumeClassificationTests();
  test('anonymous upload has no receiver credential and preserves exact bytes', () async {
    final bytes = Uint8List.fromList([1, 2, 3]);
    final client = OnlineCardClient.withClient(
      _service(),
      MockClient((request) async {
        expect(
          request.url.path,
          '/public-card/v1/entries/6000/${base64Url.encode(_route()).replaceAll('=', '')}',
        );
        expect(request.headers['authorization'], isNull);
        expect(request.headers['if-none-match'], '*');
        expect(request.followRedirects, isFalse);
        expect(request.bodyBytes, bytes);
        return http.Response('', 201);
      }),
      expiresAtSlot: 100,
    );
    await client.put(_route(), bytes, const Duration(seconds: 2));
    await client.close();
  });
  _receiverCapabilityTest();
  test('closing an empty wait promptly terminates polling', () async {
    final queried = Completer<void>();
    var calls = 0;
    final client = OnlineCardClient.withClient(
      _service(),
      MockClient((_) async {
        calls++;
        queried.complete();
        return http.Response('', 204);
      }),
      receiverToken: _token(),
      expiresAtSlot: 100,
    );
    final pending = client.read(routeTag: _route(), maximumBytes: 10);
    final assertion = expectLater(
      pending,
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.cancelled,
        ),
      ),
    );
    await queried.future;
    await client.close();
    await assertion.timeout(const Duration(seconds: 1));
    expect(calls, 1);
  });
  test(
    'redirect and compressed responses are rejected without followup',
    () async {
      for (final response in [
        http.Response('', 302, headers: {'location': 'https://other.test'}),
        http.Response.bytes([1], 200, headers: {'content-encoding': 'gzip'}),
      ]) {
        var calls = 0;
        final client = OnlineCardClient.withClient(
          _service(),
          MockClient((_) async {
            calls++;
            return response;
          }),
          receiverToken: _token(),
          expiresAtSlot: 100,
        );
        await expectLater(
          client.read(routeTag: _route(), maximumBytes: 10),
          throwsA(isA<Exception>()),
        );
        expect(calls, 1);
        await client.close();
      }
    },
  );
  _transportTests();
}

void _receiverCapabilityTest() {
  test('only receiver requests include private capability', () async {
    final methods = <String>[];
    final client = OnlineCardClient.withClient(
      _service(),
      MockClient((request) async {
        methods.add(request.method);
        expect(request.headers['authorization'], 'Bearer ${_token()}');
        return request.method == 'GET'
            ? http.Response.bytes([7, 8], 200)
            : http.Response('', 204);
      }),
      receiverToken: _token(),
      expiresAtSlot: 100,
    );
    expect(await client.read(routeTag: _route(), maximumBytes: 10), [7, 8]);
    await client.delete(routeTag: _route());
    expect(methods, ['GET', 'DELETE']);
    await client.close();
  });
}

void _transportTests() {
  test('transport binds exact ciphertext and cannot silently resend', () async {
    var writes = 0;
    final client = OnlineCardClient.withClient(
      _service(),
      MockClient((_) async {
        writes++;
        return http.Response('', 201);
      }),
      expiresAtSlot: 100,
    );
    final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3]));
    final adapter = OnlineReturnTransport(client, _route(), capsule);
    expect(
      () => adapter.operationIdFor(
        OpaqueDeliveryCapsule(Uint8List.fromList([9])),
      ),
      throwsStateError,
    );
    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.mailbox,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
    );
    expect(receipt.accepted, isTrue);
    expect(receipt.capsuleDigest, capsule.sha256Digest);
    expect(receipt.status, SecureTransportReceiptStatus.transportAccepted);
    expect(() => adapter.operationIdFor(capsule), throwsStateError);
    expect(writes, 1);
    await adapter.close();
  });
}

void _resumeClassificationTests() {
  for (final status in [429, 502, 503, 504, 403, 404, 410]) {
    test(
      'online GET classifies status $status without destructive followup',
      () async {
        final methods = <String>[];
        final client = OnlineCardClient.withClient(
          _service(),
          MockClient((request) async {
            methods.add(request.method);
            return http.Response('', status);
          }),
          receiverToken: _token(),
          expiresAtSlot: 100,
        );
        addTearDown(client.close);
        await expectLater(
          client.read(routeTag: _route(), maximumBytes: 1024),
          throwsA(
            [429, 502, 503, 504].contains(status)
                ? isA<PublicCardInvitationPending>()
                : isA<SecureMailboxException>(),
          ),
        );
        expect(methods, ['GET']);
      },
    );
  }
  test(
    'online transport failure leaves original reservation resumable',
    () async {
      final client = OnlineCardClient.withClient(
        _service(),
        MockClient((_) async {
          throw http.ClientException('connection lost');
        }),
        receiverToken: _token(),
        expiresAtSlot: 100,
      );
      addTearDown(client.close);
      await expectLater(
        client.read(routeTag: _route(), maximumBytes: 1024),
        throwsA(isA<PublicCardInvitationPending>()),
      );
    },
  );
}
