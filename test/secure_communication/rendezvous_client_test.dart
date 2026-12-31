import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_communication_rendezvous.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_rendezvous_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

final class _RendezvousClient extends http.BaseClient {
  final calls = <http.BaseRequest>[];
  int pendingReads = 1;
  bool stallRead = false;
  int abortedReads = 0;
  final readStarted = Completer<void>();
  final requestMethods = <String>[];
  final overrides = <String, Object?>{};
  int lifetimeSeconds = 120;
  final binding = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));
  final route = base64Url
      .encode(Uint8List.fromList(List<int>.filled(16, 5)))
      .replaceAll('=', '');
  late final String bindingText = base64Url.encode(binding).replaceAll('=', '');
  final creatorToken = base64Url
      .encode(Uint8List.fromList(List<int>.filled(32, 3)))
      .replaceAll('=', '');
  final peerToken = base64Url
      .encode(Uint8List.fromList(List<int>.filled(32, 4)))
      .replaceAll('=', '');

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    calls.add(request);
    requestMethods.add(request.method);
    final path = request.url.path;
    await request.finalize().drain();
    if (request.method == 'GET' && stallRead) {
      if (!readStarted.isCompleted) readStarted.complete();
      await (request as http.AbortableRequest).abortTrigger;
      abortedReads++;
      throw http.RequestAbortedException(request.url);
    }
    if (request.method == 'POST' && path == '/v1/rooms') {
      return _response(
        201,
        utf8.encode(
          jsonEncode({
            'version': 1,
            'route': route,
            'creatorToken': creatorToken,
            'peerToken': peerToken,
            'bindingDigest': bindingText,
            'expires':
                DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000 +
                lifetimeSeconds,
            ...overrides,
          }),
        ),
        'application/json',
      );
    }
    if (request.method == 'PUT') {
      final valid =
          request.headers['content-type'] == 'application/octet-stream';
      return _response(valid ? 204 : 415, const [], null);
    }
    if (request.method == 'DELETE') return _response(204, const [], null);
    if (request.method == 'GET' && path.endsWith('/offer')) {
      if (pendingReads-- > 0) return _response(204, const [], null);
      return _response(
        200,
        utf8.encode('signed-offer'),
        'application/octet-stream',
      );
    }
    return _response(404, const [], null);
  }

  http.StreamedResponse _response(int status, List<int> body, String? type) =>
      http.StreamedResponse(
        Stream<List<int>>.value(body),
        status,
        headers: {
          'content-length': '${body.length}',
          ...?(type == null ? null : {'content-type': type}),
          'content-encoding': 'identity',
        },
        persistentConnection: false,
      );
}

void main() {
  test('untrusted room fields fail with FormatException', () async {
    for (final key in ['route', 'creatorToken', 'peerToken', 'expires']) {
      final transport = _RendezvousClient();
      transport.overrides[key] = key == 'expires' ? 9223372036854775807 : null;
      final client = SecureCommunicationRendezvousClient.withClient(
        endpoint: Uri.parse('https://rendezvous.example/v1'),
        client: transport,
      );
      await expectLater(
        client.createRoom(bindingDigest: transport.binding),
        throwsFormatException,
      );
      client.close();
    }
  });

  _registerClientBasics();
  _registerClockSkewTests();
  _registerCancellationTests();
  _registerAdmissionHelperTest();
}

void _registerClientBasics() {
  test('rendezvous client binds digest, polls once, and burns room', () async {
    final transport = _RendezvousClient();
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    final room = await client.createRoom(bindingDigest: transport.binding);
    await client.publishOffer(room, Uint8List.fromList(utf8.encode('signed')));
    final offer = await client.waitForPeerOffer(
      room,
      timeout: const Duration(seconds: 2),
    );
    expect(utf8.decode(offer), 'signed-offer');
    await client.closeRoom(room);
    expect(transport.calls.map((request) => request.method), [
      'POST',
      'PUT',
      'GET',
      'GET',
      'DELETE',
    ]);
    final put = transport.calls[1];
    expect(transport.calls.first.headers['content-type'], 'application/json');
    expect(put.headers['content-type'], 'application/octet-stream');
    expect(transport.calls.last.headers['content-type'], isNull);
    expect(put.headers['x-cvt-binding-digest'], transport.bindingText);
    expect(put.headers['authorization'], 'Bearer ${transport.creatorToken}');
  });

  test(
    'peer credentials use the peer token and closed client rejects use',
    () async {
      final transport = _RendezvousClient();
      final client = SecureCommunicationRendezvousClient.withClient(
        endpoint: Uri.parse('https://rendezvous.example/v1'),
        client: transport,
      );
      addTearDown(client.close);
      final room = CommunicationRendezvousRoom.peer(
        endpoint: Uri.parse('https://rendezvous.example/v1'),
        route: transport.route,
        peerToken: transport.peerToken,
        bindingDigest: transport.binding,
        expiresAt: DateTime.now().add(const Duration(minutes: 1)),
      );
      expect(room.creatorToken, isNull);
      await client.publishOffer(room, Uint8List.fromList([1, 2]));
      expect(
        transport.calls.single.headers['content-type'],
        'application/octet-stream',
      );
      expect(await client.readPeerOffer(room), isNull);
      expect(
        transport.calls.last.headers['authorization'],
        'Bearer ${transport.peerToken}',
      );
      client.close();
      await expectLater(
        client.readPeerOffer(room),
        throwsA(isA<SecureCommunicationRendezvousException>()),
      );
    },
  );

  test('poll timeout burns the abandoned room', () async {
    final transport = _RendezvousClient()..pendingReads = 1000;
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    final room = await client.createRoom(bindingDigest: transport.binding);
    await expectLater(
      client.waitForPeerOffer(room, timeout: const Duration(milliseconds: 1)),
      throwsA(
        isA<SecureCommunicationRendezvousException>().having(
          (error) => error.statusCode,
          'statusCode',
          408,
        ),
      ),
    );
    final methods = transport.calls.map((request) => request.method).toList();
    expect(methods.first, 'POST');
    expect(methods.last, 'DELETE');
    expect(methods.where((method) => method == 'GET'), isNotEmpty);
  });
}

void _registerClockSkewTests() {
  test('rendezvous accepts a modest positive server clock skew', () async {
    final transport = _RendezvousClient()..lifetimeSeconds = 130;
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    final room = await client.createRoom(bindingDigest: transport.binding);
    expect(room.expiresAt.isAfter(DateTime.now()), isTrue);
  });

  test('rendezvous rejects an expiry beyond the skew tolerance', () async {
    final transport = _RendezvousClient()..lifetimeSeconds = 160;
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    await expectLater(
      client.createRoom(bindingDigest: transport.binding),
      throwsFormatException,
    );
  });
}

void _registerCancellationTests() {
  test('cancelPending aborts an in-flight poll and burns its room', () async {
    final transport = _RendezvousClient()..stallRead = true;
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    final room = CommunicationRendezvousRoom.peer(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      route: transport.route,
      peerToken: transport.peerToken,
      bindingDigest: transport.binding,
      expiresAt: DateTime.now().add(const Duration(minutes: 1)),
    );
    final pending = client.waitForPeerOffer(room);
    await transport.readStarted.future;
    client.cancelPending();
    await expectLater(
      pending,
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.cancelled,
        ),
      ),
    );
    expect(transport.abortedReads, 1);
    expect(transport.requestMethods, ['GET', 'DELETE']);
  });

  test('cancelPending wakes the delay between offer polls', () async {
    final transport = _RendezvousClient()..pendingReads = 100;
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    final room = CommunicationRendezvousRoom.peer(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      route: transport.route,
      peerToken: transport.peerToken,
      bindingDigest: transport.binding,
      expiresAt: DateTime.now().add(const Duration(minutes: 1)),
    );
    final pending = client.waitForPeerOffer(room);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    client.cancelPending();
    await expectLater(
      pending,
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.cancelled,
        ),
      ),
    );
    expect(
      transport.requestMethods.where((method) => method == 'GET'),
      hasLength(1),
    );
    expect(transport.requestMethods.last, 'DELETE');
  });
}

void _registerAdmissionHelperTest() {
  test('admission room helper uses the native binding digest', () async {
    final transport = _RendezvousClient();
    final client = SecureCommunicationRendezvousClient.withClient(
      endpoint: Uri.parse('https://rendezvous.example/v1'),
      client: transport,
    );
    addTearDown(client.close);
    final room = await client.createRoomForSession(
      admission: _Admission(transport.binding),
      sessionBinding: transport.binding,
    );
    expect(room.bindingDigest, orderedEquals(transport.binding));
  });
}

final class _Admission implements SecureCommunicationDurableAdmissionHandle {
  _Admission(Uint8List bindingDigest)
    : _facts = SecureCommunicationDurablePairingFacts.fromNative(
        identityGeneration: 1,
        certificateSerial: 1,
        invitationId: Uint8List.fromList(List.filled(16, 1)),
        invitationDigest: Uint8List.fromList(List.filled(32, 2)),
        admissionId: Uint8List.fromList(List.filled(16, 3)),
        keyPackageReference: Uint8List.fromList(List.filled(32, 4)),
        keyPackageHash: Uint8List.fromList(List.filled(32, 5)),
        rootPublicKey: Uint8List.fromList(List.filled(32, 6)),
        certificateHash: Uint8List.fromList(List.filled(32, 7)),
        mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 8)),
        bindingDigest: bindingDigest,
        suiteId: 0x0003,
        trustMethod:
            SecureCommunicationPairingTrustMethod.safetyCodeConfirmed.nativeId,
        handleKind: SecureCommunicationDurablePairingKind.admission.nativeId,
        verificationFlags: 63,
      );

  final SecureCommunicationDurablePairingFacts _facts;

  @override
  SecureCommunicationDurablePairingFacts get facts => _facts;

  @override
  void dispose() {}
}
