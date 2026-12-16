import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_relay_transport.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerCancellationTests();
  test('unverified relay never advertises capacity or dispatches', () async {
    final adapter = SecureRelayHttpAdapter.unverified(
      capability: SecureRelayCapability(
        endpoint: Uri.parse('https://relay.example/v1/objects'),
        routeTag: Uint8List.fromList(List.filled(16, 1)),
        bucketBytes: 128,
      ),
    );
    final capability = await adapter.capability();
    expect(capability.state, SecureCapabilityState.unverified);
    expect(capability.maxBytes, 0);
    expect(
      () => adapter.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List(128)),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 500),
      ),
      throwsA(isA<Exception>()),
    );
  });

  test('verified relay sends exact object with bound request policy', () async {
    final requests = <http.BaseRequest>[];
    Uint8List? observedBody;
    final client = _RelayClient((request) async {
      requests.add(request);
      observedBody = Uint8List.fromList((request as http.Request).bodyBytes);
      return http.StreamedResponse(
        const Stream.empty(),
        201,
        headers: const <String, String>{
          'content-length': '0',
          'cache-control': 'no-store',
          'content-encoding': 'identity',
        },
      );
    });
    addTearDown(client.close);
    final capability = SecureRelayCapability(
      endpoint: Uri.parse('https://relay.example/v1/objects'),
      routeTag: Uint8List.fromList(List.filled(16, 2)),
      bucketBytes: 128,
    );
    final adapter = SecureRelayHttpAdapter.verified(
      capability: capability,
      client: client,
    );
    final bytes = Uint8List.fromList(List.filled(128, 8));
    final receipt = await adapter.sendExact(
      capsule: OpaqueDeliveryCapsule(bytes),
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.relay,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
    );
    expect(receipt.accepted, isTrue);
    expect(requests.single.url, capability.objectUri());
    expect(requests.single.headers['if-none-match'], '*');
    expect(requests.single.headers['accept-encoding'], 'identity');
    expect(observedBody, bytes);
    await adapter.close();
  });
}

void _registerCancellationTests() {
  for (final cancel in [true, false]) {
    test(
      'unsettled relay ${cancel ? 'cancel' : 'timeout'} quarantines the client',
      () async {
        final response = Completer<http.StreamedResponse>();
        final started = Completer<void>();
        final client = _RelayClient((_) {
          started.complete();
          return response.future;
        });
        final adapter = SecureRelayHttpAdapter.verified(
          capability: SecureRelayCapability(
            endpoint: Uri.parse('https://relay.example/v1/objects'),
            routeTag: Uint8List.fromList(List.filled(16, 2)),
            bucketBytes: 128,
          ),
          client: client,
        );
        addTearDown(adapter.close);
        final capsule = OpaqueDeliveryCapsule(Uint8List(128));
        final id = adapter.operationIdFor(capsule);
        final failure = expectLater(
          adapter.sendExact(
            capsule: capsule,
            selection: const SecureTransportSelection(
              kind: SecureTransportKind.relay,
              explicitUserChoice: true,
            ),
            totalTimeout: const Duration(seconds: 2),
            idleTimeout: const Duration(milliseconds: 100),
          ),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        await started.future;
        if (cancel) await adapter.cancel(id);
        await failure;
        expect(client.closed, isTrue);
        final capability = await adapter.capability();
        expect(capability.state, SecureCapabilityState.unavailable);
        expect(capability.maxBytes, 0);
        expect(
          () => adapter.operationIdFor(capsule),
          throwsA(isA<Exception>()),
        );
        response.complete(http.StreamedResponse(const Stream.empty(), 201));
        await Future<void>.delayed(Duration.zero);
        expect((await adapter.capability()).usable, isFalse);
      },
    );
  }
}

final class _RelayClient extends http.BaseClient {
  _RelayClient(this.handler);
  final Future<http.StreamedResponse> Function(http.BaseRequest) handler;
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      handler(request);

  @override
  void close() => closed = true;
}
