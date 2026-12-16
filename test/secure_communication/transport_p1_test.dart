import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_artifact_composition.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_artifact_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transfer_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_framing.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_loopback.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_offer_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerFramingTests();
  _registerOfferAdmissionTests();
  _registerMailboxTests();
  _registerBleAndWorkspaceTests();
  _registerRegistryTests();
  _registerArtifactTests();
}

void _registerFramingTests() {
  group('P1 transport framing', () {
    _registerFrameRoundTripTest();
    _registerReassemblerTest();
    _registerOfferEncodingTest();
  });
}

void _registerOfferAdmissionTests() {
  group('P1 transport offer admission', () {
    _registerOfferPolicyTest();
    _registerOfferRegistryTest();
  });
}

void _registerMailboxTests() {
  group('P1 mailbox adapter', () {
    _registerMailboxExactObjectTest();
    _registerMailboxDeploymentEvidenceTest();
    _registerMailboxEmptyAndCompressionTest();
    _registerMailboxUnverifiedOperationTest();
    _registerMailboxMalformedResponseTest();
    _registerMailboxIdleTimeoutTest();
    _registerMailboxRetryTest();
    _registerMailboxRegistryAdmissionTest();
  });
}

void _registerMailboxDeploymentEvidenceTest() {
  test(
    'deployment handshake is exact, non-redirecting, and refreshes',
    () async {
      final capability = BlindMailboxCapability(
        endpoint: Uri.parse('https://mailbox.example/v1/objects'),
        routeTag: Uint8List.fromList(List<int>.filled(16, 3)),
        bucketBytes: 4096,
      );
      late http.BaseRequest observed;
      final verifier = BlindMailboxDeploymentVerifier.withClient(
        MockClient((request) async {
          observed = request;
          return http.Response.bytes(
            Uint8List(0),
            204,
            headers: const <String, String>{
              'x-cvt-mailbox-protocol': '1',
              'x-cvt-mailbox-max-object-bytes': '8192',
              'cache-control': 'no-store',
            },
          );
        }),
      );
      final adapter = await verifier.verifyAndCreateAdapter(
        capability: capability,
        evidenceLifetime: const Duration(milliseconds: 100),
      );

      expect(observed.url.path, '/v1/status');
      expect(observed.followRedirects, isFalse);
      expect(observed.persistentConnection, isFalse);
      expect(
        observed.headers['accept'],
        'application/vnd.cvt.blind-mailbox-status-v1',
      );
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.supported,
      );
      await expectLater(
        verifier.verifyAndCreateAdapter(capability: capability),
        throwsA(isA<SecureMailboxException>()),
      );
      await Future<void>.delayed(const Duration(milliseconds: 150));
      final expired = await adapter.capability();
      expect(expired.state, SecureCapabilityState.supported);
      expect(expired.maxBytes, 4096);
      await adapter.close();
      verifier.close();
    },
  );

  _registerMailboxDeploymentRejection();
}

void _registerMailboxDeploymentRejection() {
  test('deployment handshake rejects redirects and non-empty status', () async {
    final capability = BlindMailboxCapability(
      endpoint: Uri.parse('https://mailbox.example/v1/objects'),
      routeTag: Uint8List.fromList(List<int>.filled(16, 4)),
      bucketBytes: 4,
    );
    var redirect = true;
    final verifier = BlindMailboxDeploymentVerifier.withClient(
      MockClient((_) async {
        if (redirect) {
          return http.Response(
            '',
            302,
            headers: const {'location': '/v1/status'},
          );
        }
        return http.Response.bytes(
          Uint8List.fromList(<int>[1]),
          204,
          headers: const <String, String>{
            'x-cvt-mailbox-protocol': '1',
            'x-cvt-mailbox-max-object-bytes': '4',
            'cache-control': 'no-store',
          },
        );
      }),
    );

    await expectLater(
      verifier.verifyAndCreateAdapter(capability: capability),
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.invalidResponse,
        ),
      ),
    );
    redirect = false;
    await expectLater(
      verifier.verifyAndCreateAdapter(capability: capability),
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.invalidResponse,
        ),
      ),
    );
    verifier.close();
  });
}

void _registerBleAndWorkspaceTests() {
  group('P1 BLE and workspace', () {
    _registerBleReceiverCompletionTest();
    _registerBleDuplicateTest();
    _registerBleReceiptTest();
    _registerBleLifecycleTest();
    _registerBleInvalidStreamIdTest();
  });
}

void _registerRegistryTests() {
  group('P1 registry and loopback admission', () {
    _registerLoopbackAdmissionTest();
    _registerAutomaticSelectionTest();
    _registerReceiptMismatchTest();
    _registerCapabilityProbeTimeoutTest();
    _registerReceiptCollisionTest();
  });
}

void _registerArtifactTests() {
  group('P1 artifact composition', () {
    _registerArtifactUnverifiedCarrierTest();
    _registerArtifactPublicReadbackTest();
    _registerArtifactTamperedReadbackTest();
    _registerArtifactUnsafeUrlTest();
  });
}

/*
 * Individual registration functions keep each test's setup and assertion
 * boundary small enough for the architecture checker to inspect directly.
 */

void _registerFrameRoundTripTest() {
  test('Rust-compatible frame round trip and CRC rejection', () {
    final fragment = SecureCapsuleFragment(
      streamId: 7,
      capsuleLength: 9,
      fragmentIndex: 0,
      fragmentCount: 2,
      payload: Uint8List.fromList(<int>[1, 2, 3]),
    );
    final encoded = fragment.encode();
    expect(encoded.length, 37);
    expect(encoded.sublist(0, 8), SecureTransportFrameLimits.magic);
    expect(SecureCapsuleFragment.decode(encoded).payload, <int>[1, 2, 3]);
    encoded[encoded.length - 1] ^= 1;
    expect(
      () => SecureCapsuleFragment.decode(encoded),
      throwsA(
        isA<SecureTransportFrameException>().having(
          (error) => error.code,
          'code',
          SecureTransportFrameErrorCode.checksumMismatch,
        ),
      ),
    );
  });
}

void _registerReassemblerTest() {
  test('reassembler accepts out of order and idempotent duplicates', () {
    final source = Uint8List.fromList(List<int>.generate(100, (i) => i));
    final fragments = SecureCapsuleFragmenter.fragment(
      streamId: 11,
      capsule: source,
      maximumPayload: 13,
    );
    final receiver = SecureCapsuleReassembler(
      streamId: 11,
      capsuleLength: source.length,
      fragmentCount: fragments.length,
    );
    expect(receiver.push(fragments[2]), SecureFragmentDisposition.accepted);
    expect(receiver.push(fragments[0]), SecureFragmentDisposition.accepted);
    expect(receiver.push(fragments[2]), SecureFragmentDisposition.duplicate);
    for (var i = 1; i < fragments.length; i++) {
      if (i != 2) {
        receiver.push(fragments[i]);
      }
    }
    expect(receiver.isComplete, isTrue);
    expect(receiver.finish(), source);
  });
}

void _registerOfferEncodingTest() {
  test('offer encoding rejects automatic and trailing bytes', () {
    final offer = SecureTransportOfferV1(
      kind: SecureTransportKind.lan,
      expiresSlot: 9,
      nonce: Uint8List.fromList(List<int>.filled(16, 4)),
      endpoint: Uint8List.fromList(<int>[9, 8, 7]),
    );
    final encoded = offer.encode();
    expect(SecureTransportOfferV1.decode(encoded).endpoint, <int>[9, 8, 7]);
    expect(
      () => SecureTransportOfferV1.decode(
        Uint8List.fromList(<int>[...encoded, 0]),
      ),
      throwsA(isA<SecureTransportFrameException>()),
    );
    expect(
      () => SecureTransportOfferV1(
        kind: SecureTransportKind.automatic,
        expiresSlot: 9,
        nonce: Uint8List.fromList(List<int>.filled(16, 4)),
        endpoint: Uint8List.fromList(<int>[1]),
      ),
      throwsA(isA<SecureTransportFrameException>()),
    );
  });
}

void _registerOfferPolicyTest() {
  test('rejects expiry, lifetime and unsupported kinds before routing', () {
    final policy = SecureTransportOfferPolicy(
      currentSlot: 10,
      maximumLifetimeSlots: 5,
      allowedKinds: const <SecureTransportKind>{SecureTransportKind.lan},
    );
    SecureTransportOfferV1 offer(SecureTransportKind kind, int expires) =>
        SecureTransportOfferV1(
          kind: kind,
          expiresSlot: expires,
          nonce: Uint8List.fromList(List<int>.filled(16, expires)),
          endpoint: Uint8List.fromList(<int>[1, 2]),
        );

    expect(
      () => policy.validate(offer(SecureTransportKind.lan, 10)),
      throwsA(
        isA<SecureTransportOfferException>().having(
          (error) => error.reason,
          'reason',
          SecureTransportOfferRejection.expired,
        ),
      ),
    );
    expect(
      () => policy.validate(offer(SecureTransportKind.lan, 16)),
      throwsA(
        isA<SecureTransportOfferException>().having(
          (error) => error.reason,
          'reason',
          SecureTransportOfferRejection.lifetimeExceeded,
        ),
      ),
    );
    expect(
      () => policy.validate(offer(SecureTransportKind.direct, 12)),
      throwsA(
        isA<SecureTransportOfferException>().having(
          (error) => error.reason,
          'reason',
          SecureTransportOfferRejection.unsupportedKind,
        ),
      ),
    );
  });
}

void _registerOfferRegistryTest() {
  test(
    'unfinished offer resolver cannot admit after saturation or restart',
    () {
      final endpoint = ConfiguredTransportEndpoint<Object>(
        kind: SecureTransportKind.lan,
        token: Uint8List.fromList([4, 5, 6]),
        endpoint: Object(),
      );
      final policy = SecureTransportOfferPolicy(currentSlot: 1);
      final registries = [
        ConfiguredTransportOfferRegistry<Object>([
          endpoint,
        ], maximumRememberedNonces: 2),
        // A fresh process cannot silently reset anti-replay admission.
        ConfiguredTransportOfferRegistry<Object>([
          endpoint,
        ], maximumRememberedNonces: 2),
      ];
      for (final registry in registries) {
        // Exceed the former cache capacity and retry the first nonce.
        for (final nonce in [7, 8, 9, 7]) {
          final offer = SecureTransportOfferV1(
            kind: SecureTransportKind.lan,
            expiresSlot: 2,
            nonce: Uint8List.fromList(List<int>.filled(16, nonce)),
            endpoint: endpoint.token,
          );
          expect(
            () => registry.resolve(offer, policy: policy),
            throwsA(
              isA<SecureTransportOfferException>().having(
                (error) => error.reason,
                'reason',
                SecureTransportOfferRejection.replayProtectionUnavailable,
              ),
            ),
          );
        }
        expect(registry.rememberedNonceCount, 0);
      }
    },
  );
}

void _registerMailboxExactObjectTest() {
  test('uses a fixed route path and exact PUT/GET body', () async {
    final capsule = OpaqueDeliveryCapsule(
      Uint8List.fromList(<int>[1, 2, 3, 4]),
    );
    final capability = BlindMailboxCapability(
      endpoint: Uri.parse('https://mailbox.example/v1/objects'),
      routeTag: Uint8List.fromList(List<int>.generate(16, (i) => i + 1)),
      bucketBytes: capsule.bytes.length,
    );
    final requests = <http.BaseRequest>[];
    final client = MockClient((request) async {
      requests.add(request);
      if (request.method == 'PUT') {
        expect(request.bodyBytes, capsule.bytes);
        return http.Response.bytes(Uint8List(0), 201);
      }
      return http.Response.bytes(
        capsule.bytes,
        200,
        headers: const <String, String>{
          'content-type': 'application/octet-stream',
        },
      );
    });
    final adapter = await _admittedMailboxAdapter(capability, client);
    await adapter.putExact(
      mailboxCapability: capability,
      capsule: capsule,
      timeout: const Duration(seconds: 1),
    );
    expect(requests.single.url.path, '/v1/objects/AQIDBAUGBwgJCgsMDQ4PEA');
    expect(requests.single.headers['if-none-match'], '*');
    final received = await adapter.take(
      mailboxCapability: capability,
      maximumBytes: capsule.bytes.length,
      timeout: const Duration(seconds: 1),
    );
    expect(received?.bytes, capsule.bytes);
    expect(requests[1].method, 'GET');
  });
}

void _registerMailboxEmptyAndCompressionTest() {
  test(
    '404 is an empty mailbox and compressed responses fail closed',
    () async {
      final capability = BlindMailboxCapability(
        endpoint: Uri.parse('https://mailbox.example/v1/objects'),
        routeTag: Uint8List.fromList(List<int>.filled(16, 8)),
        bucketBytes: 4,
      );
      var compressed = false;
      final client = MockClient((request) async {
        if (compressed) {
          return http.Response.bytes(
            Uint8List.fromList(<int>[1, 2, 3, 4]),
            200,
            headers: const <String, String>{'content-encoding': 'gzip'},
          );
        }
        return http.Response.bytes(Uint8List(0), 404);
      });
      final adapter = await _admittedMailboxAdapter(capability, client);
      expect(
        await adapter.take(
          mailboxCapability: capability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 1),
        ),
        isNull,
      );
      compressed = true;
      expect(
        () => adapter.take(
          mailboxCapability: capability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 1),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (error) => error.code,
            'code',
            SecureMailboxFailureCode.compressed,
          ),
        ),
      );
    },
  );
}

void _registerMailboxUnverifiedOperationTest() {
  test(
    'an unverified adapter cannot perform direct mailbox operations',
    () async {
      final capability = BlindMailboxCapability(
        endpoint: Uri.parse('https://mailbox.example/v1/objects'),
        routeTag: Uint8List.fromList(List<int>.filled(16, 9)),
        bucketBytes: 4,
      );
      final adapter = BlindMailboxHttpAdapter(capability: capability);
      expect(
        () => adapter.take(
          mailboxCapability: capability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 1),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (error) => error.code,
            'code',
            SecureMailboxFailureCode.unavailable,
          ),
        ),
      );
    },
  );
}

void _registerMailboxMalformedResponseTest() {
  test(
    'malformed response headers fail closed before body admission',
    () async {
      final capsule = OpaqueDeliveryCapsule(
        Uint8List.fromList(<int>[1, 2, 3, 4]),
      );
      final capability = BlindMailboxCapability(
        endpoint: Uri.parse('https://mailbox.example/v1/objects'),
        routeTag: Uint8List.fromList(List<int>.filled(16, 10)),
        bucketBytes: capsule.bytes.length,
      );
      var mode = 'length';
      final client = _StreamResponseClient((_) async {
        final headers = mode == 'length'
            ? const <String, String>{
                'content-type': 'application/octet-stream',
                'content-length': ' 4',
              }
            : const <String, String>{
                'content-type': 'text/plain',
                'content-length': '4',
              };
        return http.StreamedResponse(
          Stream<List<int>>.fromIterable(<List<int>>[capsule.bytes]),
          200,
          headers: headers,
        );
      });
      final adapter = await _admittedMailboxAdapter(capability, client);
      await expectLater(
        adapter.take(
          mailboxCapability: capability,
          maximumBytes: capsule.bytes.length,
          timeout: const Duration(seconds: 1),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (error) => error.code,
            'code',
            SecureMailboxFailureCode.invalidResponse,
          ),
        ),
      );
      mode = 'type';
      await expectLater(
        adapter.take(
          mailboxCapability: capability,
          maximumBytes: capsule.bytes.length,
          timeout: const Duration(seconds: 1),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (error) => error.code,
            'code',
            SecureMailboxFailureCode.invalidResponse,
          ),
        ),
      );
    },
  );
}

void _registerMailboxIdleTimeoutTest() {
  test('response idle timeout cancels the underlying stream', () async {
    final capsule = OpaqueDeliveryCapsule(
      Uint8List.fromList(<int>[1, 2, 3, 4]),
    );
    final capability = BlindMailboxCapability(
      endpoint: Uri.parse('https://mailbox.example/v1/objects'),
      routeTag: Uint8List.fromList(List<int>.filled(16, 11)),
      bucketBytes: capsule.bytes.length,
    );
    final cancelled = Completer<void>();
    final responseStream = StreamController<List<int>>();
    responseStream.onCancel = () {
      if (!cancelled.isCompleted) {
        cancelled.complete();
      }
    };
    final adapter = await _admittedMailboxAdapter(
      capability,
      _StreamResponseClient(
        (_) async => http.StreamedResponse(
          responseStream.stream,
          200,
          headers: const <String, String>{
            'content-type': 'application/octet-stream',
            'content-length': '4',
          },
        ),
      ),
    );
    await expectLater(
      adapter.take(
        mailboxCapability: capability,
        maximumBytes: capsule.bytes.length,
        timeout: const Duration(milliseconds: 40),
      ),
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.timeout,
        ),
      ),
    );
    await cancelled.future.timeout(const Duration(seconds: 1));
    await responseStream.close();
  });
}

void _registerMailboxRetryTest() {
  test('failed PUT cleanup permits an exact retry', () async {
    final capsule = OpaqueDeliveryCapsule(
      Uint8List.fromList(<int>[5, 6, 7, 8]),
    );
    final capability = BlindMailboxCapability(
      endpoint: Uri.parse('https://mailbox.example/v1/objects'),
      routeTag: Uint8List.fromList(List<int>.filled(16, 12)),
      bucketBytes: capsule.bytes.length,
    );
    var attempts = 0;
    final adapter = await _admittedMailboxAdapter(
      capability,
      MockClient((_) async {
        attempts += 1;
        return http.Response.bytes(Uint8List(0), attempts == 1 ? 500 : 201);
      }),
    );
    await expectLater(
      adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.mailbox,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      ),
      throwsA(
        isA<SecureMailboxException>().having(
          (error) => error.code,
          'code',
          SecureMailboxFailureCode.rejected,
        ),
      ),
    );
    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.mailbox,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 1),
      idleTimeout: const Duration(milliseconds: 100),
    );
    expect(receipt.accepted, isTrue);
    expect(attempts, 2);
  });
}

void _registerMailboxRegistryAdmissionTest() {
  test('unverified mailbox capability is not routable by registry', () async {
    final adapter = BlindMailboxHttpAdapter(
      capability: BlindMailboxCapability(
        endpoint: Uri.parse('https://mailbox.example/v1/objects'),
        routeTag: Uint8List.fromList(List<int>.filled(16, 2)),
        bucketBytes: 4,
      ),
    );
    final registry = SecureTransportRegistry(<SecureTransportAdapter>[adapter]);
    final snapshot = await registry.capabilities();
    expect(snapshot.single.state, SecureCapabilityState.unverified);
    expect(
      () => registry.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3, 4])),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.mailbox,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 500),
      ),
      throwsA(CommunicationOperationIssue.transportUnavailable),
    );
  });
}

void _registerBleReceiverCompletionTest() {
  test('BLE receiver enforces frame geometry and exact completion', () {
    final capsule = Uint8List.fromList(List<int>.filled(80, 3));
    final fragments = SecureCapsuleFragmenter.fragment(
      streamId: 22,
      capsule: capsule,
      maximumPayload: 17,
    );
    final receiver = SecureBleFragmentSession.receiver(fragments.first);
    for (final fragment in fragments.skip(1).toList().reversed) {
      receiver.acceptEncodedFrame(fragment.encode());
    }
    expect(receiver.state, SecureBleSessionState.complete);
    expect(receiver.finish().bytes, capsule);
  });
}

void _registerBleDuplicateTest() {
  test('completed BLE receiver treats a retransmitted frame as duplicate', () {
    final fragments = SecureCapsuleFragmenter.fragment(
      streamId: 23,
      capsule: Uint8List.fromList(<int>[1, 2, 3, 4]),
      maximumPayload: 2,
    );
    final receiver = SecureBleFragmentSession.receiver(fragments.first);
    receiver.acceptEncodedFrame(fragments[1].encode());
    expect(receiver.state, SecureBleSessionState.complete);
    expect(
      receiver.acceptEncodedFrame(fragments.first.encode()),
      SecureFragmentDisposition.duplicate,
    );
  });
}

void _registerBleReceiptTest() {
  test(
    'BLE adapter uses a fresh bounded stream id and binds the receipt',
    () async {
      final backend = _FakeBleBackend(
        SecureTransportCapability(
          kind: SecureTransportKind.ble,
          state: SecureCapabilityState.supported,
          reasonCode: 'hardware-test',
          maxBytes: 1024,
        ),
      );
      final adapter = SecureBleTransportAdapter(
        backend: backend,
        admissionState: SecureCapabilityState.supported,
        streamIdGenerator: () => 0x12345678,
      );
      final capsule = OpaqueDeliveryCapsule(
        Uint8List.fromList(List<int>.generate(33, (index) => index)),
      );
      final receipt = await adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.ble,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      );
      expect(receipt.capsuleDigest, capsule.sha256Digest);
      expect(backend.sentFrames, isNotNull);
      final frame = SecureCapsuleFragment.decode(backend.sentFrames!.single);
      expect(frame.streamId, 0x12345678);
    },
  );
}

void _registerBleInvalidStreamIdTest() {
  test('BLE adapter rejects an invalid generated stream id', () async {
    final backend = _FakeBleBackend(
      const SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.supported,
        reasonCode: 'hardware-test',
        maxBytes: 1024,
      ),
    );
    final adapter = SecureBleTransportAdapter(
      backend: backend,
      admissionState: SecureCapabilityState.supported,
      streamIdGenerator: () => 0,
    );
    expect(
      () => adapter.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2])),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.ble,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      ),
      throwsStateError,
    );
    expect(backend.sentFrames, isNull);
  });
}

void _registerBleLifecycleTest() {
  test('BLE allocates operation before send and reports progress', () async {
    final backend = _FakeBleBackend(
      const SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.supported,
        reasonCode: 'ble',
        maxBytes: 1024,
      ),
    );
    final adapter = SecureBleTransportAdapter(
      backend: backend,
      admissionState: SecureCapabilityState.supported,
      maximumPayload: 32,
      streamIdGenerator: () => 41,
    );
    final capsule = OpaqueDeliveryCapsule(
      Uint8List.fromList(List<int>.generate(50, (index) => index)),
    );
    final operationId = adapter.operationIdFor(capsule);
    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.ble,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 1),
      idleTimeout: const Duration(milliseconds: 100),
    );

    expect(receipt.operationId, operationId);
    expect(backend.operationId, operationId);
    expect(backend.progressValues, isNotEmpty);
    expect(receipt.status, SecureTransportReceiptStatus.transportAccepted);
  });
}

void _registerLoopbackAdmissionTest() {
  test(
    'testing admission moves an exact capsule through framed loopback',
    () async {
      final adapter = SecureLoopbackTransportAdapter(
        admitForTesting: true,
        maximumPayload: 3,
      );
      final registry = SecureTransportRegistry(<SecureTransportAdapter>[
        adapter,
      ]);
      final capsule = OpaqueDeliveryCapsule(
        Uint8List.fromList(List<int>.generate(11, (index) => index + 1)),
      );
      final receipt = await registry.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      );
      expect(receipt.accepted, isTrue);
      expect(adapter.takeReceived()?.bytes, capsule.bytes);
    },
  );
}

void _registerAutomaticSelectionTest() {
  test(
    'automatic registry selection follows the shared LAN-first order',
    () async {
      final lan = _RecordingTransportAdapter(SecureTransportKind.lan);
      final direct = _RecordingTransportAdapter(SecureTransportKind.direct);
      final registry = SecureTransportRegistry(<SecureTransportAdapter>[
        direct,
        lan,
      ]);
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3]));
      final receipt = await registry.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.automatic,
          explicitUserChoice: false,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      );
      expect(receipt.transport, SecureTransportKind.lan);
      expect(lan.sendCalls, 1);
      expect(direct.sendCalls, 0);
    },
  );
}

void _registerReceiptMismatchTest() {
  test('receipt mismatch is rejected before operation tracking', () async {
    final adapter = _RecordingTransportAdapter(
      SecureTransportKind.direct,
      tamperReceipt: true,
    );
    final registry = SecureTransportRegistry(<SecureTransportAdapter>[adapter]);
    expect(
      () => registry.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[8, 9])),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      ),
      throwsStateError,
    );
    expect(registry.watchProgress('recorded-operation'), emitsDone);
  });
}

void _registerCapabilityProbeTimeoutTest() {
  test('capability probe timeout is reported as unavailable', () async {
    final adapter = _RecordingTransportAdapter(
      SecureTransportKind.lan,
      capabilityDelay: const Duration(milliseconds: 50),
    );
    final registry = SecureTransportRegistry(<SecureTransportAdapter>[
      adapter,
    ], capabilityProbeTimeout: const Duration(milliseconds: 1));
    final capabilities = await registry.capabilities();
    expect(capabilities.single.state, SecureCapabilityState.unavailable);
    expect(capabilities.single.reasonCode, 'probe_failed');
  });
}

void _registerReceiptCollisionTest() {
  test('receipt operation collision cancels the provider operation', () async {
    final adapter = _RecordingTransportAdapter(SecureTransportKind.direct);
    final registry = SecureTransportRegistry(<SecureTransportAdapter>[adapter]);
    final first = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3]));
    final second = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[4, 5, 6]));
    await registry.sendExact(
      capsule: first,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.direct,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 1),
      idleTimeout: const Duration(milliseconds: 100),
    );
    await expectLater(
      registry.sendExact(
        capsule: second,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 1),
        idleTimeout: const Duration(milliseconds: 100),
      ),
      throwsStateError,
    );
    expect(adapter.cancelCalls, 1);
    await registry.cancel('recorded-operation');
  });
}

void _registerArtifactUnverifiedCarrierTest() {
  test('artifact composition refuses an unverified carrier', () async {
    final carrier = _FakeCarrierPort(verifyResult: false);
    final service = SecureArtifactCompositionService(carrierPort: carrier);
    expect(
      () => service.embedAndVerify(
        capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2])),
        locatorHandle: _testLocator(),
        carrierSource: Object(),
      ),
      throwsA(
        isA<SecureArtifactCompositionException>().having(
          (error) => error.failure,
          'failure',
          SecureArtifactCompositionFailure.carrierWriteUnverified,
        ),
      ),
    );
  });
}

void _registerArtifactPublicReadbackTest() {
  test('public artifact composition verifies readback and returns live local carrier', () async {
    final capsule = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[3, 4, 5]));
    final localCarrier = Object();
    final downloadedCarrier = Object();
    final carrier = _FakeCarrierPort(
      verifyResult: true,
      embeddedCarrier: localCarrier,
      embeddedBytes: capsule.bytes,
      downloadedBytes: capsule.bytes,
    );
    final publicPort = _FakePublicBlobPort(downloadedCarrier);
    Object? disposed;
    final receipt =
        await SecureArtifactCompositionService(
          carrierPort: carrier,
          publicBlobPort: publicPort,
        ).embedUploadAndVerify(
          capsule: capsule,
          locatorHandle: _testLocator(),
          carrierSource: Object(),
          currentOperationConfirmed: true,
          disposeDownloadedCarrier: (value) => disposed = value,
        );
    expect(identical(receipt.carrier, localCarrier), isTrue);
    expect(identical(disposed, downloadedCarrier), isTrue);
    expect(receipt.readbackCarrier, isNull);
    expect(receipt.publicUri, Uri.parse('https://public.example/object'));
    expect(publicPort.uploadConfirmed, isTrue);
    expect(identical(publicPort.uploadedCarrier, localCarrier), isTrue);
  });
}

void _registerArtifactTamperedReadbackTest() {
  test('public artifact composition rejects a tampered readback', () async {
    final carrier = _FakeCarrierPort(
      verifyResult: true,
      embeddedCarrier: Object(),
      embeddedBytes: Uint8List.fromList(<int>[1, 2, 3]),
      downloadedBytes: Uint8List.fromList(<int>[9, 9, 9]),
    );
    Object? disposed;
    await expectLater(
      () =>
          SecureArtifactCompositionService(
            carrierPort: carrier,
            publicBlobPort: _FakePublicBlobPort(Object()),
          ).embedUploadAndVerify(
            capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3])),
            locatorHandle: _testLocator(),
            carrierSource: Object(),
            currentOperationConfirmed: true,
            disposeDownloadedCarrier: (value) => disposed = value,
          ),
      throwsA(
        isA<SecureArtifactCompositionException>().having(
          (error) => error.failure,
          'failure',
          SecureArtifactCompositionFailure.publicRevealMismatch,
        ),
      ),
    );
    expect(disposed, isNotNull);
  });
}

void _registerArtifactUnsafeUrlTest() {
  test('public artifact composition rejects an unsafe URL and cleans local carrier', () async {
    final localCarrier = Object();
    final carrier = _FakeCarrierPort(
      verifyResult: true,
      embeddedCarrier: localCarrier,
    );
    final publicPort = _FakePublicBlobPort(
      Object(),
      uri: Uri.parse('http://public.example/object'),
    );
    Object? disposed;
    await expectLater(
      () =>
          SecureArtifactCompositionService(
            carrierPort: carrier,
            publicBlobPort: publicPort,
          ).embedUploadAndVerify(
            capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2])),
            locatorHandle: _testLocator(),
            carrierSource: Object(),
            currentOperationConfirmed: true,
            disposeEmbeddedCarrier: (value) => disposed = value,
          ),
      throwsA(
        isA<SecureArtifactCompositionException>().having(
          (error) => error.failure,
          'failure',
          SecureArtifactCompositionFailure.invalidRequest,
        ),
      ),
    );
    expect(identical(disposed, localCarrier), isTrue);
  });
}

P2pStegoLocatorHandle _testLocator() => P2pStegoLocatorHandle(
  nativeHandle: Object(),
  binding: Uint8List.fromList(List<int>.filled(32, 7)),
);

Future<BlindMailboxHttpAdapter> _admittedMailboxAdapter(
  BlindMailboxCapability capability,
  http.Client client,
) {
  final verifier = BlindMailboxDeploymentVerifier.withClient(
    _DeploymentAwareMailboxClient(capability, client),
  );
  return verifier.verifyAndCreateAdapter(capability: capability);
}

final class _DeploymentAwareMailboxClient extends http.BaseClient {
  _DeploymentAwareMailboxClient(this.capability, this.delegate);

  final BlindMailboxCapability capability;
  final http.Client delegate;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (request.method == 'GET' && request.url == capability.statusUri()) {
      return Future<http.StreamedResponse>.value(
        http.StreamedResponse(
          const Stream<List<int>>.empty(),
          204,
          headers: <String, String>{
            'x-cvt-mailbox-protocol': '1',
            'x-cvt-mailbox-max-object-bytes': '${capability.bucketBytes}',
            'cache-control': 'no-store',
          },
        ),
      );
    }
    return delegate.send(request);
  }
}

final class _StreamResponseClient extends http.BaseClient {
  _StreamResponseClient(this.handler);

  final Future<http.StreamedResponse> Function(http.BaseRequest) handler;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      handler(request);
}

final class _FakeCarrierPort implements CovertCarrierPort {
  _FakeCarrierPort({
    required this.verifyResult,
    this.embeddedCarrier,
    this.embeddedBytes,
    Uint8List? downloadedBytes,
  }) : downloadedBytes = downloadedBytes ?? Uint8List.fromList(<int>[1, 2]);

  final bool verifyResult;
  final Object? embeddedCarrier;
  final Uint8List? embeddedBytes;
  final Uint8List downloadedBytes;

  @override
  Future<Object> embed({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
  }) async => embeddedCarrier ?? Object();

  @override
  Future<OpaqueDeliveryCapsule> reveal({
    required Object carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    required int maximumAttempts,
    required Duration timeout,
  }) async => OpaqueDeliveryCapsule(
    Uint8List.fromList(
      identical(carrierSource, embeddedCarrier)
          ? (embeddedBytes ?? downloadedBytes)
          : downloadedBytes,
    ),
  );

  @override
  Future<bool> verifyWrittenCarrier(Object carrierSource) async => verifyResult;
}

final class _FakePublicBlobPort implements PublicBlobTransportPort {
  _FakePublicBlobPort(this.downloadedCarrier, {Uri? uri})
    : uri = uri ?? Uri.parse('https://public.example/object');

  final Object downloadedCarrier;
  final Uri uri;
  bool uploadConfirmed = false;
  Object? uploadedCarrier;

  @override
  Future<Uri> upload({
    required Object carrier,
    required bool currentOperationConfirmed,
  }) async {
    uploadConfirmed = currentOperationConfirmed;
    uploadedCarrier = carrier;
    return uri;
  }

  @override
  Future<Object> download({
    required Uri uri,
    required int maximumBytes,
    required Duration timeout,
  }) async => downloadedCarrier;
}

final class _RecordingTransportAdapter implements SecureTransportAdapter {
  _RecordingTransportAdapter(
    this.kind, {
    this.tamperReceipt = false,
    this.capabilityDelay = Duration.zero,
  });

  @override
  final SecureTransportKind kind;
  final bool tamperReceipt;
  final Duration capabilityDelay;
  int sendCalls = 0;
  int cancelCalls = 0;

  @override
  Future<SecureTransportCapability> capability() async {
    if (capabilityDelay > Duration.zero) {
      await Future<void>.delayed(capabilityDelay);
    }
    return SecureTransportCapability(
      kind: kind,
      state: SecureCapabilityState.supported,
      reasonCode: 'recorded',
      maxBytes: SecureCommunicationLimits.maxCapsuleBytes,
    );
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    sendCalls += 1;
    return TransportDispatchReceipt(
      operationId: 'recorded-operation',
      transport: kind,
      accepted: true,
      capsuleDigest: tamperReceipt ? Uint8List(32) : capsule.sha256Digest,
      capsuleLength: capsule.bytes.length,
    );
  }

  @override
  Future<void> cancel(String operationId) async {
    cancelCalls += 1;
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream<SecureTransportProgress>.empty();
}

final class _FakeBleBackend implements SecureBlePlatformAdapter {
  _FakeBleBackend(this.capability);

  final SecureTransportCapability capability;
  List<Uint8List>? sentFrames;
  String? operationId;
  final List<int> progressValues = <int>[];

  @override
  Future<SecureTransportCapability> probeCapability() async => capability;

  @override
  Future<void> sendFrames({
    required String operationId,
    required List<Uint8List> frames,
    required Duration timeout,
    required void Function(int) onProgress,
  }) async {
    this.operationId = operationId;
    sentFrames = frames
        .map((frame) => Uint8List.fromList(frame))
        .toList(growable: false);
    final bytes = frames.fold<int>(0, (sum, frame) => sum + frame.length - 34);
    progressValues.add(bytes);
    onProgress(bytes);
  }

  @override
  Future<void> cancel(String operationId) async {}
}
