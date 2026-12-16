import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_composition.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

void main() {
  group('secure transport composition', () {
    _registerCapabilityAndReceiptTests();
    _registerLanLifecycleTests();
    _registerFileTests();
  });
}

void _registerCapabilityAndReceiptTests() {
  test(
    'keeps omitted channels fail closed and exposes all concrete kinds',
    () async {
      final registry = SecureCommunicationTransportComposition.create();

      final capabilities = await registry.capabilities();

      expect(
        capabilities.map((value) => value.kind),
        containsAll(<SecureTransportKind>[
          SecureTransportKind.lan,
          SecureTransportKind.ble,
          SecureTransportKind.relay,
          SecureTransportKind.mailbox,
          SecureTransportKind.publicCarrier,
          SecureTransportKind.airGap,
        ]),
      );
      expect(capabilities.every((value) => !value.usable), isTrue);
    },
  );

  test(
    'injected direct adapter is closable through the composition boundary',
    () async {
      final adapter = SecureDirectSocketTransportAdapter(
        endpoint: SecureDirectPeerEndpoint.admitted(
          host: InternetAddress.loopbackIPv4.address,
          port: 1,
          sessionToken: Uint8List.fromList(List.filled(16, 5)),
        ),
      );
      expect(adapter, isA<SecureTransportClosable>());
      await adapter.close();
      final capability = await adapter.capability();
      expect(capability.state, SecureCapabilityState.unavailable);
    },
  );

  test(
    'injected relay adapter is closable through the composition boundary',
    () async {
      final adapter = SecureRelayHttpAdapter.unverified(
        capability: SecureRelayCapability(
          endpoint: Uri.parse('https://relay.example/v1/objects'),
          routeTag: Uint8List.fromList(List.filled(16, 4)),
          bucketBytes: 64,
        ),
      );
      expect(adapter, isA<SecureTransportClosable>());
      await adapter.close();
      final capability = await adapter.capability();
      expect(capability.state, SecureCapabilityState.unavailable);
    },
  );

  test('LAN adapter sends exact capsule and returns a bound receipt', () async {
    final endpoint = _FakeLanEndpoint();
    final adapter = SecureLanTransportAdapter(
      endpoint: endpoint,
      peerCode: 'peer-offer',
    );
    final capsule = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3]));

    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.lan,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
    );

    expect(endpoint.bytes, orderedEquals(<int>[1, 2, 3]));
    expect(endpoint.peerCode, 'peer-offer');
    expect(receipt.transport, SecureTransportKind.lan);
    expect(receipt.capsuleLength, 3);
    expect(receipt.capsuleDigest, orderedEquals(capsule.sha256Digest));
  });
}

void _registerLanLifecycleTests() {
  test('LAN idle budget is enforced from application progress', () async {
    final endpoint = _StalledLanEndpoint();
    final adapter = SecureLanTransportAdapter(
      endpoint: endpoint,
      peerCode: 'peer-offer',
    );
    final future = adapter.sendExact(
      capsule: OpaqueDeliveryCapsule(Uint8List.fromList(<int>[1, 2, 3])),
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.lan,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(milliseconds: 300),
      idleTimeout: const Duration(milliseconds: 30),
    );

    await expectLater(future, throwsA(isA<TimeoutException>()));
    expect(endpoint.cancelCalls, greaterThanOrEqualTo(1));
  });

  test(
    'LAN cancellation reaches the active operation before receipt',
    () async {
      final endpoint = _BlockingLanEndpoint();
      final adapter = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer-offer',
      );
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[4, 5]));
      final operationId = adapter.operationIdFor(capsule);
      final send = adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.lan,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
      );
      await endpoint.started.future;
      await adapter.cancel(operationId);

      await expectLater(
        send,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      expect(endpoint.cancelCalls, 1);
    },
  );

  test('registry exposes a pre-receipt operation for cancellation', () async {
    final endpoint = _BlockingLanEndpoint();
    final adapter = SecureLanTransportAdapter(
      endpoint: endpoint,
      peerCode: 'peer-offer',
    );
    final registry = SecureTransportRegistry(<SecureTransportAdapter>[adapter]);
    final capsule = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[7, 8]));
    final operationId = adapter.operationIdFor(capsule);
    final send = registry.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.lan,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
    );
    await endpoint.started.future;
    await registry.cancel(operationId);

    await expectLater(send, throwsA(isA<SecureTransportCancelledException>()));
    expect(endpoint.cancelCalls, 1);
  });
}

void _registerFileTests() {
  test('atomic file target leaves no temporary file after commit', () async {
    final directory = await Directory.systemTemp.createTemp('cvt-transport-');
    addTearDown(() => directory.delete(recursive: true));
    final destination =
        '${directory.path}${Platform.pathSeparator}message.cvtcomm';
    final target = AtomicSecureFileDeliveryTarget(destinationPath: destination);
    final adapter = SecureFileTransportAdapter(target: target);
    final capsule = OpaqueDeliveryCapsule(Uint8List.fromList(<int>[4, 5, 6]));

    final receipt = await adapter.sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.airGap,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
    );

    expect(receipt.accepted, isTrue);
    expect(
      await File(destination).readAsBytes(),
      orderedEquals(<int>[4, 5, 6]),
    );
    expect(
      (await directory.list().toList()).where(
        (entry) => entry.path.endsWith('.tmp'),
      ),
      isEmpty,
    );
  });
}

final class _FakeLanEndpoint implements CommunicationLanEndpoint {
  Uint8List? bytes;
  String? peerCode;

  @override
  String get connectionCode => 'local-offer';

  @override
  CommunicationLanStatus status({String? peerCode}) =>
      const CommunicationLanStatus(
        queued: 0,
        remaining: Duration(seconds: 10),
        discovering: false,
        matchingPeers: 0,
      );

  @override
  Future<void> discover() async {}

  @override
  Future<void> sendExact(Uint8List ciphertext, String peerCode) async {
    bytes = Uint8List.fromList(ciphertext);
    this.peerCode = peerCode;
  }

  @override
  Uint8List? take() => null;

  @override
  void close() {}
}

final class _StalledLanEndpoint
    implements
        CommunicationLanEndpoint,
        CommunicationLanEndpointLifecycleProvider {
  int cancelCalls = 0;
  final Completer<void> pending = Completer<void>();

  @override
  String get connectionCode => 'local-offer';

  @override
  CommunicationLanStatus status({String? peerCode}) =>
      const CommunicationLanStatus(
        queued: 0,
        remaining: Duration(seconds: 10),
        discovering: false,
        matchingPeers: 0,
      );

  @override
  Future<void> discover() async {}

  @override
  Future<void> sendExact(Uint8List ciphertext, String peerCode) =>
      pending.future;

  @override
  Future<void> sendExactWithProgress(
    Uint8List ciphertext,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) => pending.future;

  @override
  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async => cancelCalls++;

  @override
  Uint8List? take() => null;

  @override
  void close() {}
}

final class _BlockingLanEndpoint
    implements
        CommunicationLanEndpoint,
        CommunicationLanEndpointLifecycleProvider {
  int cancelCalls = 0;
  final Completer<void> started = Completer<void>();
  final Completer<void> pending = Completer<void>();

  @override
  String get connectionCode => 'local-offer';

  @override
  CommunicationLanStatus status({String? peerCode}) =>
      const CommunicationLanStatus(
        queued: 0,
        remaining: Duration(seconds: 10),
        discovering: false,
        matchingPeers: 0,
      );

  @override
  Future<void> discover() async {}

  @override
  Future<void> sendExact(Uint8List ciphertext, String peerCode) =>
      pending.future;

  @override
  Future<void> sendExactWithProgress(
    Uint8List ciphertext,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) {
    started.complete();
    return pending.future;
  }

  @override
  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async => cancelCalls++;

  @override
  Uint8List? take() => null;

  @override
  void close() {}
}
