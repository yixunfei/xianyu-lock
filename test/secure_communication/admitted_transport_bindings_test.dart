import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_admitted_transport_bindings.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_relay_transport.dart';

void main() {
  _registerResolutionTests();
  _registerLifecycleTests();
}

void _registerResolutionTests() {
  final peerKey = Uint8List.fromList(List.filled(32, 7));

  test('unregistered peer resolves to no adapter at all', () {
    final registry = SecureCommunicationAdmittedEndpointRegistry(
      relayPeers: [_relayPeer(peerKey)],
    );

    // The admitted peer leaf key differs from the configured one, so no
    // adapter may be produced for this pairing.
    final bindings = registry.resolve(
      _Admission(Uint8List.fromList(List.filled(32, 9))),
    );

    expect(bindings.isEmpty, isTrue);
    expect(bindings.direct, isNull);
    expect(bindings.relay, isNull);
    expect(registry.relayPeerCount, 1);
    expect(registry.directPeerCount, 0);
  });

  test('retired TCP direct configuration is rejected before resolution', () {
    expect(
      () => SecureCommunicationAdmittedEndpointRegistry(
        directPeers: [_directPeer(peerKey)],
      ),
      throwsUnsupportedError,
    );
  });

  test('relay without a verification client stays unverified', () async {
    final registry = SecureCommunicationAdmittedEndpointRegistry(
      relayPeers: [_relayPeer(peerKey)],
    );

    final bindings = registry.resolve(_Admission(peerKey));
    final adapter = bindings.relay;
    expect(adapter, isA<SecureRelayHttpAdapter>());

    final capability = await adapter!.capability();
    expect(capability.state.name, 'unverified');
    expect(capability.maxBytes, 0);
  });

  test('duplicate peer registration is rejected', () {
    expect(
      () => SecureCommunicationAdmittedEndpointRegistry(
        relayPeers: [_relayPeer(peerKey), _relayPeer(peerKey)],
      ),
      throwsArgumentError,
    );
  });
}

void _registerLifecycleTests() {
  test('closing bindings closes every closable adapter', () async {
    final peerKey = Uint8List.fromList(List.filled(32, 7));
    final registry = SecureCommunicationAdmittedEndpointRegistry(
      relayPeers: [_relayPeer(peerKey)],
    );

    final bindings = registry.resolve(_Admission(peerKey));
    await bindings.close();

    final capability = await bindings.relay!.capability();
    expect(capability.state.name, 'unavailable');
  });
}

SecureCommunicationConfiguredDirectPeer _directPeer(Uint8List peerKey) =>
    SecureCommunicationConfiguredDirectPeer(
      peerMlsLeafSignatureKey: peerKey,
      host: '127.0.0.1',
      port: 4040,
      sessionToken: Uint8List.fromList(List.filled(16, 1)),
    );

SecureCommunicationConfiguredRelayPeer _relayPeer(Uint8List peerKey) =>
    SecureCommunicationConfiguredRelayPeer(
      peerMlsLeafSignatureKey: peerKey,
      endpoint: Uri.parse('https://relay.example/v1/objects'),
      routeTag: Uint8List.fromList(List.filled(16, 3)),
      bucketBytes: 4096,
    );

final class _Admission implements SecureCommunicationDurableAdmissionHandle {
  _Admission(Uint8List leafKey)
    : _facts = SecureCommunicationDurablePairingFacts.fromNative(
        identityGeneration: 1,
        certificateSerial: 1,
        invitationId: Uint8List.fromList(List.filled(16, 1)),
        invitationDigest: Uint8List.fromList(List.filled(32, 2)),
        admissionId: Uint8List.fromList(List.filled(16, 3)),
        keyPackageReference: Uint8List.fromList(List.filled(32, 4)),
        keyPackageHash: Uint8List.fromList(List.filled(32, 5)),
        rootPublicKey: Uint8List.fromList(List.filled(32, 6)),
        certificateHash: Uint8List.fromList(List.filled(32, 8)),
        mlsLeafSignaturePublicKey: leafKey,
        bindingDigest: Uint8List.fromList(List.filled(32, 9)),
        suiteId: 0x0003,
        trustMethod: 1,
        handleKind: 2,
        verificationFlags: 63,
      );

  final SecureCommunicationDurablePairingFacts _facts;

  @override
  SecureCommunicationDurablePairingFacts get facts => _facts;

  @override
  void dispose() {}
}
