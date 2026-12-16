import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../application/durable_pairing_ports.dart';
import 'secure_relay_transport.dart';
import 'secure_transport_registry.dart';

/// Concrete network adapters admitted by one trusted pairing handle.
///
/// Adapter resolution is defined in this library so the application layer never
/// imports transport infrastructure directly.
final class SecureCommunicationAdmittedTransportBindings {
  const SecureCommunicationAdmittedTransportBindings({this.direct, this.relay});

  final SecureTransportAdapter? direct;
  final SecureTransportAdapter? relay;

  bool get isEmpty => direct == null && relay == null;

  Future<void> close() async {
    Object? firstError;
    for (final adapter in <SecureTransportAdapter?>[direct, relay]) {
      if (adapter case final SecureTransportClosable closable) {
        try {
          await closable.close();
        } on Object catch (error) {
          firstError ??= error;
        }
      }
    }
    if (firstError is Object) throw firstError;
  }
}

typedef SecureCommunicationAdmittedTransportFactory =
    SecureCommunicationAdmittedTransportBindings Function(
      SecureCommunicationDurableAdmissionHandle admission,
    );

/// Descriptor for a retired plaintext TCP route. Registration rejects it;
/// supported Direct transport is provided by the native QUIC/TLS endpoint.
final class SecureCommunicationConfiguredDirectPeer {
  SecureCommunicationConfiguredDirectPeer({
    required Uint8List peerMlsLeafSignatureKey,
    required this.host,
    required this.port,
    required Uint8List sessionToken,
  }) : _peerKey = Uint8List.fromList(peerMlsLeafSignatureKey) {
    if (_peerKey.length != 32 ||
        _peerKey.every((byte) => byte == 0) ||
        host.isEmpty ||
        port <= 0 ||
        port > 65535 ||
        sessionToken.isEmpty ||
        sessionToken.length > 256) {
      throw ArgumentError('Configured direct peer is invalid.');
    }
  }

  final Uint8List _peerKey;
  final String host;
  final int port;

  Uint8List get peerMlsLeafSignatureKey => Uint8List.fromList(_peerKey);
}

/// One relay deployment registered locally for a specific trusted peer.
final class SecureCommunicationConfiguredRelayPeer {
  SecureCommunicationConfiguredRelayPeer({
    required Uint8List peerMlsLeafSignatureKey,
    required this.endpoint,
    required Uint8List routeTag,
    required this.bucketBytes,
  }) : _peerKey = Uint8List.fromList(peerMlsLeafSignatureKey),
       _routeTag = Uint8List.fromList(routeTag) {
    if (_peerKey.length != 32 || _peerKey.every((byte) => byte == 0)) {
      throw ArgumentError('Configured relay peer key is invalid.');
    }
    // Reuse the relay capability validator so an unusable deployment cannot be
    // registered and then surface as a runtime dispatch failure.
    SecureRelayCapability(
      endpoint: endpoint,
      routeTag: _routeTag,
      bucketBytes: bucketBytes,
    );
  }

  final Uint8List _peerKey;
  final Uint8List _routeTag;
  final Uri endpoint;
  final int bucketBytes;

  Uint8List get peerMlsLeafSignatureKey => Uint8List.fromList(_peerKey);

  SecureRelayCapability capability() => SecureRelayCapability(
    endpoint: endpoint,
    routeTag: _routeTag,
    bucketBytes: bucketBytes,
  );
}

/// Locally configured peer endpoints keyed by admitted peer identity.
///
/// Resolution repeats the admission facts and refuses any peer that this device
/// did not configure. A missing entry is a closed failure, never a fallback to
/// an unverified adapter.
final class SecureCommunicationAdmittedEndpointRegistry {
  SecureCommunicationAdmittedEndpointRegistry({
    Iterable<SecureCommunicationConfiguredDirectPeer> directPeers = const [],
    Iterable<SecureCommunicationConfiguredRelayPeer> relayPeers = const [],
    this.relayClientFactory,
  }) : _direct = _indexDirect(directPeers),
       _relay = _indexRelay(relayPeers);

  final Map<String, SecureCommunicationConfiguredDirectPeer> _direct;
  final Map<String, SecureCommunicationConfiguredRelayPeer> _relay;

  /// A relay deployment is only usable through a verification-owning client.
  /// Without one the relay adapter stays unverified and cannot dispatch.
  final http.Client Function(SecureCommunicationConfiguredRelayPeer peer)?
  relayClientFactory;

  int get directPeerCount => _direct.length;
  int get relayPeerCount => _relay.length;

  SecureCommunicationAdmittedTransportBindings resolve(
    SecureCommunicationDurableAdmissionHandle admission,
  ) {
    final facts = admission.facts;
    if (facts.kind != SecureCommunicationDurablePairingKind.admission) {
      throw ArgumentError.value(admission, 'admission');
    }
    final key = _key(facts.mlsLeafSignaturePublicKey);
    final relay = _relay[key];
    final clientFactory = relayClientFactory;
    return SecureCommunicationAdmittedTransportBindings(
      relay: relay == null
          ? null
          : (clientFactory == null
                ? SecureRelayHttpAdapter.unverified(
                    capability: relay.capability(),
                  )
                : SecureRelayHttpAdapter.verified(
                    capability: relay.capability(),
                    client: clientFactory(relay),
                  )),
    );
  }

  static Map<String, SecureCommunicationConfiguredDirectPeer> _indexDirect(
    Iterable<SecureCommunicationConfiguredDirectPeer> peers,
  ) {
    if (peers.isNotEmpty) {
      throw UnsupportedError('direct_plain_tcp_retired');
    }
    return const {};
  }

  static Map<String, SecureCommunicationConfiguredRelayPeer> _indexRelay(
    Iterable<SecureCommunicationConfiguredRelayPeer> peers,
  ) {
    final indexed = <String, SecureCommunicationConfiguredRelayPeer>{};
    for (final peer in peers) {
      final key = _key(peer.peerMlsLeafSignatureKey);
      if (indexed.containsKey(key)) {
        throw ArgumentError('Duplicate configured relay peer.');
      }
      indexed[key] = peer;
    }
    return Map<String, SecureCommunicationConfiguredRelayPeer>.unmodifiable(
      indexed,
    );
  }

  static String _key(Uint8List value) {
    if (value.length != 32 || value.every((byte) => byte == 0)) {
      throw ArgumentError.value(value.length, 'peerKey.length');
    }
    return value.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
  }
}
