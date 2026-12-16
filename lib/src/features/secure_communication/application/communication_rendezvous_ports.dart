import 'dart:convert';
import 'dart:typed_data';

import 'communication_rendezvous_configuration.dart';
import 'durable_pairing_ports.dart';

abstract interface class CommunicationRendezvousPort {
  Future<CommunicationRendezvousRoom> createRoom({
    required Uint8List bindingDigest,
    Duration lifetime = const Duration(seconds: 120),
  });
  Future<void> publishOffer(
    CommunicationRendezvousRoom room,
    Uint8List signedOffer,
  );
  Future<Uint8List?> readPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 15),
    Future<void>? cancellation,
  });
  Future<Uint8List> waitForPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 30),
    Future<void>? cancellation,
  });
  Future<void> closeRoom(CommunicationRendezvousRoom room);

  /// Aborts active requests and polling delays without closing the reusable port.
  void cancelPending();
  void close();
}

/// Creates a rendezvous room after the caller has obtained a common session
/// binding from the native direct endpoint. The admission still proves that
/// the page owns an admitted session; the common binding correlates both peers.
extension CommunicationRendezvousAdmissionPort on CommunicationRendezvousPort {
  Future<CommunicationRendezvousRoom> createRoomForSession({
    required SecureCommunicationDurableAdmissionHandle admission,
    required Uint8List sessionBinding,
    Duration lifetime = const Duration(seconds: 120),
  }) {
    final facts = admission.facts;
    if (facts.kind != SecureCommunicationDurablePairingKind.admission ||
        sessionBinding.length != 32 ||
        sessionBinding.every((byte) => byte == 0)) {
      throw ArgumentError.value(admission, 'admission');
    }
    return createRoom(bindingDigest: sessionBinding, lifetime: lifetime);
  }
}

final class CommunicationRendezvousRoom {
  /// Tolerates a modest positive clock skew between the rendezvous service
  /// and this device; the server expiry remains the authoritative lifetime.
  static const clockSkewTolerance = Duration(seconds: 30);
  static const maximumLifetime = Duration(seconds: 150);

  CommunicationRendezvousRoom({
    required this.endpoint,
    required this.route,
    this.creatorToken,
    required this.peerToken,
    required Uint8List bindingDigest,
    required this.expiresAt,
    required bool creator,
  }) : _token = creator ? (creatorToken ?? '') : peerToken,
       bindingDigest = Uint8List.fromList(bindingDigest).asUnmodifiableView() {
    if (!_canonical(route, 16) ||
        (creator && !_canonical(creatorToken ?? '', 32)) ||
        (!creator && creatorToken != null && !_canonical(creatorToken!, 32)) ||
        !_canonical(peerToken, 32) ||
        endpoint.scheme.toLowerCase() != 'https' ||
        endpoint.host.isEmpty ||
        endpoint.userInfo.isNotEmpty ||
        CommunicationRendezvousConfiguration.hasExplicitPort(endpoint) ||
        endpoint.query.isNotEmpty ||
        endpoint.fragment.isNotEmpty ||
        endpoint.pathSegments.isEmpty ||
        endpoint.pathSegments.last != 'v1' ||
        !expiresAt.isAfter(DateTime.now()) ||
        expiresAt.isAfter(DateTime.now().add(maximumLifetime)) ||
        this.bindingDigest.length != 32 ||
        this.bindingDigest.every((byte) => byte == 0)) {
      throw ArgumentError('Invalid rendezvous room credentials.');
    }
  }

  /// Creates the peer-side view with only the peer capability.
  ///
  /// The creator token must never be delivered merely to let a peer publish
  /// or read its own offer. Both native endpoints derive the common session
  /// digest; directional admission digests are not compared.
  factory CommunicationRendezvousRoom.peer({
    required Uri endpoint,
    required String route,
    required String peerToken,
    required Uint8List bindingDigest,
    required DateTime expiresAt,
  }) => CommunicationRendezvousRoom(
    endpoint: endpoint,
    route: route,
    peerToken: peerToken,
    bindingDigest: bindingDigest,
    expiresAt: expiresAt,
    creator: false,
  );

  final Uri endpoint;
  final String route;

  /// Present only on the creator side; the peer never needs this capability.
  final String? creatorToken;
  final String peerToken;
  final DateTime expiresAt;
  final Uint8List bindingDigest;
  final String _token;

  String get token => _token;

  Uri offerUri() {
    final base = endpoint.path.endsWith('/')
        ? endpoint.path.substring(0, endpoint.path.length - 1)
        : endpoint.path;
    return endpoint.replace(path: '$base/rooms/$route/offer');
  }

  Uri roomsUri() {
    final base = endpoint.path.endsWith('/')
        ? endpoint.path.substring(0, endpoint.path.length - 1)
        : endpoint.path;
    return endpoint.replace(path: '$base/rooms');
  }

  static bool _canonical(String value, int bytes) {
    if (value.isEmpty || value.contains('=')) return false;
    try {
      final padded = '$value${'=' * ((4 - value.length % 4) % 4)}';
      final decoded = base64Url.decode(padded);
      return decoded.length == bytes &&
          base64Url.encode(decoded).replaceAll('=', '') == value &&
          decoded.any((byte) => byte != 0);
    } on Object {
      return false;
    }
  }
}

/// Short-lived credentials that a creator may deliver through an already
/// authenticated session. The creator token is deliberately excluded.
final class CommunicationRendezvousPeerCredentials {
  CommunicationRendezvousPeerCredentials({
    required this.endpoint,
    required this.route,
    required this.peerToken,
    required Uint8List bindingDigest,
    required this.expiresAt,
  }) : bindingDigest = Uint8List.fromList(bindingDigest).asUnmodifiableView() {
    final room = CommunicationRendezvousRoom.peer(
      endpoint: endpoint,
      route: route,
      peerToken: peerToken,
      bindingDigest: this.bindingDigest,
      expiresAt: expiresAt,
    );
    if (room.creatorToken != null || room.token != peerToken) {
      throw ArgumentError('Invalid peer credentials.');
    }
  }

  factory CommunicationRendezvousPeerCredentials.fromRoom(
    CommunicationRendezvousRoom room,
  ) {
    if (room.creatorToken == null) {
      throw ArgumentError.value(room, 'room');
    }
    return CommunicationRendezvousPeerCredentials(
      endpoint: room.endpoint,
      route: room.route,
      peerToken: room.peerToken,
      bindingDigest: room.bindingDigest,
      expiresAt: room.expiresAt,
    );
  }

  final Uri endpoint;
  final String route;
  final String peerToken;
  final Uint8List bindingDigest;
  final DateTime expiresAt;

  CommunicationRendezvousRoom openRoom() => CommunicationRendezvousRoom.peer(
    endpoint: endpoint,
    route: route,
    peerToken: peerToken,
    bindingDigest: bindingDigest,
    expiresAt: expiresAt,
  );

  /// Encodes only bounded public route metadata and the peer capability.
  String encode() {
    final value = jsonEncode({
      'version': 1,
      'endpoint': endpoint.toString(),
      'route': route,
      'peerToken': peerToken,
      'bindingDigest': base64Url.encode(bindingDigest).replaceAll('=', ''),
      'expires': expiresAt.toUtc().millisecondsSinceEpoch ~/ 1000,
    });
    if (value.length > 4096) {
      throw StateError('Peer credentials are oversized.');
    }
    return value;
  }

  static CommunicationRendezvousPeerCredentials decode(String encoded) {
    if (encoded.isEmpty || encoded.length > 4096) {
      throw const FormatException('Invalid rendezvous peer credentials.');
    }
    try {
      final raw = jsonDecode(encoded);
      if (raw is! Map<String, dynamic> ||
          raw.length != 6 ||
          raw['version'] != 1 ||
          raw['endpoint'] is! String ||
          raw['route'] is! String ||
          raw['peerToken'] is! String ||
          raw['bindingDigest'] is! String ||
          raw['expires'] is! int) {
        throw const FormatException('Invalid rendezvous peer credentials.');
      }
      final digest = _decodeDigest(raw['bindingDigest'] as String);
      final expires = DateTime.fromMillisecondsSinceEpoch(
        (raw['expires'] as int) * 1000,
        isUtc: true,
      );
      return CommunicationRendezvousPeerCredentials(
        endpoint: Uri.parse(raw['endpoint'] as String),
        route: raw['route'] as String,
        peerToken: raw['peerToken'] as String,
        bindingDigest: digest,
        expiresAt: expires,
      );
    } on FormatException {
      rethrow;
    } on Object {
      throw const FormatException('Invalid rendezvous peer credentials.');
    }
  }

  static Uint8List _decodeDigest(String value) {
    if (value.isEmpty || value.contains('=')) {
      throw const FormatException('Invalid rendezvous binding digest.');
    }
    try {
      final padded = '$value${'=' * ((4 - value.length % 4) % 4)}';
      final bytes = base64Url.decode(padded);
      if (bytes.length != 32 ||
          base64Url.encode(bytes).replaceAll('=', '') != value) {
        throw const FormatException('Invalid rendezvous binding digest.');
      }
      return Uint8List.fromList(bytes);
    } on FormatException {
      rethrow;
    } on Object {
      throw const FormatException('Invalid rendezvous binding digest.');
    }
  }
}
