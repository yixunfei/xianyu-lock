import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import '../../application/communication_rendezvous_ports.dart';
import '../../application/communication_rendezvous_configuration.dart';
import 'secure_mailbox_exchange.dart';
import 'secure_mailbox_http_helpers.dart';
import 'secure_mailbox_models.dart';
import 'secure_mailbox_pinned_client.dart';

final class SecureCommunicationRendezvousException implements Exception {
  const SecureCommunicationRendezvousException(this.statusCode);
  final int statusCode;
  @override
  String toString() => 'Rendezvous request failed ($statusCode).';
}

final class SecureCommunicationRendezvousClient
    implements CommunicationRendezvousPort {
  SecureCommunicationRendezvousClient._(
    this.endpoint,
    this._client, {
    required this._ownsClient,
  });

  factory SecureCommunicationRendezvousClient.pinned({
    required Uri endpoint,
    required List<Uint8List> trustAnchorsPem,
    Duration connectionTimeout = const Duration(seconds: 10),
  }) {
    _validateEndpoint(endpoint);
    return SecureCommunicationRendezvousClient._(
      endpoint,
      createSecureMailboxPinnedClient(
        trustAnchorsPem: trustAnchorsPem,
        connectionTimeout: connectionTimeout,
      ),
      ownsClient: true,
    );
  }

  @visibleForTesting
  factory SecureCommunicationRendezvousClient.withClient({
    required Uri endpoint,
    required http.Client client,
  }) {
    _validateEndpoint(endpoint);
    return SecureCommunicationRendezvousClient._(
      endpoint,
      client,
      ownsClient: false,
    );
  }

  final Uri endpoint;
  final http.Client _client;
  final bool _ownsClient;
  bool _closed = false;
  final _active = <SecureMailboxExchange>{};
  final _cancelEvents = StreamController<void>.broadcast(sync: true);
  int _cancelGeneration = 0;
  // A single room is retired once. Both the transport and its controller
  // may observe the same failure, even after the deletion budget expired.
  final _cleanup = Expando<Future<void>>();
  static const _maxOfferBytes = 4096;

  @override
  Future<CommunicationRendezvousRoom> createRoom({
    required Uint8List bindingDigest,
    Duration lifetime = const Duration(seconds: 120),
  }) async {
    _ensureOpen();
    if (lifetime.inSeconds < 1 || lifetime > const Duration(seconds: 120)) {
      throw ArgumentError.value(lifetime, 'lifetime');
    }
    if (bindingDigest.length != 32 ||
        bindingDigest.every((byte) => byte == 0)) {
      throw ArgumentError.value(bindingDigest, 'bindingDigest');
    }
    final expectedDigest = _base64Url(bindingDigest);
    final body = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'ttl': lifetime.inSeconds,
          'bindingDigest': expectedDigest,
        }),
      ),
    );
    final response = await _request(
      'POST',
      endpoint.replace(path: '${_basePath(endpoint.path)}/rooms'),
      body: body,
      headers: const {
        'content-type': 'application/json',
        'accept': 'application/json',
        'accept-encoding': 'identity',
        'cache-control': 'no-store',
      },
      maximumBytes: 2048,
      timeout: const Duration(seconds: 10),
      exactBytes: null,
    );
    try {
      if (response.statusCode != 201) {
        throw SecureCommunicationRendezvousException(response.statusCode);
      }
      final raw = jsonDecode(utf8.decode(response.body));
      if (raw is! Map<String, dynamic> ||
          raw.length != 6 ||
          raw['version'] is! int ||
          raw['version'] != 1 ||
          raw['route'] is! String ||
          raw['creatorToken'] is! String ||
          raw['peerToken'] is! String ||
          raw['bindingDigest'] != expectedDigest ||
          raw['expires'] is! int ||
          (raw['expires'] as int) <= 0 ||
          (raw['expires'] as int) > 8640000000000) {
        throw const FormatException('Invalid rendezvous room response.');
      }
      final expires = DateTime.fromMillisecondsSinceEpoch(
        (raw['expires'] as int) * 1000,
        isUtc: true,
      );
      if (expires.isAfter(
        DateTime.now().add(
          lifetime + CommunicationRendezvousRoom.clockSkewTolerance,
        ),
      )) {
        throw const FormatException('Invalid rendezvous room lifetime.');
      }
      return CommunicationRendezvousRoom(
        endpoint: endpoint,
        route: raw['route'] as String,
        creatorToken: raw['creatorToken'] as String,
        peerToken: raw['peerToken'] as String,
        bindingDigest: _decodeBase64(raw['bindingDigest'] as String, 32),
        expiresAt: expires,
        creator: true,
      );
    } on ArgumentError {
      throw const FormatException('Invalid rendezvous room response.');
    } finally {
      wipeSensitiveListBestEffort(response.body);
    }
  }

  @override
  Future<void> publishOffer(
    CommunicationRendezvousRoom room,
    Uint8List signedOffer,
  ) async {
    _ensureRoom(room);
    if (signedOffer.isEmpty || signedOffer.length > _maxOfferBytes) {
      throw ArgumentError.value(signedOffer.length, 'signedOffer.length');
    }
    final response = await _request(
      'PUT',
      room.offerUri(),
      body: signedOffer,
      headers: {
        ..._authHeaders(room.token),
        'content-type': 'application/octet-stream',
        'x-cvt-binding-digest': _base64Url(room.bindingDigest),
      },
      maximumBytes: 128,
      timeout: _roomBudget(room, const Duration(seconds: 15)),
      exactBytes: 0,
    );
    _checkExistingRoom(response);
    _discardStatus(response, 204);
    _ensureRoom(room);
  }

  @override
  Future<Uint8List?> readPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 15),
    Future<void>? cancellation,
  }) async {
    _ensureRoom(room);
    if (timeout <= Duration.zero || timeout > const Duration(seconds: 15)) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    final response = await _request(
      'GET',
      room.offerUri(),
      headers: {
        ..._authHeaders(room.token),
        'x-cvt-binding-digest': _base64Url(room.bindingDigest),
      },
      maximumBytes: _maxOfferBytes,
      timeout: _roomBudget(room, timeout),
      exactBytes: null,
      cancellation: cancellation,
    );
    _checkExistingRoom(response);
    try {
      _ensureRoom(room);
      if (response.statusCode == 204) return null;
      if (response.statusCode != 200 || response.body.isEmpty) {
        throw SecureCommunicationRendezvousException(response.statusCode);
      }
      return Uint8List.fromList(response.body);
    } finally {
      wipeSensitiveListBestEffort(response.body);
    }
  }

  @override
  Future<Uint8List> waitForPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 30),
    Future<void>? cancellation,
  }) async {
    if (timeout <= Duration.zero || timeout > const Duration(minutes: 2)) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    _ensureRoom(room);
    final clock = Stopwatch()..start();
    final generation = _cancelGeneration;
    var pollInterval = const Duration(seconds: 1);
    try {
      while (true) {
        _ensureGeneration(generation);
        final remaining = timeout - clock.elapsed;
        if (remaining <= Duration.zero) {
          throw const SecureCommunicationRendezvousException(408);
        }
        Uint8List? offer;
        try {
          offer = await readPeerOffer(
            room,
            timeout: remaining < const Duration(seconds: 15)
                ? remaining
                : const Duration(seconds: 15),
            cancellation: cancellation,
          );
        } on SecureMailboxException catch (error) {
          if (error.code != SecureMailboxFailureCode.timeout) rethrow;
          _ensureRoom(room);
          throw const SecureCommunicationRendezvousException(408);
        }
        if (clock.elapsed >= timeout) {
          wipeSensitiveListBestEffort(offer);
          throw const SecureCommunicationRendezvousException(408);
        }
        _ensureGeneration(generation);
        if (offer != null) return offer;
        final rest = _roomBudget(room, timeout - clock.elapsed);
        await _pollDelay(
          rest < pollInterval ? rest : pollInterval,
          generation,
          cancellation,
        );
        pollInterval = Duration(
          seconds: (pollInterval.inSeconds * 2).clamp(1, 4),
        );
      }
    } on Object {
      // A failed read is not replayed: the service may already have consumed it.
      // Cleanup has its own bounded two-second budget; TTL remains authoritative
      // when deletion cannot be confirmed. Never claim remote deletion on error.
      try {
        await closeRoom(room);
      } on Object {
        /* Preserve the original timeout/cancellation/failure. */
      }
      rethrow;
    }
  }

  Future<void> _pollDelay(
    Duration duration,
    int generation,
    Future<void>? cancellation,
  ) async {
    final elapsed = Completer<bool>();
    final timer = Timer(duration, () => elapsed.complete(false));
    final subscription = _cancelEvents.stream.listen((_) {
      if (!elapsed.isCompleted) elapsed.complete(true);
    });
    try {
      _ensureGeneration(generation);
      final aborted = await Future.any<bool>([
        elapsed.future,
        if (cancellation != null) cancellation.then((_) => true),
      ]);
      if (aborted) {
        throw const SecureMailboxException(SecureMailboxFailureCode.cancelled);
      }
      _ensureOpen();
    } finally {
      timer.cancel();
      await subscription.cancel();
    }
  }

  @override
  Future<void> closeRoom(CommunicationRendezvousRoom room) {
    return _cleanup[room] ??= _deleteRoom(room);
  }

  Future<void> _deleteRoom(CommunicationRendezvousRoom room) async {
    _ensureRoom(room);
    final response = await _request(
      'DELETE',
      room.roomsUri().replace(
        path: '${_basePath(room.endpoint.path)}/rooms/${room.route}',
      ),
      headers: _authHeaders(room.token),
      maximumBytes: 128,
      timeout: const Duration(seconds: 2),
      exactBytes: 0,
    );
    if (response.statusCode == 404 || response.statusCode == 410) {
      wipeSensitiveListBestEffort(response.body);
      return;
    }
    _discardStatus(response, 204);
  }

  @override
  void cancelPending() {
    _cancelGeneration++;
    if (!_cancelEvents.isClosed) _cancelEvents.add(null);
    for (final exchange in List<SecureMailboxExchange>.of(_active)) {
      unawaited(exchange.cancel());
    }
  }

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    cancelPending();
    unawaited(_cancelEvents.close());
    if (_ownsClient) _client.close();
  }

  Future<SecureMailboxResponse> _request(
    String method,
    Uri uri, {
    Uint8List? body,
    required Map<String, String> headers,
    required int maximumBytes,
    required Duration timeout,
    required int? exactBytes,
    Future<void>? cancellation,
  }) async {
    _ensureOpen();
    if (_active.length >= 8) {
      throw const SecureCommunicationRendezvousException(429);
    }
    final exchange = SecureMailboxExchange();
    final generation = _cancelGeneration;
    _active.add(exchange);
    try {
      final response = await exchange.run(
        persistentConnection: true,
        client: _client,
        method: method,
        uri: uri,
        timeout: timeout,
        idleTimeout: boundedSecureMailboxIdleTimeout(timeout),
        headers: headers,
        body: body,
        maximumBytes: maximumBytes,
        exactBytes: (response) {
          if (exactBytes != null) return exactBytes;
          if (response.statusCode != 200 && response.statusCode != 201) {
            return null;
          }
          final length = response.headers['content-length'];
          final parsed = length == null
              ? null
              : parseSecureMailboxContentLength(length);
          if (parsed == null) {
            throw const SecureMailboxException(
              SecureMailboxFailureCode.invalidResponse,
            );
          }
          return parsed;
        },
        validate: (_) {},
        cancellation: cancellation,
      );
      try {
        _ensureGeneration(generation);
        return response;
      } on Object {
        wipeSensitiveListBestEffort(response.body);
        rethrow;
      }
    } finally {
      _active.remove(exchange);
    }
  }

  Duration _roomBudget(CommunicationRendezvousRoom room, Duration budget) {
    _ensureRoom(room);
    final remaining = room.expiresAt.difference(DateTime.now());
    if (budget <= Duration.zero) {
      throw const SecureCommunicationRendezvousException(408);
    }
    if (remaining <= Duration.zero) {
      throw const SecureCommunicationRendezvousException(410);
    }
    return remaining < budget ? remaining : budget;
  }

  void _ensureGeneration(int generation) {
    if (_closed || generation != _cancelGeneration) {
      throw const SecureMailboxException(SecureMailboxFailureCode.cancelled);
    }
  }

  Map<String, String> _authHeaders(String token) => {
    'authorization': 'Bearer $token',
    'accept-encoding': 'identity',
    'cache-control': 'no-store',
  };

  void _checkExistingRoom(SecureMailboxResponse response) {
    if (response.statusCode == 404 || response.statusCode == 410) {
      wipeSensitiveListBestEffort(response.body);
      throw const SecureCommunicationRendezvousException(410);
    }
  }

  void _discardStatus(SecureMailboxResponse response, int expected) {
    try {
      if (response.statusCode != expected) {
        throw SecureCommunicationRendezvousException(response.statusCode);
      }
    } finally {
      wipeSensitiveListBestEffort(response.body);
    }
  }

  void _ensureRoom(CommunicationRendezvousRoom room) {
    _ensureOpen();
    if (room.endpoint != endpoint || !room.expiresAt.isAfter(DateTime.now())) {
      throw const SecureCommunicationRendezvousException(410);
    }
  }

  void _ensureOpen() {
    if (_closed) throw const SecureCommunicationRendezvousException(410);
  }

  static String _basePath(String path) {
    final value = path.endsWith('/')
        ? path.substring(0, path.length - 1)
        : path;
    if (value.isEmpty) return '';
    return value;
  }

  static String _base64Url(Uint8List bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  static Uint8List _decodeBase64(String value, int length) {
    if (value.isEmpty || value.contains('=')) {
      throw const FormatException('Invalid rendezvous digest.');
    }
    try {
      final padded = '$value${'=' * ((4 - value.length % 4) % 4)}';
      final bytes = base64Url.decode(padded);
      if (bytes.length != length || _base64Url(bytes) != value) {
        throw const FormatException('Invalid rendezvous digest.');
      }
      return Uint8List.fromList(bytes);
    } on FormatException {
      rethrow;
    } on Object {
      throw const FormatException('Invalid rendezvous digest.');
    }
  }

  static void _validateEndpoint(Uri value) {
    if (value.scheme.toLowerCase() != 'https' ||
        value.host.isEmpty ||
        value.userInfo.isNotEmpty ||
        CommunicationRendezvousConfiguration.hasExplicitPort(value) ||
        value.query.isNotEmpty ||
        value.fragment.isNotEmpty ||
        value.pathSegments.any(
          (segment) => segment.isEmpty || segment == '..',
        ) ||
        value.pathSegments.isEmpty ||
        value.pathSegments.last != 'v1') {
      throw ArgumentError.value(value, 'endpoint');
    }
  }
}
