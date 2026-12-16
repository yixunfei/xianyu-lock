import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../application/public_card_invitation_reception.dart';
import '../../application/public_contact_card_catalog.dart';
import '../../domain/online_card_service.dart';
import 'secure_mailbox_exchange.dart';
import 'secure_mailbox_models.dart';
import 'secure_mailbox_pinned_client.dart';
import 'online_card_work.dart';

/// Bounded HTTP with pinned trust, no redirects, ambient proxy or compression.
final class OnlineCardClient implements PublicCardInvitationConnection {
  OnlineCardClient(
    OnlineCardService service, {
    this.receiverToken,
    this.expiresAtSlot,
  }) : service = service,
       _client = createSecureMailboxPinnedClient(
         trustAnchorsPem: [service.certificatePem],
         connectionTimeout: const Duration(seconds: 5),
       );

  OnlineCardClient.withClient(
    this.service,
    http.Client client, {
    this.receiverToken,
    this.expiresAtSlot,
  }) : _client = client;
  final OnlineCardService service;
  final String? receiverToken;
  final int? expiresAtSlot;
  final http.Client _client;
  SecureMailboxExchange? _exchange;
  bool _closed = false;
  final _closedSignal = Completer<void>();

  Map<String, String> get _authorization {
    final token = receiverToken;
    if (token == null || !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(token)) {
      throw StateError('Receiver capability unavailable.');
    }
    return {'authorization': 'Bearer $token'};
  }

  Future<SecureMailboxResponse> _request(
    String method,
    String path, {
    Map<String, String> headers = const {},
    Uint8List? body,
    Duration timeout = const Duration(seconds: 10),
    required Set<int> statuses,
  }) async {
    if (_closed || _exchange != null) {
      throw StateError('Online card client unavailable.');
    }
    final exchange = _exchange = SecureMailboxExchange();
    try {
      return await exchange.run(
        client: _client,
        method: method,
        uri: Uri.parse('${service.endpoint}$path'),
        timeout: timeout,
        idleTimeout: timeout < const Duration(seconds: 5)
            ? timeout
            : const Duration(seconds: 5),
        headers: {
          'accept-encoding': 'identity',
          'cache-control': 'no-store',
          ...headers,
        },
        body: body,
        maximumBytes: 256 * 1024,
        validate: (response) {
          if (response.statusCode == 200 && response.contentLength == null) {
            throw const FormatException("Missing exact return length.");
          }
          if (!statuses.contains(response.statusCode)) {
            throw SecureMailboxException(
              SecureMailboxFailureCode.rejected,
              statusCode: response.statusCode,
            );
          }
        },
        exactBytes: (response) =>
            response.statusCode == 200 ? response.contentLength : 0,
      );
    } finally {
      _exchange = null;
    }
  }

  Future<void> provision(DurablePublicContactCard card) async {
    if (expiresAtSlot != card.expiresAtSlot) {
      throw StateError('Provisioning requires the signed card expiry.');
    }
    final metadata = {
      'routes': [
        for (final entry in card.entries) _route(entry.binding.routeTag),
      ],
      'expires': card.expiresAtSlot * 60,
    };
    final challenge = await _request(
      'POST',
      '/challenge',
      headers: {..._authorization, 'content-type': 'application/json'},
      body: Uint8List.fromList(utf8.encode(jsonEncode(metadata))),
      statuses: {200},
    );
    final work =
        jsonDecode(utf8.decode(challenge.body)) as Map<String, dynamic>;
    final nonce = await OnlineCardWork.solve(
      work,
      cancelled: _closedSignal.future,
    );
    final body = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          ...metadata,
          'challenge': work['challenge'],
          'nonce': nonce,
        }),
      ),
    );
    await _request(
      'POST',
      '/entries',
      headers: {..._authorization, 'content-type': 'application/json'},
      body: body,
      statuses: {204},
    );
  }

  Future<void> verifyService() async {
    await _request('GET', '/status', statuses: {204});
  }

  Future<void> put(Uint8List route, Uint8List bytes, Duration timeout) async {
    if (bytes.isEmpty || bytes.length > 256 * 1024) {
      throw const FormatException('Return invitation too large.');
    }
    await _request(
      'PUT',
      '/entries/${_address(route)}',
      body: bytes,
      headers: {
        'content-type': 'application/octet-stream',
        'if-none-match': '*',
      },
      timeout: timeout,
      statuses: {201},
    );
  }

  @override
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  }) async {
    try {
      return await _waitForInvitation(routeTag, maximumBytes);
    } on TimeoutException {
      throw const PublicCardInvitationPending();
    } on SecureMailboxException catch (error) {
      if (error.code == SecureMailboxFailureCode.timeout ||
          error.code == SecureMailboxFailureCode.transport ||
          (error.code == SecureMailboxFailureCode.rejected &&
              {429, 502, 503, 504}.contains(error.statusCode))) {
        throw const PublicCardInvitationPending();
      }
      rethrow;
    }
  }

  Future<Uint8List?> _waitForInvitation(
    Uint8List routeTag,
    int maximumBytes,
  ) async {
    final clock = Stopwatch()..start();
    while (!_closed && clock.elapsed < const Duration(seconds: 25)) {
      final remaining = const Duration(seconds: 25) - clock.elapsed;
      final response = await _request(
        'GET',
        '/entries/${_address(routeTag)}',
        headers: _authorization,
        timeout: remaining < const Duration(seconds: 5)
            ? remaining
            : const Duration(seconds: 5),
        statuses: {200, 204},
      );
      if (response.statusCode == 200) {
        if (response.body.isEmpty || response.body.length > maximumBytes) {
          throw const FormatException('Invalid return invitation size.');
        }
        return response.body;
      }
      final pauseBudget = const Duration(seconds: 25) - clock.elapsed;
      if (pauseBudget <= Duration.zero) break;
      await Future.any([
        Future<void>.delayed(
          pauseBudget < const Duration(seconds: 2)
              ? pauseBudget
              : const Duration(seconds: 2),
        ),
        _closedSignal.future,
      ]);
    }
    if (_closed) {
      throw const SecureMailboxException(SecureMailboxFailureCode.cancelled);
    }
    throw TimeoutException('Return invitation wait ended.');
  }

  @override
  Future<void> delete({required Uint8List routeTag}) async {
    await _request(
      'DELETE',
      '/entries/${_address(routeTag)}',
      headers: _authorization,
      statuses: {204, 410},
    );
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _closedSignal.complete();
    _client.close();
    await _exchange?.cancel();
  }

  static String _route(Uint8List route) {
    if (route.length != 16 || route.every((byte) => byte == 0)) {
      throw const FormatException('Invalid entry route.');
    }
    return base64Url.encode(route).replaceAll('=', '');
  }

  String _address(Uint8List route) {
    final expires = expiresAtSlot;
    if (expires == null || expires <= 0 || expires > 16666666666) {
      throw StateError('A signed card expiry is required.');
    }
    return '${expires * 60}/${_route(route)}';
  }
}
