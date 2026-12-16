import 'package:http/http.dart' as http;

import '../../domain/relay_authorization.dart';
import 'secure_mailbox_exchange.dart';
import 'secure_mailbox_models.dart';

/// Only the configured relay URL may receive credentials. The original request
/// and abort trigger remain intact; redirects and ambient proxies stay disabled.
final class AuthorizedRelayClient extends http.BaseClient {
  AuthorizedRelayClient(
    this._inner, {
    required this.authorization,
    required this.capability,
    required this.isCurrent,
  }) {
    if (capability.endpoint.path != '/relay/v1/objects' ||
        capability.bucketBytes != authorization.objectBytes ||
        capability.objectUri().pathSegments.last != authorization.route) {
      throw const FormatException('Relay endpoint does not match its grant.');
    }
  }
  final http.Client _inner;
  final RelayAuthorization authorization;
  final BlindMailboxCapability capability;
  final bool Function() isCurrent;
  bool _closed = false;
  bool _revoked = false;
  Future<void>? _revoking;
  bool get current =>
      !_closed && !_revoked && authorization.current && isCurrent();

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (!current || request.followRedirects || request.persistentConnection) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
    if (request.url == capability.statusUri() && request.method == 'GET') {
      if (request is! http.Abortable) {
        throw const SecureMailboxException(
          SecureMailboxFailureCode.invalidCapability,
        );
      }
      final authenticated =
          http.AbortableRequest(
              'HEAD',
              capability.objectUri(),
              abortTrigger: request.abortTrigger,
            )
            ..followRedirects = false
            ..maxRedirects = 0
            ..persistentConnection = false
            ..headers.addAll({...request.headers, ...authorization.headers});
      return _inner.send(authenticated);
    }
    if (request.url != capability.objectUri() ||
        !((request.method == 'PUT' && authorization.canSend) ||
            (request.method == 'GET' && authorization.canReceive))) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidCapability,
      );
    }
    request.headers.addAll(authorization.headers);
    return _inner.send(request);
  }

  Future<void> revoke() => _revoking ??= _revokeWithRetry();

  Future<void> _revokeWithRetry() async {
    try {
      await _revoke();
    } on Object {
      if (_closed || !authorization.current) rethrow;
      // DELETE is idempotent, including when only the first response was lost.
      await _revoke();
    }
  }

  Future<void> _revoke() async {
    if (_closed) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
    _revoked = true;
    final exchange = SecureMailboxExchange();
    await exchange.run(
      client: _inner,
      method: 'DELETE',
      uri: capability.objectUri(),
      timeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 2),
      headers: {...authorization.headers, 'accept-encoding': 'identity'},
      maximumBytes: SecureMailboxLimits.maxStatusBodyBytes,
      exactBytes: (_) => 0,
      validate: (response) {
        if (response.statusCode != 204) {
          throw const SecureMailboxException(SecureMailboxFailureCode.rejected);
        }
      },
    );
  }

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    _inner.close();
  }
}
