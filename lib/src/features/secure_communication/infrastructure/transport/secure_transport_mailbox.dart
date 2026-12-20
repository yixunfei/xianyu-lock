import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_mailbox_http_helpers.dart';
import 'secure_mailbox_exchange.dart';
import 'secure_mailbox_models.dart';
import 'secure_mailbox_pinned_client.dart';
import 'authorized_relay_client.dart';
import '../../domain/relay_authorization.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

export 'secure_mailbox_models.dart';

/// Short-lived evidence bound to the exact client that performed admission.
final class _BlindMailboxDeploymentEvidence {
  _BlindMailboxDeploymentEvidence({
    required this.endpoint,
    required this.maximumObjectBytes,
    required this.lifetime,
  }) : _age = Stopwatch()..start();

  final Uri endpoint;
  final int maximumObjectBytes;
  final Duration lifetime;
  final Stopwatch _age;

  bool get current => _age.elapsed <= lifetime;

  @override
  String toString() => 'BlindMailboxDeploymentEvidence(<verified endpoint>)';
}

/// Performs the bounded deployment handshake. In production, construct this
/// through [pinned] so system trust roots and ambient proxies cannot replace
/// the configured mailbox endpoint.
final class BlindMailboxDeploymentVerifier {
  BlindMailboxDeploymentVerifier._(this._client, {required this._ownsClient});

  factory BlindMailboxDeploymentVerifier.pinned({
    required List<Uint8List> trustAnchorsPem,
    Duration connectionTimeout = const Duration(seconds: 10),
  }) {
    _validateTrustAnchors(trustAnchorsPem);
    validateSecureMailboxTimeout(connectionTimeout);
    return BlindMailboxDeploymentVerifier._(
      createSecureMailboxPinnedClient(
        trustAnchorsPem: trustAnchorsPem
            .map(Uint8List.fromList)
            .toList(growable: false),
        connectionTimeout: connectionTimeout,
      ),
      ownsClient: true,
    );
  }

  factory BlindMailboxDeploymentVerifier.pinnedAuthorizedRelay({
    required List<Uint8List> trustAnchorsPem,
    required BlindMailboxCapability capability,
    required RelayAuthorization authorization,
    required bool Function() isCurrent,
  }) {
    _validateTrustAnchors(trustAnchorsPem);
    final client = createSecureMailboxPinnedClient(
      trustAnchorsPem: trustAnchorsPem,
      connectionTimeout: const Duration(seconds: 10),
    );
    try {
      return BlindMailboxDeploymentVerifier._(
        AuthorizedRelayClient(
          client,
          authorization: authorization,
          capability: capability,
          isCurrent: isCurrent,
        ),
        ownsClient: true,
      );
    } on Object {
      client.close();
      rethrow;
    }
  }

  /// Dependency-injected constructor for deterministic protocol evidence.
  /// Product composition must use [pinned].
  @visibleForTesting
  factory BlindMailboxDeploymentVerifier.withClient(http.Client client) =>
      BlindMailboxDeploymentVerifier._(client, ownsClient: false);

  static const int protocolVersion = 1;
  static const Duration defaultEvidenceLifetime = Duration(minutes: 5);

  final http.Client _client;
  final bool _ownsClient;
  bool _closed = false;
  bool _clientTransferred = false;
  SecureMailboxExchange? _exchange;

  /// Verifies the deployment and transfers this verifier's exact client into
  /// one admitted adapter. A verifier is single-use so its evidence cannot be
  /// replayed onto a client with different TLS or proxy policy.
  Future<BlindMailboxHttpAdapter> verifyAndCreateAdapter({
    required BlindMailboxCapability capability,
    Duration timeout = const Duration(seconds: 10),
    Duration evidenceLifetime = defaultEvidenceLifetime,
  }) async {
    if (_closed || _clientTransferred || _exchange != null) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
    validateSecureMailboxTimeout(timeout);
    if (evidenceLifetime <= Duration.zero ||
        evidenceLifetime > const Duration(minutes: 30)) {
      throw ArgumentError.value(evidenceLifetime, 'evidenceLifetime');
    }
    final exchange = _exchange = SecureMailboxExchange();
    try {
      final evidence = await _readEvidence(
        exchange,
        _client,
        capability,
        timeout,
        evidenceLifetime,
      );
      if (_closed) {
        throw const SecureMailboxException(
          SecureMailboxFailureCode.unavailable,
        );
      }
      final adapter = BlindMailboxHttpAdapter._verified(
        capability: capability,
        client: _client,
        ownsClient: _ownsClient,
        evidence: evidence,
      );
      _clientTransferred = true;
      return adapter;
    } finally {
      _exchange = null;
      if (!exchange.abortConfirmed) close();
    }
  }

  void close() {
    if (_closed) {
      return;
    }
    _closed = true;
    unawaited(_exchange?.cancel());
    if (_ownsClient && !_clientTransferred) {
      _client.close();
    }
  }

  static Future<_BlindMailboxDeploymentEvidence> _readEvidence(
    SecureMailboxExchange exchange,
    http.Client client,
    BlindMailboxCapability capability,
    Duration timeout,
    Duration lifetime,
  ) async {
    final response = await exchange.run(
      client: client,
      method: 'GET',
      uri: capability.statusUri(),
      timeout: timeout,
      idleTimeout: boundedSecureMailboxIdleTimeout(timeout),
      headers: const {
        'accept': 'application/vnd.cvt.blind-mailbox-status-v1',
        'accept-encoding': 'identity',
        'cache-control': 'no-store',
      },
      maximumBytes: SecureMailboxLimits.maxStatusBodyBytes,
      exactBytes: (_) => 0,
      validate: (response) {
        _validateDeploymentHeaders(response, capability);
        if (client is AuthorizedRelayClient &&
            response.headers['x-cvt-authorized-relay-protocol'] != '1') {
          throw const SecureMailboxException(
            SecureMailboxFailureCode.invalidResponse,
          );
        }
      },
    );
    try {
      return _BlindMailboxDeploymentEvidence(
        endpoint: capability.endpoint,
        maximumObjectBytes: _maximumObjectBytes(response.headers),
        lifetime: lifetime,
      );
    } finally {
      wipeSensitiveBytes(response.body);
    }
  }

  static void _validateDeploymentHeaders(
    http.StreamedResponse response,
    BlindMailboxCapability capability,
  ) {
    validateSecureMailboxEncoding(response);
    if (response.statusCode != 204 ||
        response.headers['x-cvt-mailbox-protocol'] != '$protocolVersion' ||
        response.headers['cache-control']?.trim().toLowerCase() != 'no-store' ||
        _maximumObjectBytes(response.headers) < capability.bucketBytes) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidResponse,
      );
    }
  }

  static int _maximumObjectBytes(Map<String, String> headers) {
    final raw = headers['x-cvt-mailbox-max-object-bytes'];
    final parsed = raw == null ? null : parseSecureMailboxContentLength(raw);
    if (parsed == null ||
        parsed <= 0 ||
        parsed > SecureMailboxLimits.maxResponseBytes) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidResponse,
      );
    }
    return parsed;
  }

  static void _validateTrustAnchors(List<Uint8List> values) {
    if (values.isEmpty ||
        values.length > SecureMailboxLimits.maxPinnedTrustAnchors) {
      throw ArgumentError.value(values.length, 'trustAnchorsPem');
    }
    for (final value in values) {
      if (!_isBoundedPemCertificate(value)) {
        throw ArgumentError('A pinned mailbox trust anchor is malformed.');
      }
    }
  }

  static bool _isBoundedPemCertificate(Uint8List value) {
    if (value.isEmpty ||
        value.length > SecureMailboxLimits.maxTrustAnchorPemBytes ||
        value.any((byte) => byte == 0 || byte > 0x7f)) {
      return false;
    }
    final text = String.fromCharCodes(value);
    return text.startsWith('-----BEGIN CERTIFICATE-----\n') &&
        text.endsWith('-----END CERTIFICATE-----\n') &&
        text.indexOf('-----BEGIN CERTIFICATE-----', 1) < 0;
  }
}

/// HTTPS exact-object mailbox adapter. The public constructor is intentionally
/// unverified; only [BlindMailboxDeploymentVerifier.verifyAndCreateAdapter]
/// can bind fresh evidence to the client that performed the handshake.
final class BlindMailboxHttpAdapter
    implements
        SecureTransportAdapter,
        BlindMailboxPort,
        SecureTransportOperationIdProvider,
        SecureTransportClosable {
  BlindMailboxHttpAdapter({required BlindMailboxCapability capability})
    : capabilityConfig = capability,
      _client = null,
      _ownsClient = false,
      _evidence = null;

  BlindMailboxHttpAdapter._verified({
    required BlindMailboxCapability capability,
    required this._client,
    required this._ownsClient,
    required _BlindMailboxDeploymentEvidence evidence,
  }) : capabilityConfig = capability,
       _evidence = evidence {
    if (evidence.endpoint != capability.endpoint ||
        evidence.maximumObjectBytes < capability.bucketBytes) {
      throw ArgumentError.value(evidence, 'evidence');
    }
  }

  final BlindMailboxCapability capabilityConfig;
  final http.Client? _client;
  final bool _ownsClient;
  _BlindMailboxDeploymentEvidence? _evidence;
  Future<void>? _refresh;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.mailbox);
  SecureMailboxExchange? _exchange;
  bool _unavailable = false;
  bool _closed = false;

  @override
  SecureTransportKind get kind => SecureTransportKind.mailbox;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    _ensureClient();
    if (_exchange != null) throw StateError('Mailbox request is active.');
    return _slot.reserve(capsule);
  }

  @override
  Future<SecureTransportCapability> capability() async {
    if (_closed || _unavailable || _slot.unavailable) {
      return SecureTransportCapability(
        kind: SecureTransportKind.mailbox,
        state: SecureCapabilityState.unavailable,
        reasonCode: _closed ? 'adapter_closed' : 'mailbox_cleanup_unconfirmed',
        maxBytes: 0,
      );
    }
    if (!_hasCurrentEvidence && _evidence != null && _slot.active == null) {
      try {
        await refreshAdmission();
      } on Object {
        // Expired/failed evidence never admits a send. A subsequent probe
        // retries the same pinned deployment rather than permanently disabling it.
      }
    }
    final admitted = !_closed && !_unavailable && _hasCurrentEvidence;
    return SecureTransportCapability(
      kind: kind,
      state: admitted
          ? SecureCapabilityState.supported
          : SecureCapabilityState.unverified,
      reasonCode: admitted ? 'deployment_verified' : 'endpoint_unverified',
      maxBytes: admitted ? capabilityConfig.bucketBytes : 0,
      requiresExactBytes: true,
    );
  }

  @override
  Future<void> putExact({
    required Object mailboxCapability,
    required OpaqueDeliveryCapsule capsule,
    required Duration timeout,
  }) async {
    validateSecureMailboxTimeout(timeout);
    if (!_hasCurrentEvidence) await refreshAdmission(timeout: timeout);
    _ensureAdmitted();
    final config = _requireCapability(mailboxCapability);
    _validateCapsule(config, capsule);
    await sendExact(
      capsule: capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.mailbox,
        explicitUserChoice: true,
      ),
      totalTimeout: timeout,
      idleTimeout: boundedSecureMailboxIdleTimeout(timeout),
    );
  }

  Future<void> _putExactInternal({
    required OpaqueDeliveryCapsule capsule,
    required Duration timeout,
    required Duration idleTimeout,
    void Function(int bytesTransferred)? onProgress,
  }) async {
    final response = await _request(
      method: 'PUT',
      body: capsule.bytes,
      timeout: timeout,
      idleTimeout: idleTimeout,
      maximumBytes: SecureMailboxLimits.maxStatusBodyBytes,
      headers: const <String, String>{
        'if-none-match': '*',
        'content-type': 'application/octet-stream',
        'accept': 'application/octet-stream',
        'accept-encoding': 'identity',
        'cache-control': 'no-store',
      },
      onProgress: onProgress,
    );
    try {
      if (response.statusCode != 200 &&
          response.statusCode != 201 &&
          response.statusCode != 204) {
        throw SecureMailboxException(
          SecureMailboxFailureCode.rejected,
          statusCode: response.statusCode,
        );
      }
    } finally {
      wipeSensitiveBytes(response.body);
    }
  }

  @override
  Future<OpaqueDeliveryCapsule?> take({
    required Object mailboxCapability,
    required int maximumBytes,
    required Duration timeout,
  }) async {
    validateSecureMailboxTimeout(timeout);
    if (!_hasCurrentEvidence) await refreshAdmission(timeout: timeout);
    _ensureAdmitted();
    final config = _requireCapability(mailboxCapability);
    if (_slot.active != null) throw StateError('Mailbox send is active.');
    if (maximumBytes < config.bucketBytes ||
        maximumBytes > SecureMailboxLimits.maxResponseBytes) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    final response = await _request(
      method: 'GET',
      timeout: timeout,
      idleTimeout: boundedSecureMailboxIdleTimeout(timeout),
      maximumBytes: config.bucketBytes > SecureMailboxLimits.maxStatusBodyBytes
          ? config.bucketBytes
          : SecureMailboxLimits.maxStatusBodyBytes,
      exactBytes: (response) =>
          response.statusCode == 200 ? config.bucketBytes : null,
      validate: (response) {
        if (response.statusCode == 200) {
          validateSecureMailboxObjectContentType(response);
        }
      },
      headers: const <String, String>{
        'accept': 'application/octet-stream',
        'accept-encoding': 'identity',
        'cache-control': 'no-store',
      },
    );
    try {
      if (response.statusCode == 404) return null;
      if (response.statusCode != 200) {
        throw SecureMailboxException(
          SecureMailboxFailureCode.rejected,
          statusCode: response.statusCode,
        );
      }
      return OpaqueDeliveryCapsule(response.body);
    } finally {
      wipeSensitiveBytes(response.body);
    }
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final clock = Stopwatch()..start();
    if (selection.kind != kind &&
        selection.kind != SecureTransportKind.automatic) {
      throw StateError(
        'Mailbox adapter received a different transport choice.',
      );
    }
    _validateCapsule(capabilityConfig, capsule);
    _ensureClient();
    if (_exchange != null && _refresh == null) {
      throw StateError('Mailbox request is active.');
    }
    final reservedId = _slot.reserve(capsule);
    try {
      if (!_hasCurrentEvidence) {
        await refreshAdmission(timeout: totalTimeout).timeout(totalTimeout);
      }
      if (!_slot.ownsReservation(reservedId)) {
        throw const SecureTransportCancelledException();
      }
      final remaining = totalTimeout - clock.elapsed;
      if (remaining <= Duration.zero) throw TimeoutException('total_timeout');
      _ensureAdmitted();
      if (_exchange != null) throw StateError('Mailbox request is active.');
      final idle = idleTimeout < remaining ? idleTimeout : remaining;
      final operation = _slot.begin(
        capsule: capsule,
        totalTimeout: remaining,
        idleTimeout: idle,
        abort: _abortRequest,
        monitorIdle: false,
      );
      try {
        return await operation.run(
          (progress) => _putExactInternal(
            capsule: capsule,
            timeout: remaining,
            idleTimeout: idle,
            onProgress: progress,
          ),
        );
      } finally {
        _slot.release(operation);
      }
    } finally {
      _slot.cancelReservation(reservedId);
    }
  }

  /// Requests deletion as a best-effort hygiene operation. A successful HTTP
  /// response is never treated as proof that all service, cache, or backup
  /// copies were removed; callers must keep the cryptographic deletion and
  /// retention policy separate from this method.
  Future<void> deleteBestEffort({
    Duration timeout = const Duration(seconds: 30),
  }) async {
    validateSecureMailboxTimeout(timeout);
    if (!_hasCurrentEvidence) await refreshAdmission(timeout: timeout);
    _ensureAdmitted();
    if (_slot.active != null) throw StateError('Mailbox send is active.');
    final response = await _request(
      method: 'DELETE',
      timeout: timeout,
      idleTimeout: boundedSecureMailboxIdleTimeout(timeout),
      maximumBytes: SecureMailboxLimits.maxStatusBodyBytes,
      headers: const <String, String>{'accept-encoding': 'identity'},
    );
    try {
      if (response.statusCode != 200 &&
          response.statusCode != 202 &&
          response.statusCode != 204 &&
          response.statusCode != 404) {
        throw SecureMailboxException(
          SecureMailboxFailureCode.rejected,
          statusCode: response.statusCode,
        );
      }
    } finally {
      wipeSensitiveBytes(response.body);
    }
  }

  @override
  Future<void> close() async {
    if (_closed) {
      return;
    }
    _closed = true;
    await _slot.active?.cancel();
    await _exchange?.cancel();
    if (_ownsClient) {
      _client?.close();
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final active = _slot.active;
    if (active?.operationId == operationId) await active!.cancel();
    if (_slot.ownsReservation(operationId)) {
      _slot.cancelReservation(operationId);
      if (_refresh != null) await _exchange?.cancel();
    }
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      _slot.active?.operationId == operationId
      ? _slot.active!.progress
      : const Stream<SecureTransportProgress>.empty();

  static bool _sameBytes(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  BlindMailboxCapability _requireCapability(Object value) {
    if (value is! BlindMailboxCapability) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidCapability,
      );
    }
    if (value.endpoint != capabilityConfig.endpoint ||
        value.bucketBytes != capabilityConfig.bucketBytes ||
        !_sameBytes(value.routeTag, capabilityConfig.routeTag)) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidCapability,
      );
    }
    return value;
  }

  static void _validateCapsule(
    BlindMailboxCapability capability,
    OpaqueDeliveryCapsule capsule,
  ) {
    if (capsule.byteLength != capability.bucketBytes) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidResponse,
      );
    }
  }

  Future<void> revokeRelayAuthorization() async {
    final client = _client;
    if (client is! AuthorizedRelayClient) {
      throw StateError('No scoped relay authorization.');
    }
    await client.revoke();
  }

  void _ensureClient() {
    if (_closed ||
        _unavailable ||
        _slot.unavailable ||
        _client == null ||
        _evidence == null) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
  }

  /// Re-admits only this adapter's original client and pinned endpoint.
  /// Concurrent refresh requests share one bounded handshake.
  Future<void> refreshAdmission({
    Duration timeout = const Duration(seconds: 4),
  }) {
    validateSecureMailboxTimeout(timeout);
    _ensureClient();
    if (_hasCurrentEvidence) return Future<void>.value();
    return _refresh ??= _refreshEvidence(timeout);
  }

  Future<void> _refreshEvidence(Duration timeout) async {
    await Future<void>.value();
    try {
      _ensureClient();
      if (_exchange != null || _slot.active != null) {
        throw StateError('Mailbox request is active.');
      }
      final exchange = _exchange = SecureMailboxExchange();
      try {
        final evidence = await BlindMailboxDeploymentVerifier._readEvidence(
          exchange,
          _client!,
          capabilityConfig,
          timeout,
          _evidence!.lifetime,
        );
        _ensureClient();
        _evidence = evidence;
      } finally {
        _unavailable = !exchange.abortConfirmed;
        _exchange = null;
      }
    } finally {
      _refresh = null;
    }
  }

  void _ensureAdmitted() {
    if (_closed ||
        _unavailable ||
        _slot.unavailable ||
        _client == null ||
        !_hasCurrentEvidence) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
  }

  bool get _hasCurrentEvidence =>
      _evidence?.current == true &&
      _evidence?.endpoint == capabilityConfig.endpoint &&
      (_evidence?.maximumObjectBytes ?? 0) >= capabilityConfig.bucketBytes;

  Future<SecureMailboxResponse> _request({
    required String method,
    required Duration timeout,
    required Duration idleTimeout,
    required int maximumBytes,
    required Map<String, String> headers,
    Uint8List? body,
    int? Function(http.StreamedResponse)? exactBytes,
    void Function(http.StreamedResponse)? validate,
    void Function(int)? onProgress,
  }) async {
    if (_exchange != null) throw StateError('Mailbox request is active.');
    final exchange = _exchange = SecureMailboxExchange();
    try {
      return await exchange.run(
        client: _client!,
        method: method,
        uri: capabilityConfig.objectUri(),
        body: body,
        timeout: timeout,
        idleTimeout: idleTimeout,
        headers: headers,
        maximumBytes: maximumBytes,
        exactBytes: exactBytes,
        validate: validate ?? (_) {},
        onProgress: onProgress,
      );
    } finally {
      if (body != null) wipeSensitiveBytes(body);
      _unavailable = !exchange.abortConfirmed;
      _exchange = null;
    }
  }

  Future<void> _abortRequest() async {
    final exchange = _exchange;
    await exchange?.cancel();
    if (_unavailable || exchange?.abortConfirmed == false) {
      throw const SecureTransportIndeterminateException();
    }
  }
}
