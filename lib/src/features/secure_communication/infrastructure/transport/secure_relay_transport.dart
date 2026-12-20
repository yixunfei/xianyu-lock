import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:http/http.dart' as http;

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_mailbox_exchange.dart';
import 'secure_mailbox_http_helpers.dart';
import 'secure_mailbox_models.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

/// Relay endpoint admitted by an authenticated deployment handshake.
/// Transport acceptance is never an MLS authentication or session commit.
final class SecureRelayCapability {
  SecureRelayCapability({
    required this.endpoint,
    required Uint8List routeTag,
    required this.bucketBytes,
  }) : _routeTag = Uint8List.fromList(routeTag) {
    if (endpoint.scheme.toLowerCase() != 'https' ||
        endpoint.host.isEmpty ||
        endpoint.hasPort ||
        endpoint.userInfo.isNotEmpty ||
        endpoint.query.isNotEmpty ||
        endpoint.fragment.isNotEmpty ||
        _routeTag.length != 16 ||
        _routeTag.every((byte) => byte == 0) ||
        bucketBytes <= 0 ||
        bucketBytes > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError('Relay capability is invalid.');
    }
  }

  final Uri endpoint;
  final int bucketBytes;
  final Uint8List _routeTag;

  Uri objectUri() {
    final base = endpoint.path.endsWith('/')
        ? endpoint.path.substring(0, endpoint.path.length - 1)
        : endpoint.path;
    return endpoint.replace(
      path: '$base/${base64Url.encode(_routeTag).replaceAll('=', '')}',
    );
  }

  Uint8List get routeTag => Uint8List.fromList(_routeTag);
}

/// Exact-object relay adapter. A verified constructor is deliberately
/// explicit; unverified instances cannot dispatch or advertise capacity.
final class SecureRelayHttpAdapter
    implements
        SecureTransportAdapter,
        SecureTransportOperationIdProvider,
        SecureTransportClosable {
  SecureRelayHttpAdapter.unverified({required this._capability})
    : _client = null,
      _verified = false;

  SecureRelayHttpAdapter.verified({
    required this._capability,
    required this._client,
  }) : _verified = true;

  final SecureRelayCapability _capability;
  final http.Client? _client;
  final bool _verified;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.relay);
  SecureMailboxExchange? _exchange;
  bool _closed = false;
  bool _unavailable = false;

  bool get _usable =>
      _verified && !_closed && !_unavailable && !_slot.unavailable;

  @override
  SecureTransportKind get kind => SecureTransportKind.relay;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    if (!_usable) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
    return _slot.reserve(capsule);
  }

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: _closed || _unavailable || _slot.unavailable
            ? SecureCapabilityState.unavailable
            : (_verified
                  ? SecureCapabilityState.supported
                  : SecureCapabilityState.unverified),
        reasonCode: _closed || _unavailable || _slot.unavailable
            ? 'relay_adapter_closed'
            : (_verified
                  ? 'relay_deployment_verified'
                  : 'relay_endpoint_unverified'),
        maxBytes: _usable ? _capability.bucketBytes : 0,
        requiresExactBytes: true,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (!_usable || _client == null) {
      throw const SecureMailboxException(SecureMailboxFailureCode.unavailable);
    }
    if (selection.kind != kind &&
        selection.kind != SecureTransportKind.automatic) {
      throw StateError('Relay adapter received a different transport choice.');
    }
    if (capsule.byteLength != _capability.bucketBytes) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidResponse,
      );
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: _abort,
      monitorIdle: false,
    );
    TransportDispatchReceipt? receipt;
    try {
      await operation.run((progress) async {
        final exchange = _exchange = SecureMailboxExchange();
        try {
          final response = await exchange.run(
            client: _client,
            method: 'PUT',
            uri: _capability.objectUri(),
            body: capsule.bytes,
            timeout: totalTimeout,
            idleTimeout: idleTimeout,
            maximumBytes: SecureMailboxLimits.maxStatusBodyBytes,
            headers: const <String, String>{
              'if-none-match': '*',
              'content-type': 'application/octet-stream',
              'accept': 'application/octet-stream',
              'accept-encoding': 'identity',
              'cache-control': 'no-store',
            },
            exactBytes: (_) => 0,
            onProgress: progress,
            validate: (value) {
              validateSecureMailboxEncoding(value);
              if (value.statusCode != 200 &&
                  value.statusCode != 201 &&
                  value.statusCode != 204) {
                throw SecureMailboxException(
                  SecureMailboxFailureCode.rejected,
                  statusCode: value.statusCode,
                );
              }
            },
          );
          wipeSensitiveListBestEffort(response.body);
          progress(capsule.byteLength);
          receipt = TransportDispatchReceipt(
            operationId: operation.operationId,
            transport: kind,
            accepted: true,
            capsuleDigest: capsule.sha256Digest,
            capsuleLength: capsule.byteLength,
          );
        } finally {
          if (!exchange.abortConfirmed) {
            _unavailable = true;
            _client.close();
          }
          _exchange = null;
        }
      });
      return receipt!;
    } finally {
      _slot.release(operation);
    }
  }

  Future<void> _abort() async {
    final exchange = _exchange;
    await exchange?.cancel();
    if (_unavailable || exchange?.abortConfirmed == false) {
      _unavailable = true;
      throw const SecureTransportIndeterminateException();
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final active = _slot.active;
    if (active?.operationId == operationId) await active!.cancel();
    _slot.cancelReservation(operationId);
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      _slot.active?.operationId == operationId
      ? _slot.active!.progress
      : const Stream<SecureTransportProgress>.empty();

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _slot.active?.cancel();
    _client?.close();
  }
}
