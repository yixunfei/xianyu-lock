import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_registry.dart';

/// A legacy plain TCP endpoint descriptor. It retains no authentication token.
/// Native Direct QUIC/TLS owns all supported Direct network operations.
final class SecureDirectPeerEndpoint {
  SecureDirectPeerEndpoint.admitted({
    required this.host,
    required this.port,
    required Uint8List sessionToken,
  }) {
    if (host.isEmpty ||
        port <= 0 ||
        port > 65535 ||
        sessionToken.isEmpty ||
        sessionToken.length > 256) {
      throw ArgumentError('Direct peer endpoint admission is invalid.');
    }
  }

  final String host;
  final int port;
}

/// Closed boundary for the retired plaintext token/echo protocol.
/// It cannot open a socket, reserve an operation, or report delivery.
final class SecureDirectSocketTransportAdapter
    implements
        SecureTransportAdapter,
        SecureTransportOperationIdProvider,
        SecureTransportClosable {
  SecureDirectSocketTransportAdapter({
    required SecureDirectPeerEndpoint endpoint,
    Duration connectTimeout = const Duration(seconds: 5),
    Future<ConnectionTask<Socket>> Function(String host, int port)? connector,
  });

  static const _reason = 'direct_plain_tcp_retired';
  bool _closed = false;

  @override
  SecureTransportKind get kind => SecureTransportKind.direct;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) =>
      throw UnsupportedError(_reason);

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unavailable,
        reasonCode: _closed ? 'direct_adapter_closed' : _reason,
        maxBytes: 0,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async => throw UnsupportedError(_reason);

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream<SecureTransportProgress>.empty();

  @override
  Future<void> close() async {
    _closed = true;
  }
}
