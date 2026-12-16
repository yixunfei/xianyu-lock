import 'dart:async';

import '../../application/communication_direct_ports.dart';
import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

/// Owns the native short-lived endpoint. Peer verification must succeed before
/// the adapter can enter a product transport composition.
final class SecureDirectQuicTransportAdapter
    implements
        SecureTransportAdapter,
        SecureTransportOperationIdProvider,
        SecureTransportClosable {
  SecureDirectQuicTransportAdapter._(this._endpoint, this._peerCode);
  static Future<SecureDirectQuicTransportAdapter> verified({
    required CommunicationDirectEndpoint endpoint,
    required String peerCode,
  }) async {
    if (peerCode.isEmpty || peerCode.length > 4096) {
      throw ArgumentError.value(peerCode, 'peerCode');
    }
    await endpoint.verifyPeer(peerCode);
    return SecureDirectQuicTransportAdapter._(endpoint, peerCode);
  }

  final CommunicationDirectEndpoint _endpoint;
  final String _peerCode;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.direct);
  bool _closed = false;
  bool get sending => _slot.active != null;
  Future<void>? _closeFuture;
  @override
  SecureTransportKind get kind => SecureTransportKind.direct;
  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    if (_closed) throw StateError('Direct endpoint is closed.');
    return _slot.reserve(capsule);
  }

  @override
  Future<SecureTransportCapability> capability() async {
    try {
      if (_closed || _slot.unavailable) {
        throw StateError('Direct endpoint closed.');
      }
      final status = await _endpoint.status();
      if (_closed || _slot.unavailable || status.remaining <= Duration.zero) {
        throw StateError('Direct endpoint closed.');
      }
      return SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.supported,
        reasonCode: 'direct_quic_session_bound',
        maxBytes: SecureCommunicationLimits.maxCapsuleBytes,
      );
    } on Object {
      return SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'direct_quic_unavailable',
        maxBytes: 0,
      );
    }
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (_closed ||
        (selection.kind != kind &&
            selection.kind != SecureTransportKind.automatic)) {
      throw StateError('Direct QUIC route is unavailable.');
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final id = _slot.reserve(capsule);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: () => _endpoint.cancelSend(_peerCode, operationId: id),
    );
    try {
      return await operation.run(
        (progress) => _endpoint.sendExactWithProgress(
          capsule.bytes,
          _peerCode,
          operationId: id,
          idleTimeout: idleTimeout,
          totalTimeout: totalTimeout,
          onProgress: progress,
        ),
      );
    } finally {
      _slot.release(operation);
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
      : const Stream.empty();
  @override
  Future<void> close() {
    final existing = _closeFuture;
    if (existing != null) return existing;
    _closed = true;
    final completion = Completer<void>();
    _closeFuture = completion.future;
    unawaited(_finishClose(completion));
    return completion.future;
  }

  Future<void> _finishClose(Completer<void> completion) async {
    final active = _slot.active;
    if (active != null) {
      try {
        await active.cancel();
      } on Object {
        // Endpoint closure below is still required when native cancellation
        // cannot be confirmed within the operation budget.
      }
    }
    _slot.unavailable = true;
    try {
      _endpoint.close();
      completion.complete();
    } on Object catch (error, stack) {
      completion.completeError(error, stack);
    }
  }
}
