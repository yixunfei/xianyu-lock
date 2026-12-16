import 'dart:typed_data';

import '../../application/transport_ports.dart';
import '../../domain/transport_capability_models.dart';
import 'online_card_client.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

/// One selected public entry and one immutable ciphertext. Recorded-send owns
/// replay/uncertain-result policy; this adapter never regenerates or retries.
final class OnlineReturnTransport
    implements
        SecureTransportAdapter,
        SecureTransportOperationIdProvider,
        SecureTransportClosable {
  OnlineReturnTransport(
    this.client,
    Uint8List route,
    OpaqueDeliveryCapsule capsule, {
    this.beforeSend,
  }) : _route = Uint8List.fromList(route),
       _digest = capsule.sha256Digest.join(',');
  final OnlineCardClient client;
  final Future<void> Function()? beforeSend;
  final Uint8List _route;
  final String _digest;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.mailbox);
  @override
  SecureTransportKind get kind => SecureTransportKind.mailbox;
  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    if (capsule.sha256Digest.join(',') != _digest) {
      throw StateError('Return ciphertext changed.');
    }
    return _slot.reserve(capsule);
  }

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: _slot.unavailable
            ? SecureCapabilityState.unavailable
            : SecureCapabilityState.supported,
        reasonCode: 'explicit_online_return',
        maxBytes: _slot.unavailable ? 0 : 256 * 1024,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (selection.kind != kind || !selection.explicitUserChoice) {
      throw StateError('Explicit return send required.');
    }
    operationIdFor(capsule);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: client.close,
      monitorIdle: false,
    );
    try {
      return await operation.run((progress) async {
        await beforeSend?.call();
        await client.put(_route, capsule.bytes, totalTimeout);
        progress(capsule.byteLength);
      });
    } finally {
      _slot.unavailable = true;
      _slot.release(operation);
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (_slot.active?.operationId == operationId) await _slot.active!.cancel();
    _slot.cancelReservation(operationId);
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      _slot.active?.operationId == operationId
      ? _slot.active!.progress
      : const Stream.empty();
  @override
  Future<void> close() async {
    _slot.unavailable = true;
    await client.close();
  }
}
