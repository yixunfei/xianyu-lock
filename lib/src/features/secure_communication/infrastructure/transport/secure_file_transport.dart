// Public injection parameters intentionally map to private fields.
// ignore_for_file: prefer_initializing_formals

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

/// Cancellation completes only after local I/O and staging cleanup settle.
/// A target must reject an abort whose publication outcome is uncertain.
abstract interface class SecureFileDeliveryTarget {
  Future<void> writeExact(
    Uint8List bytes,
    String operationId, {
    required void Function(int) onProgress,
  });

  Future<void> cancelWrite(String operationId);
}

final class SecureFileTransportAdapter
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  SecureFileTransportAdapter({required SecureFileDeliveryTarget target})
    : _target = target;

  final SecureFileDeliveryTarget _target;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.airGap);

  @override
  SecureTransportKind get kind => SecureTransportKind.airGap;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) =>
      _slot.reserve(capsule);

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: _slot.unavailable
            ? SecureCapabilityState.unavailable
            : SecureCapabilityState.supported,
        reasonCode: _slot.unavailable
            ? 'file_cleanup_unconfirmed'
            : 'file_target_selected',
        maxBytes: _slot.unavailable
            ? 0
            : SecureCommunicationLimits.maxCapsuleBytes,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (selection.kind != kind || !selection.explicitUserChoice) {
      throw StateError('File delivery requires an explicit current choice.');
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final id = _slot.reserve(capsule);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: () => _target.cancelWrite(id),
    );
    try {
      return await operation.run((progress) async {
        final bytes = capsule.bytes;
        try {
          await _target.writeExact(bytes, id, onProgress: progress);
        } finally {
          wipeSensitiveListBestEffort(bytes);
        }
      });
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
      : const Stream<SecureTransportProgress>.empty();
}
