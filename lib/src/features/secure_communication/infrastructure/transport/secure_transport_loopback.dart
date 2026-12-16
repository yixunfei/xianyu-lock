import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_framing.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

typedef SecureLoopbackFrameSink = Future<void> Function(Uint8List frame);

/// Deterministic frame-level transport oracle. It is intentionally not a
/// network implementation and must remain unverified in production wiring.
final class SecureLoopbackTransportAdapter
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  SecureLoopbackTransportAdapter({
    this.admitForTesting = false,
    this.frameSink,
    this.maximumPayload = SecureTransportFrameLimits.maxFragmentPayload,
  }) {
    if (maximumPayload <= 0 ||
        maximumPayload > SecureTransportFrameLimits.maxFragmentPayload) {
      throw ArgumentError.value(maximumPayload, 'maximumPayload');
    }
  }

  final bool admitForTesting;
  final SecureLoopbackFrameSink? frameSink;
  final int maximumPayload;
  final Queue<OpaqueDeliveryCapsule> _received = Queue();
  int _receivedBytes = 0;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.direct);

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) {
    if (!admitForTesting) {
      throw StateError('Loopback transport is reserved for tests.');
    }
    return _slot.reserve(capsule);
  }

  int _nextStreamId = 1;
  static const int _maxQueuedCapsules = 256;

  @override
  SecureTransportKind get kind => SecureTransportKind.direct;

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: admitForTesting
            ? SecureCapabilityState.supported
            : SecureCapabilityState.unverified,
        reasonCode: admitForTesting
            ? 'test_oracle_only'
            : 'loopback_unverified',
        maxBytes: SecureCommunicationLimits.maxCapsuleBytes,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (!admitForTesting) {
      throw StateError('Loopback transport is reserved for tests.');
    }
    if (selection.kind != SecureTransportKind.direct &&
        selection.kind != SecureTransportKind.automatic) {
      throw StateError('Loopback adapter only supports direct selection.');
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      // No socket ownership: the terminal fence below blocks late sink work.
      abort: () async {},
    );
    try {
      return await operation.run((progress) async {
        final rebuilt = await _transferFramedCapsule(
          capsule: capsule,
          operation: operation,
          onProgress: progress,
        );
        _checkActive(operation);
        if (!_sameBytes(rebuilt, capsule.bytes)) {
          throw StateError('Loopback frame reassembly changed capsule bytes.');
        }
        if (_received.length >= _maxQueuedCapsules ||
            _receivedBytes + rebuilt.length >
                SecureCommunicationLimits.maxQueuedBytesPerConversation) {
          throw StateError('Loopback receive queue is full.');
        }
        _received.add(OpaqueDeliveryCapsule(rebuilt));
        _receivedBytes += rebuilt.length;
      });
    } finally {
      _slot.release(operation);
    }
  }

  Future<Uint8List> _transferFramedCapsule({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSendOperation operation,
    required void Function(int) onProgress,
  }) async {
    final streamId = _allocateStreamId();
    final fragments = SecureCapsuleFragmenter.fragment(
      streamId: streamId,
      capsule: capsule.bytes,
      maximumPayload: maximumPayload,
    );
    final receiver = SecureCapsuleReassembler(
      streamId: streamId,
      capsuleLength: capsule.byteLength,
      fragmentCount: fragments.length,
    );
    var transferred = 0;
    for (final fragment in fragments) {
      _checkActive(operation);
      final encoded = fragment.encode();
      final frame = SecureCapsuleFragment.decode(encoded);
      receiver.push(frame);
      final sink = frameSink;
      if (sink != null) {
        await sink(Uint8List.fromList(encoded));
      }
      transferred += frame.payload.length;
      onProgress(transferred);
      _checkActive(operation);
    }
    return receiver.finish();
  }

  OpaqueDeliveryCapsule? takeReceived() {
    if (_received.isEmpty) {
      return null;
    }
    final capsule = _received.removeFirst();
    _receivedBytes -= capsule.byteLength;
    return capsule;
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

  int _allocateStreamId() {
    final value = _nextStreamId;
    _nextStreamId = _nextStreamId == 0xffffffff ? 1 : _nextStreamId + 1;
    return value;
  }

  static void _checkActive(SecureTransportSendOperation operation) {
    if (operation.terminal) throw const SecureTransportCancelledException();
  }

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
}

/// A tiny receipt helper used by host tests to ensure a retry retains the
/// original immutable bytes and digest.
SecureExactCapsuleRetry exactCapsuleRetry(Uint8List bytes) =>
    SecureExactCapsuleRetry(bytes);

// Digest helper for assertions about the exact immutable capsule bytes.
Uint8List loopbackCapsuleDigest(Uint8List bytes) =>
    Uint8List.fromList(crypto.sha256.convert(bytes).bytes);
