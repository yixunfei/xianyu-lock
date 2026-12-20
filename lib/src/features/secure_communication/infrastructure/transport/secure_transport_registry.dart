import '../../application/communication_operation_result.dart';

import 'dart:async';

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_send_operation.dart';

/// Adapter boundary for a concrete byte transport. An adapter never receives
/// a peer identity or a plaintext message; it only moves one opaque capsule.
abstract interface class SecureTransportAdapter {
  SecureTransportKind get kind;

  Future<SecureTransportCapability> capability();

  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  });

  Future<void> cancel(String operationId);

  Stream<SecureTransportProgress> watchProgress(String operationId);
}

abstract interface class SecureTransportOperationIdProvider {
  String operationIdFor(OpaqueDeliveryCapsule capsule);
}

/// Optional lifecycle boundary for adapters that own sockets or HTTP clients.
/// The session invokes this only during its hard suspend/dispose boundary.
abstract interface class SecureTransportClosable {
  Future<void> close();
}

/// Registry and scheduler for concrete adapters. It owns the allow-list and
/// never interprets remote endpoint bytes as URLs or proxy configuration.
final class SecureTransportRegistry implements SecureTransportPort {
  SecureTransportRegistry(
    Iterable<SecureTransportAdapter> adapters, {
    this.maxConcurrentProbes =
        SecureCommunicationLimits.maxTransportCapabilityCount,
    this.capabilityProbeTimeout = const Duration(seconds: 5),
  }) : _adapters = _indexAdapters(adapters) {
    if (maxConcurrentProbes <= 0 ||
        maxConcurrentProbes >
            SecureCommunicationLimits.maxTransportCapabilityCount) {
      throw ArgumentError.value(maxConcurrentProbes, 'maxConcurrentProbes');
    }
    if (capabilityProbeTimeout <= Duration.zero ||
        capabilityProbeTimeout > const Duration(minutes: 1)) {
      throw ArgumentError.value(
        capabilityProbeTimeout,
        'capabilityProbeTimeout',
      );
    }
  }

  final Map<SecureTransportKind, SecureTransportAdapter> _adapters;
  final int maxConcurrentProbes;
  final Duration capabilityProbeTimeout;
  final Map<String, SecureTransportAdapter> _operations =
      <String, SecureTransportAdapter>{};
  final Set<String> _inFlightCapsules = <String>{};
  final Map<String, TransportDispatchReceipt> _recentReceipts = {};
  final Set<String> _cancelledOperations = {};
  final Set<SecureTransportKind> _unavailableAdapters = {};
  static const int _maxTrackedOperations = 256;
  static const int _maxInFlightCapsules = 256;

  @override
  Future<List<SecureTransportCapability>> capabilities() async {
    final entries = _adapters.entries.toList(growable: false);
    final values = <SecureTransportCapability>[];
    // Probe every configured adapter, but keep platform callbacks bounded. A
    // low concurrency setting must never silently hide an adapter from the
    // capability snapshot.
    for (
      var offset = 0;
      offset < entries.length;
      offset += maxConcurrentProbes
    ) {
      final end = (offset + maxConcurrentProbes).clamp(0, entries.length);
      values.addAll(
        await Future.wait(
          entries
              .sublist(offset, end)
              .map((entry) => _probeCapability(entry.key, entry.value)),
        ),
      );
    }
    if (values.length > SecureCommunicationLimits.maxTransportCapabilityCount) {
      throw StateError('Secure transport capability response is too large.');
    }
    return List<SecureTransportCapability>.unmodifiable(values);
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
    void Function(String operationId)? onOperationStarted,
    Future<void> Function(String operationId)? beforeOperationStarted,
    bool Function()? isCurrent,
  }) async {
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    _validateSelection(selection);
    final capsuleKey = _digestKey(capsule.sha256Digest);
    if (_inFlightCapsules.contains(capsuleKey) ||
        _inFlightCapsules.length >= _maxInFlightCapsules) {
      throw StateError('Secure transport dispatch capacity is exhausted.');
    }
    _inFlightCapsules.add(capsuleKey);
    final clock = Stopwatch()..start();
    try {
      final selected = await _selectForSend(
        selection,
        clock: clock,
        totalTimeout: totalTimeout,
        isCurrent: isCurrent,
      );
      _checkExactLength(selected.capability, capsule);
      if (capsule.byteLength > selected.capability.maxBytes) {
        throw StateError('Selected transport cannot carry this capsule.');
      }
      final remaining = totalTimeout - clock.elapsed;
      if (remaining <= Duration.zero) throw TimeoutException('total_timeout');
      return await _dispatch(
        selected: selected,
        capsule: capsule,
        selection: selection,
        totalTimeout: remaining,
        idleTimeout: idleTimeout < remaining ? idleTimeout : remaining,
        onOperationStarted: onOperationStarted,
        beforeOperationStarted: beforeOperationStarted,
        isCurrent: isCurrent,
      );
    } finally {
      clock.stop();
      _inFlightCapsules.remove(capsuleKey);
    }
  }

  /// Resolve an automatic choice once for the whole recorded attempt.
  /// sendExact rechecks only this route after persistence. Losing admission
  /// cannot silently start another route under the same write-ahead record.
  Future<SecureTransportSelection?> preflightSend({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required bool Function() isCurrent,
  }) async {
    _validateSelection(selection);
    try {
      final selected = await _selectForSend(
        selection,
        clock: Stopwatch()..start(),
        totalTimeout: const Duration(seconds: 35),
        isCurrent: isCurrent,
      );
      _checkExactLength(selected.capability, capsule);
      return SecureTransportSelection(
        kind: selected.capability.kind,
        explicitUserChoice: selection.explicitUserChoice,
      );
    } on CommunicationOperationIssue catch (issue) {
      if (issue != CommunicationOperationIssue.transportUnavailable) rethrow;
      return null;
    }
  }

  static void _checkExactLength(
    SecureTransportCapability capability,
    OpaqueDeliveryCapsule capsule,
  ) {
    if (capability.requiresExactBytes &&
        capsule.byteLength != capability.maxBytes) {
      throw SecureTransportLengthMismatch(capability.kind);
    }
  }

  static void _validateSelection(SecureTransportSelection selection) {
    if ((selection.kind == SecureTransportKind.publicCarrier ||
            selection.kind == SecureTransportKind.airGap) &&
        !selection.explicitUserChoice) {
      throw StateError('This transport requires an explicit operation choice.');
    }
    if (selection.kind == SecureTransportKind.automatic &&
        selection.explicitUserChoice) {
      throw StateError('Automatic transport cannot be explicitly confirmed.');
    }
  }

  Future<TransportDispatchReceipt> _dispatch({
    required _SelectedAdapter selected,
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
    required void Function(String)? onOperationStarted,
    required Future<void> Function(String)? beforeOperationStarted,
    required bool Function()? isCurrent,
  }) async {
    final adapter = selected.adapter;
    final id = adapter is SecureTransportOperationIdProvider
        ? (adapter as SecureTransportOperationIdProvider).operationIdFor(
            capsule,
          )
        : null;
    if (id != null) {
      if (!SecureCommunicationLimits.isSafeOperationId(id) ||
          _operations.containsKey(id) ||
          _recentReceipts.containsKey(id)) {
        throw StateError(
          'Transport operation id is invalid or already active.',
        );
      }
      _operations[id] = adapter;
    }
    TransportDispatchReceipt? receipt;
    final clock = Stopwatch()..start();
    try {
      if (beforeOperationStarted != null) {
        if (id == null) {
          throw StateError('Recorded sends require a reserved operation id.');
        }
        await beforeOperationStarted(id).timeout(totalTimeout);
      }
      if ((isCurrent != null && !isCurrent()) ||
          (id != null && _cancelledOperations.contains(id))) {
        throw const SecureTransportCancelledException();
      }
      final remaining = totalTimeout - clock.elapsed;
      if (remaining <= Duration.zero) throw TimeoutException('total_timeout');
      final pending = Future<TransportDispatchReceipt>.sync(
        () => adapter.sendExact(
          capsule: capsule,
          selection: selection,
          totalTimeout: remaining,
          idleTimeout: idleTimeout < remaining ? idleTimeout : remaining,
        ),
      );
      // Observe synchronous completion/failure even when a caller callback throws.
      unawaited(pending.then<void>((_) {}, onError: (Object _) {}));
      if (id != null) onOperationStarted?.call(id);
      receipt = await pending;
      if (id != null && _cancelledOperations.contains(id)) {
        throw const SecureTransportCancelledException();
      }
      if (id != null && receipt.operationId != id) {
        throw StateError('Transport changed its operation id mid-flight.');
      }
      _validateReceipt(receipt, capsule, selected.capability.kind);
      if (id == null && _operations.containsKey(receipt.operationId)) {
        throw StateError('Receipt names another active operation.');
      }
      _recordReceipt(receipt);
      return receipt;
    } catch (_) {
      // Never cancel the unrelated operation named by a forged receipt.
      final cleanupId = id ?? receipt?.operationId;
      if (cleanupId != null &&
          (cleanupId == id || !_operations.containsKey(cleanupId))) {
        await _cancelOwnedOperation(adapter, cleanupId);
      }
      rethrow;
    } finally {
      if (id != null) {
        _operations.remove(id);
        _cancelledOperations.remove(id);
      }
    }
  }

  void _recordReceipt(TransportDispatchReceipt receipt) {
    final previous = _recentReceipts[receipt.operationId];
    if (previous != null &&
        (previous.transport != receipt.transport ||
            previous.capsuleLength != receipt.capsuleLength ||
            !_sameBytes(previous.capsuleDigest, receipt.capsuleDigest))) {
      throw StateError(
        'Transport reused an operation id for a different capsule.',
      );
    }
    if (_operations.containsKey(receipt.operationId) && previous != null) {
      throw StateError('Transport reused a completed operation identity.');
    }
    _recentReceipts.remove(receipt.operationId);
    _recentReceipts[receipt.operationId] = receipt;
    if (_recentReceipts.length > _maxTrackedOperations) {
      _recentReceipts.remove(_recentReceipts.keys.first);
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final adapter = _operations[operationId];
    if (adapter != null) {
      _cancelledOperations.add(operationId);
      try {
        await adapter
            .cancel(operationId)
            .timeout(SecureTransportSendOperation.cancellationBudget);
      } on Object {
        _unavailableAdapters.add(adapter.kind);
        throw const SecureTransportIndeterminateException();
      }
    }
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      return const Stream<SecureTransportProgress>.empty();
    }
    final adapter = _operations[operationId];
    return adapter?.watchProgress(operationId) ??
        const Stream<SecureTransportProgress>.empty();
  }

  /// Sending probes only eligible routes, stopping at the first usable one.
  /// Capability probes may contact remote services, so the full UI snapshot
  /// must not be used as a prerequisite for an individual dispatch.
  Future<_SelectedAdapter> _selectForSend(
    SecureTransportSelection selection, {
    required Stopwatch clock,
    required Duration totalTimeout,
    required bool Function()? isCurrent,
  }) async {
    final kinds = selection.kind == SecureTransportKind.automatic
        ? secureAutomaticTransportPriority
        : <SecureTransportKind>[selection.kind];
    for (final kind in kinds) {
      final remaining = _selectionBudget(clock, totalTimeout, isCurrent);
      final adapter = _adapters[kind];
      if (adapter == null) continue;
      // Bound each await by the remaining operation budget. Timing out the
      // entire selector would leave it running and probing later routes.
      final capability = await _probeCapability(
        kind,
        adapter,
      ).timeout(remaining);
      _selectionBudget(clock, totalTimeout, isCurrent);
      if (capability.usable && capability.maxBytes > 0) {
        return _SelectedAdapter(adapter: adapter, capability: capability);
      }
    }
    throw CommunicationOperationIssue.transportUnavailable;
  }

  static Duration _selectionBudget(
    Stopwatch clock,
    Duration totalTimeout,
    bool Function()? isCurrent,
  ) {
    if (isCurrent != null && !isCurrent()) {
      throw const SecureTransportCancelledException();
    }
    final remaining = totalTimeout - clock.elapsed;
    if (remaining <= Duration.zero) throw TimeoutException('total_timeout');
    return remaining;
  }

  static Map<SecureTransportKind, SecureTransportAdapter> _indexAdapters(
    Iterable<SecureTransportAdapter> adapters,
  ) {
    final indexed = <SecureTransportKind, SecureTransportAdapter>{};
    for (final adapter in adapters) {
      if (adapter.kind == SecureTransportKind.automatic) {
        throw ArgumentError('Automatic is a selection mode, not an adapter.');
      }
      if (indexed.containsKey(adapter.kind)) {
        throw ArgumentError('Duplicate secure transport adapter.');
      }
      indexed[adapter.kind] = adapter;
      if (indexed.length >
          SecureCommunicationLimits.maxTransportCapabilityCount) {
        throw ArgumentError('Too many secure transport adapters.');
      }
    }
    return Map<SecureTransportKind, SecureTransportAdapter>.unmodifiable(
      indexed,
    );
  }

  Future<SecureTransportCapability> _probeCapability(
    SecureTransportKind kind,
    SecureTransportAdapter adapter,
  ) async {
    if (_unavailableAdapters.contains(kind)) {
      return _unavailable(kind, 'cancellation_unconfirmed');
    }
    try {
      final value = await adapter.capability().timeout(capabilityProbeTimeout);
      if (value.kind == SecureTransportKind.automatic ||
          value.kind != kind ||
          !value.structurallyValid) {
        return _unavailable(kind, 'malformed_capability');
      }
      return value;
    } on Object {
      return _unavailable(kind, 'probe_failed');
    }
  }

  static SecureTransportCapability _unavailable(
    SecureTransportKind kind,
    String reason,
  ) {
    return SecureTransportCapability(
      kind: kind,
      state: SecureCapabilityState.unavailable,
      reasonCode: reason,
      maxBytes: 0,
    );
  }

  static void _validateReceipt(
    TransportDispatchReceipt receipt,
    OpaqueDeliveryCapsule capsule,
    SecureTransportKind expectedKind,
  ) {
    if (receipt.status != SecureTransportReceiptStatus.transportAccepted ||
        receipt.transport != expectedKind ||
        receipt.capsuleLength != capsule.byteLength ||
        !_sameBytes(receipt.capsuleDigest, capsule.sha256Digest)) {
      throw StateError('Transport receipt is not bound to the exact capsule.');
    }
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

  static String _digestKey(List<int> digest) =>
      digest.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

  Future<void> _cancelOwnedOperation(
    SecureTransportAdapter adapter,
    String operationId,
  ) async {
    try {
      await adapter
          .cancel(operationId)
          .timeout(SecureTransportSendOperation.cancellationBudget);
    } on Object {
      _unavailableAdapters.add(adapter.kind);
      // Receipt validation remains the primary failure. Cleanup is best effort
      // because a provider may have lost the operation already.
    }
  }
}

final class _SelectedAdapter {
  const _SelectedAdapter({required this.adapter, required this.capability});

  final SecureTransportAdapter adapter;
  final SecureTransportCapability capability;
}

/// A small adapter useful only as a deterministic host oracle. It is
/// unverified by default; production wiring must never treat its local
/// delivery as evidence of peer authentication.
final class UnavailableSecureTransportAdapter
    implements SecureTransportAdapter {
  const UnavailableSecureTransportAdapter({
    required this.kind,
    this.reasonCode = 'platform_unavailable',
  });

  @override
  final SecureTransportKind kind;

  final String reasonCode;

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unavailable,
        reasonCode: reasonCode,
        maxBytes: 0,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) => Future<TransportDispatchReceipt>.error(
    StateError('Secure transport is unavailable.'),
  );

  @override
  Future<void> cancel(String operationId) async {}

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream<SecureTransportProgress>.empty();
}
