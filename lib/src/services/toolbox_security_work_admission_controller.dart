import 'dart:async';
import 'dart:collection';

import 'package:meta/meta.dart';

/// Small, immutable resource declaration for one expensive operation.
///
/// [estimatedAdditionalPeakBytes] is the operation's complete additional
/// transient-memory reservation and must include [memoryHardBytes]. The latter
/// separately identifies work that must also acquire a memory-hard lane.
/// Callers should capture only small descriptors in the scheduled body and
/// allocate or build workers after admission.
final class ToolboxSecurityWorkSpec {
  const ToolboxSecurityWorkSpec({
    required this.operationId,
    required this.estimatedAdditionalPeakBytes,
    required this.memoryHardBytes,
    required this.cpuSlots,
    this.exclusive = false,
  });

  static const int maxOperationIdCodeUnits = 128;

  final String operationId;
  final int estimatedAdditionalPeakBytes;
  final int memoryHardBytes;
  final int cpuSlots;
  final bool exclusive;
}

enum ToolboxSecurityWorkResourceLimit {
  transientMemoryBudget,
  memoryHardLaneBudget,
  cpuSlotBudget,
}

/// Stable fail-closed result for work that can never fit this controller.
///
/// The controller never reduces KDF parameters or silently alters the request.
final class ToolboxSecurityWorkResourceLimitException implements Exception {
  const ToolboxSecurityWorkResourceLimitException(this.limit);

  final ToolboxSecurityWorkResourceLimit limit;

  @override
  String toString() =>
      'Security work exceeds the configured ${limit.name} resource limit.';
}

final class ToolboxSecurityWorkDuplicateOperationException
    implements Exception {
  const ToolboxSecurityWorkDuplicateOperationException(this.operationId);

  final String operationId;

  @override
  String toString() => 'Security operation is already active.';
}

/// Cancellation is cooperative once work has acquired a permit.
///
/// [cancelledResultDisposalFailed] reports only that best-effort disposal of a
/// completed, cancelled result failed. It intentionally does not expose the
/// disposal exception, which may contain provider or platform details.
final class ToolboxSecurityWorkCancelledException implements Exception {
  const ToolboxSecurityWorkCancelledException({
    this.cancelledResultDisposalFailed = false,
  });

  final bool cancelledResultDisposalFailed;

  @override
  String toString() => 'Security operation cancelled.';
}

/// Isolate-local cooperative cancellation token.
///
/// Cancelling removes every queued operation using this token synchronously.
/// It cannot preempt a synchronous primitive or a worker already executing.
final class ToolboxSecurityWorkCancellationToken {
  bool _isCancelled = false;
  final Set<void Function()> _listeners = <void Function()>{};
  final Completer<void> _cancelledCompleter = Completer<void>();

  bool get isCancelled => _isCancelled;
  Future<void> get whenCancelled => _cancelledCompleter.future;

  void cancel() {
    if (_isCancelled) {
      return;
    }
    _isCancelled = true;
    _cancelledCompleter.complete();
    final listeners = List<void Function()>.of(_listeners);
    _listeners.clear();
    for (final listener in listeners) {
      listener();
    }
  }

  void Function() _listen(void Function() listener) {
    if (_isCancelled) {
      listener();
      return () {};
    }
    _listeners.add(listener);
    return () => _listeners.remove(listener);
  }
}

/// One idempotent reservation release.
///
/// Admission bodies never receive this object, so they cannot release capacity
/// before their result (including cancelled-result disposal) has settled.
final class ToolboxSecurityWorkLease {
  ToolboxSecurityWorkLease._({
    required this.operationId,
    required this._onRelease,
    this._onDoubleRelease,
  });

  @visibleForTesting
  factory ToolboxSecurityWorkLease.forTesting({
    required String operationId,
    required void Function() onRelease,
    void Function(String operationId)? onDoubleRelease,
  }) {
    return ToolboxSecurityWorkLease._(
      operationId: operationId,
      onRelease: onRelease,
      onDoubleRelease: onDoubleRelease,
    );
  }

  final String operationId;
  final void Function() _onRelease;
  final void Function(String operationId)? _onDoubleRelease;
  bool _isReleased = false;

  bool get isReleased => _isReleased;

  /// Returns `true` only for the release that actually returned resources.
  bool release() {
    if (_isReleased) {
      assert(() {
        _onDoubleRelease?.call(operationId);
        return true;
      }());
      return false;
    }
    _isReleased = true;
    _onRelease();
    return true;
  }
}

enum _ToolboxSecurityWorkState { queued, running, completed }

sealed class _ToolboxSecurityWorkOutcome<T> {
  const _ToolboxSecurityWorkOutcome();
}

final class _ToolboxSecurityWorkSuccess<T>
    extends _ToolboxSecurityWorkOutcome<T> {
  const _ToolboxSecurityWorkSuccess(this.value);

  final T value;
}

final class _ToolboxSecurityWorkFailure<T>
    extends _ToolboxSecurityWorkOutcome<T> {
  const _ToolboxSecurityWorkFailure(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

abstract class _ToolboxSecurityWorkEntry {
  ToolboxSecurityWorkSpec get spec;
  ToolboxSecurityWorkCancellationToken? get cancellationToken;
  _ToolboxSecurityWorkState state = _ToolboxSecurityWorkState.queued;
  void Function()? detachCancellationListener;

  bool get isCancelled => cancellationToken?.isCancelled ?? false;

  void completeQueuedCancellation();

  Future<void> execute({
    required ToolboxSecurityWorkLease lease,
    required void Function() onFinished,
  });
}

final class _ToolboxSecurityWorkEntryValue<T>
    extends _ToolboxSecurityWorkEntry {
  _ToolboxSecurityWorkEntryValue({
    required this.spec,
    required this.body,
    required this.cancellationToken,
    required this.disposeCancelledResult,
  });

  @override
  final ToolboxSecurityWorkSpec spec;
  final FutureOr<T> Function() body;
  @override
  final ToolboxSecurityWorkCancellationToken? cancellationToken;
  final FutureOr<void> Function(T result)? disposeCancelledResult;
  final Completer<T> completer = Completer<T>();

  @override
  void completeQueuedCancellation() {
    if (completer.isCompleted) {
      return;
    }
    completer.completeError(
      const ToolboxSecurityWorkCancelledException(),
      StackTrace.current,
    );
  }

  @override
  Future<void> execute({
    required ToolboxSecurityWorkLease lease,
    required void Function() onFinished,
  }) async {
    _ToolboxSecurityWorkOutcome<T>? outcome;
    try {
      final result = await Future<T>.sync(body);
      if (isCancelled) {
        var disposalFailed = false;
        final disposer = disposeCancelledResult;
        if (disposer != null) {
          try {
            await Future<void>.sync(() => disposer(result));
          } on Object {
            disposalFailed = true;
          }
        }
        outcome = _ToolboxSecurityWorkFailure<T>(
          ToolboxSecurityWorkCancelledException(
            cancelledResultDisposalFailed: disposalFailed,
          ),
          StackTrace.current,
        );
      } else {
        outcome = _ToolboxSecurityWorkSuccess<T>(result);
      }
    } on Object catch (error, stackTrace) {
      outcome = _ToolboxSecurityWorkFailure<T>(
        isCancelled ? const ToolboxSecurityWorkCancelledException() : error,
        stackTrace,
      );
    } finally {
      // Capacity remains reserved through cancelled-result disposal and every
      // body/disposer exception path. Completion is delivered only afterwards.
      lease.release();
      onFinished();
    }

    final completedOutcome = outcome;
    if (completedOutcome is _ToolboxSecurityWorkSuccess<T>) {
      completer.complete(completedOutcome.value);
      return;
    }
    final failure = completedOutcome as _ToolboxSecurityWorkFailure<T>;
    completer.completeError(failure.error, failure.stackTrace);
  }
}

/// Root-isolate FIFO admission controller for expensive security operations.
///
/// This is deliberately an isolate-local foundation, not a cross-isolate
/// coordinator. A body starts only after all of its declared resources are
/// reserved. The queue never bypasses a blocked head entry, even if a later
/// entry would currently fit.
final class ToolboxSecurityWorkAdmissionController {
  ToolboxSecurityWorkAdmissionController({
    required this.totalTransientBudgetBytes,
    required this.memoryHardLaneCount,
    required this.totalCpuSlots,
    this.onDoubleReleaseForTesting,
  }) {
    if (totalTransientBudgetBytes <= 0) {
      throw ArgumentError.value(
        totalTransientBudgetBytes,
        'totalTransientBudgetBytes',
        'Must be positive.',
      );
    }
    if (memoryHardLaneCount < 0) {
      throw ArgumentError.value(
        memoryHardLaneCount,
        'memoryHardLaneCount',
        'Must not be negative.',
      );
    }
    if (totalCpuSlots <= 0) {
      throw ArgumentError.value(
        totalCpuSlots,
        'totalCpuSlots',
        'Must be positive.',
      );
    }
  }

  final int totalTransientBudgetBytes;
  final int memoryHardLaneCount;
  final int totalCpuSlots;
  @visibleForTesting
  final void Function(String operationId)? onDoubleReleaseForTesting;

  final Queue<_ToolboxSecurityWorkEntry> _queue =
      Queue<_ToolboxSecurityWorkEntry>();
  final Map<String, _ToolboxSecurityWorkEntry> _activeOperations =
      <String, _ToolboxSecurityWorkEntry>{};

  int _transientBytesInUse = 0;
  int _memoryHardBytesInUse = 0;
  int _memoryHardLanesInUse = 0;
  int _cpuSlotsInUse = 0;
  int _runningCount = 0;
  bool _exclusiveRunning = false;
  bool _isDraining = false;

  @visibleForTesting
  int get queuedCount => _queue.length;

  @visibleForTesting
  int get runningCount => _runningCount;

  @visibleForTesting
  int get transientBytesInUse => _transientBytesInUse;

  @visibleForTesting
  int get memoryHardBytesInUse => _memoryHardBytesInUse;

  @visibleForTesting
  int get memoryHardLanesInUse => _memoryHardLanesInUse;

  @visibleForTesting
  int get cpuSlotsInUse => _cpuSlotsInUse;

  Future<T> schedule<T>({
    required ToolboxSecurityWorkSpec spec,
    required FutureOr<T> Function() body,
    ToolboxSecurityWorkCancellationToken? cancellationToken,
    FutureOr<void> Function(T result)? disposeCancelledResult,
  }) {
    _validateSpec(spec);
    _validatePermanentFit(spec);
    if (_activeOperations.containsKey(spec.operationId)) {
      throw ToolboxSecurityWorkDuplicateOperationException(spec.operationId);
    }
    if (cancellationToken?.isCancelled ?? false) {
      return Future<T>.error(
        const ToolboxSecurityWorkCancelledException(),
        StackTrace.current,
      );
    }

    final entry = _ToolboxSecurityWorkEntryValue<T>(
      spec: spec,
      body: body,
      cancellationToken: cancellationToken,
      disposeCancelledResult: disposeCancelledResult,
    );
    _activeOperations[spec.operationId] = entry;
    _queue.addLast(entry);
    if (cancellationToken != null) {
      entry.detachCancellationListener = cancellationToken._listen(
        () => _cancelQueued(entry),
      );
    }
    _drain();
    return entry.completer.future;
  }

  void _validateSpec(ToolboxSecurityWorkSpec spec) {
    if (spec.operationId.isEmpty ||
        spec.operationId.length >
            ToolboxSecurityWorkSpec.maxOperationIdCodeUnits) {
      throw ArgumentError.value(
        spec.operationId,
        'spec.operationId',
        'Must contain 1-${ToolboxSecurityWorkSpec.maxOperationIdCodeUnits} '
            'code units.',
      );
    }
    if (spec.estimatedAdditionalPeakBytes < 0) {
      throw ArgumentError.value(
        spec.estimatedAdditionalPeakBytes,
        'spec.estimatedAdditionalPeakBytes',
        'Must not be negative.',
      );
    }
    if (spec.memoryHardBytes < 0 ||
        spec.memoryHardBytes > spec.estimatedAdditionalPeakBytes) {
      throw ArgumentError.value(
        spec.memoryHardBytes,
        'spec.memoryHardBytes',
        'Must be non-negative and included in the total peak estimate.',
      );
    }
    if (spec.cpuSlots <= 0) {
      throw ArgumentError.value(
        spec.cpuSlots,
        'spec.cpuSlots',
        'Must be positive.',
      );
    }
  }

  void _validatePermanentFit(ToolboxSecurityWorkSpec spec) {
    if (spec.estimatedAdditionalPeakBytes > totalTransientBudgetBytes) {
      throw const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
      );
    }
    if (spec.memoryHardBytes > 0 && memoryHardLaneCount == 0) {
      throw const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.memoryHardLaneBudget,
      );
    }
    if (spec.cpuSlots > totalCpuSlots) {
      throw const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.cpuSlotBudget,
      );
    }
  }

  void _cancelQueued(_ToolboxSecurityWorkEntry entry) {
    if (entry.state != _ToolboxSecurityWorkState.queued) {
      return;
    }
    final removed = _queue.remove(entry);
    assert(removed, 'Queued admission entry was missing from the FIFO queue.');
    entry.state = _ToolboxSecurityWorkState.completed;
    entry.detachCancellationListener?.call();
    entry.detachCancellationListener = null;
    _removeActiveEntry(entry);
    entry.completeQueuedCancellation();
    _drain();
  }

  void _drain() {
    if (_isDraining) {
      return;
    }
    _isDraining = true;
    try {
      while (_queue.isNotEmpty) {
        final next = _queue.first;
        if (next.isCancelled) {
          _cancelQueued(next);
          continue;
        }
        if (!_canAcquire(next.spec)) {
          return;
        }
        _queue.removeFirst();
        _start(next);
      }
    } finally {
      _isDraining = false;
    }
  }

  bool _canAcquire(ToolboxSecurityWorkSpec spec) {
    if (_exclusiveRunning) {
      return false;
    }
    if (spec.exclusive && _runningCount != 0) {
      return false;
    }
    final memoryHardLanes = spec.memoryHardBytes > 0 ? 1 : 0;
    return _transientBytesInUse + spec.estimatedAdditionalPeakBytes <=
            totalTransientBudgetBytes &&
        _memoryHardLanesInUse + memoryHardLanes <= memoryHardLaneCount &&
        _cpuSlotsInUse + spec.cpuSlots <= totalCpuSlots;
  }

  void _start(_ToolboxSecurityWorkEntry entry) {
    final spec = entry.spec;
    final memoryHardLanes = spec.memoryHardBytes > 0 ? 1 : 0;
    entry.state = _ToolboxSecurityWorkState.running;
    _transientBytesInUse += spec.estimatedAdditionalPeakBytes;
    _memoryHardBytesInUse += spec.memoryHardBytes;
    _memoryHardLanesInUse += memoryHardLanes;
    _cpuSlotsInUse += spec.cpuSlots;
    _runningCount += 1;
    _exclusiveRunning = spec.exclusive;

    final lease = ToolboxSecurityWorkLease._(
      operationId: spec.operationId,
      onDoubleRelease: onDoubleReleaseForTesting,
      onRelease: () {
        _transientBytesInUse -= spec.estimatedAdditionalPeakBytes;
        _memoryHardBytesInUse -= spec.memoryHardBytes;
        _memoryHardLanesInUse -= memoryHardLanes;
        _cpuSlotsInUse -= spec.cpuSlots;
        _runningCount -= 1;
        if (spec.exclusive) {
          _exclusiveRunning = false;
        }
        assert(_transientBytesInUse >= 0);
        assert(_memoryHardBytesInUse >= 0);
        assert(_memoryHardLanesInUse >= 0);
        assert(_cpuSlotsInUse >= 0);
        assert(_runningCount >= 0);
      },
    );

    unawaited(
      entry.execute(
        lease: lease,
        onFinished: () {
          entry.state = _ToolboxSecurityWorkState.completed;
          entry.detachCancellationListener?.call();
          entry.detachCancellationListener = null;
          _removeActiveEntry(entry);
          _drain();
        },
      ),
    );
  }

  void _removeActiveEntry(_ToolboxSecurityWorkEntry entry) {
    final removed = _activeOperations.remove(entry.spec.operationId);
    assert(
      identical(removed, entry),
      'Admission operation identity changed before completion.',
    );
  }
}
