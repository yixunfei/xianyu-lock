import 'dart:async';

import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_media_session_models.dart';
import 'steganography_carrier_ports.dart';
import 'steganography_media_session_ports.dart';

typedef SteganographyMediaProgressCallback = void Function(
  SteganographyMediaProgress progress,
);

/// Platform-neutral lifecycle owner for streaming carrier sessions.
///
/// Backends can write only to a temporary sink. This coordinator closes the
/// backend before committing, and rolls back on failure, cancellation,
/// deadline expiry, invalid progress, invalid reports, or commit failure.
/// The checkpoint immediately before commit is the cancellation boundary.
/// Once an atomic commit starts, a later cancellation cannot revoke a final
/// output that the transaction has already published successfully.
final class SteganographyMediaSessionCoordinator {
  SteganographyMediaSessionCoordinator({int Function()? clockMicros})
    : _clockMicros =
          clockMicros ?? (() => DateTime.now().microsecondsSinceEpoch);

  final int Function() _clockMicros;

  Future<SteganographyCarrierCapacityEstimate> estimateCapacity<TSource>({
    required SteganographyCarrierCapacityRequest<TSource> request,
    required SteganographyMediaSessionCapacityEstimator<TSource> backend,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
    SteganographyMediaProgressCallback? onProgress,
  }) async {
    _validateStart(request.probe, backend.codecId, budget, cancellation);
    SteganographyMediaOperationSession<SteganographyCarrierCapacityEstimate>?
    session;
    try {
      session = await backend.openCapacity(
        request,
        budget: budget,
        cancellation: cancellation,
      );
      final estimate =
          await _SessionExecution<SteganographyCarrierCapacityEstimate>(
            session: session,
            budget: budget,
            cancellation: cancellation,
            clockMicros: _clockMicros,
            onProgress: onProgress,
          ).run();
      _validateCapacityEstimate(estimate, request: request, budget: budget);
      await session.close();
      if (session.state != SteganographyMediaSessionState.closed) {
        throw StateError('Media capacity session did not close.');
      }
      _checkpoint(budget, cancellation);
      return estimate;
    } catch (error, stackTrace) {
      final cleanupError = await _cleanupSession(session);
      if (cleanupError != null) {
        throw SteganographyMediaSessionCleanupException(
          primaryError: error,
          cleanupError: cleanupError,
        );
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<SteganographyMediaCommittedWrite<TOutput>>
  embed<TSource, TSink, TOutput>({
    required SteganographyCarrierEmbedRequest<TSource> request,
    required SteganographyMediaSessionEmbedder<TSource, TSink> backend,
    required SteganographyTransactionalOutputPort<TSink, TOutput> outputPort,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
    SteganographyMediaProgressCallback? onProgress,
  }) {
    return _runWrite<TSink, TOutput>(
      operation: SteganographyMediaSessionOperation.embed,
      probe: request.probe,
      expectedLayout: request.layout,
      backendCodecId: backend.codecId,
      outputPort: outputPort,
      budget: budget,
      cancellation: cancellation,
      onProgress: onProgress,
      openSession: (output) => backend.openEmbed(
        request,
        output: output,
        budget: budget,
        cancellation: cancellation,
      ),
    );
  }

  Future<SteganographyMediaCommittedWrite<TOutput>>
  sanitize<TSource, TSink, TOutput>({
    required SteganographyCarrierSanitizeRequest<TSource> request,
    required SteganographyMediaSessionSanitizer<TSource, TSink> backend,
    required SteganographyTransactionalOutputPort<TSink, TOutput> outputPort,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
    SteganographyMediaProgressCallback? onProgress,
  }) {
    return _runWrite<TSink, TOutput>(
      operation: SteganographyMediaSessionOperation.sanitize,
      probe: request.probe,
      expectedLayout: null,
      backendCodecId: backend.codecId,
      outputPort: outputPort,
      budget: budget,
      cancellation: cancellation,
      onProgress: onProgress,
      openSession: (output) => backend.openSanitize(
        request,
        output: output,
        budget: budget,
        cancellation: cancellation,
      ),
    );
  }

  Future<SteganographyCarrierRevealOutcome> reveal<TSource>({
    required SteganographyCarrierRevealRequest<TSource> request,
    required SteganographyMediaSessionRevealer<TSource> backend,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
    SteganographyMediaProgressCallback? onProgress,
  }) async {
    _validateStart(request.probe, backend.codecId, budget, cancellation);
    SteganographyMediaOperationSession<SteganographyCarrierRevealOutcome>?
    session;
    SteganographyCarrierRevealOutcome? outcome;
    try {
      session = await backend.openReveal(
        request,
        budget: budget,
        cancellation: cancellation,
      );
      outcome = await _SessionExecution<SteganographyCarrierRevealOutcome>(
        session: session,
        budget: budget,
        cancellation: cancellation,
        clockMicros: _clockMicros,
        onProgress: onProgress,
      ).run();
      if (outcome.codecId != backend.codecId) {
        throw StateError('Media reveal session changed codec identity.');
      }
      await session.close();
      if (session.state != SteganographyMediaSessionState.closed) {
        throw StateError('Media reveal session did not close.');
      }
      _checkpoint(budget, cancellation);
      return outcome;
    } catch (error, stackTrace) {
      outcome?.prepared.wipe();
      final cleanupError = await _cleanupSession(session);
      if (cleanupError != null) {
        throw SteganographyMediaSessionCleanupException(
          primaryError: error,
          cleanupError: cleanupError,
        );
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<SteganographyMediaCommittedWrite<TOutput>> _runWrite<TSink, TOutput>({
    required SteganographyMediaSessionOperation operation,
    required SteganographyCarrierProbeMatch probe,
    required SteganographyCarrierPayloadLayout? expectedLayout,
    required SteganographyCarrierCodecId backendCodecId,
    required SteganographyTransactionalOutputPort<TSink, TOutput> outputPort,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
    required Future<
      SteganographyMediaOperationSession<SteganographyMediaWriteReport>
    >
    Function(SteganographyWritableOutput<TSink> output)
    openSession,
    SteganographyMediaProgressCallback? onProgress,
  }) async {
    _validateStart(probe, backendCodecId, budget, cancellation);
    final profile = probe.capabilities.outputProfile!;
    SteganographyOutputTransaction<TSink, TOutput>? transaction;
    SteganographyMediaOperationSession<SteganographyMediaWriteReport>? session;
    try {
      transaction = await outputPort.begin(
        SteganographyOutputTransactionRequest(
          operation: operation,
          codecId: backendCodecId,
          outputProfile: profile,
          maximumOutputBytes: budget.maxOutputBytes,
          maximumTemporaryBytes: budget.maxTemporaryBytes,
        ),
      );
      _requireOpenTransaction(transaction);
      _checkpoint(budget, cancellation);
      session = await openSession(transaction.writable);
      final report = await _SessionExecution<SteganographyMediaWriteReport>(
        session: session,
        budget: budget,
        cancellation: cancellation,
        clockMicros: _clockMicros,
        onProgress: onProgress,
      ).run();
      _validateWriteReport(
        report,
        operation: operation,
        probe: probe,
        expectedLayout: expectedLayout,
        budget: budget,
      );
      await session.close();
      if (session.state != SteganographyMediaSessionState.closed) {
        throw StateError('Media write session did not close.');
      }
      _checkpoint(budget, cancellation);
      // Commit is the final atomic publication boundary. Cancellation is
      // intentionally not re-checked after a successful commit.
      final output = await transaction.commit();
      if (transaction.state != SteganographyOutputTransactionState.committed) {
        throw StateError('Media output transaction did not commit.');
      }
      return SteganographyMediaCommittedWrite<TOutput>(
        output: output,
        report: report,
      );
    } catch (error, stackTrace) {
      final cleanupError = await _cleanupWrite(session, transaction);
      if (cleanupError != null) {
        throw SteganographyMediaSessionCleanupException(
          primaryError: error,
          cleanupError: cleanupError,
        );
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  void _validateStart(
    SteganographyCarrierProbeMatch probe,
    SteganographyCarrierCodecId backendCodecId,
    SteganographyMediaSessionBudget budget,
    SteganographyMediaCancellationToken cancellation,
  ) {
    if (probe.codecId != backendCodecId) {
      throw StateError('Media session backend does not match the probe.');
    }
    budget.validateProbe(probe);
    _checkpoint(budget, cancellation);
  }

  void _checkpoint(
    SteganographyMediaSessionBudget budget,
    SteganographyMediaCancellationToken cancellation,
  ) {
    cancellation.throwIfCancellationRequested();
    budget.checkDeadline(nowEpochMicros: _clockMicros());
  }
}

void _validateCapacityEstimate<TSource>(
  SteganographyCarrierCapacityEstimate estimate, {
  required SteganographyCarrierCapacityRequest<TSource> request,
  required SteganographyMediaSessionBudget budget,
}) {
  final temporaryStorageBytes = estimate.resources.temporaryStorageBytes;
  if (estimate.codecId != request.probe.codecId ||
      estimate.layout != request.layout ||
      (temporaryStorageBytes != null &&
          temporaryStorageBytes > budget.maxTemporaryBytes)) {
    throw StateError('Media capacity estimate is inconsistent.');
  }
}

final class _SessionExecution<TResult> {
  const _SessionExecution({
    required this.session,
    required this.budget,
    required this.cancellation,
    required this.clockMicros,
    required this.onProgress,
  });

  final SteganographyMediaOperationSession<TResult> session;
  final SteganographyMediaSessionBudget budget;
  final SteganographyMediaCancellationToken cancellation;
  final int Function() clockMicros;
  final SteganographyMediaProgressCallback? onProgress;

  Future<TResult> run() async {
    if (session.state == SteganographyMediaSessionState.closed) {
      throw StateError('Media backend returned a closed session.');
    }
    final failure = Completer<TResult>();
    final validator = SteganographyMediaProgressValidator();
    final subscription = session.progress.listen(
      (progress) => _handleProgress(progress, validator, failure),
      onError: (Object error, StackTrace stackTrace) {
        _fail(failure, error, stackTrace);
      },
    );
    final detachCancellation = cancellation.addListener(() {
      _fail(
        failure,
        const SteganographyMediaSessionCancelledException(),
        StackTrace.current,
      );
      _requestCancel();
    });
    final deadlineTimer = _armDeadline(failure);
    try {
      final result = await Future.any<TResult>(<Future<TResult>>[
        session.completion,
        failure.future,
      ]);
      _checkpoint();
      if (session.state != SteganographyMediaSessionState.succeeded) {
        throw StateError('Media session completed without success state.');
      }
      return result;
    } finally {
      deadlineTimer?.cancel();
      detachCancellation();
      await subscription.cancel();
    }
  }

  void _handleProgress(
    SteganographyMediaProgress progress,
    SteganographyMediaProgressValidator validator,
    Completer<TResult> failure,
  ) {
    try {
      _checkpoint();
      validator.add(progress);
      onProgress?.call(progress);
    } catch (error, stackTrace) {
      _fail(failure, error, stackTrace);
      _requestCancel();
    }
  }

  void _checkpoint() {
    cancellation.throwIfCancellationRequested();
    budget.checkDeadline(nowEpochMicros: clockMicros());
  }

  void _requestCancel() {
    unawaited(session.cancel().catchError((Object _) {}));
  }

  Timer? _armDeadline(Completer<TResult> failure) {
    final deadline = budget.deadlineEpochMicros;
    if (deadline == null) {
      return null;
    }
    final remaining = deadline - clockMicros();
    if (remaining <= 0) {
      _fail(
        failure,
        const SteganographyMediaSessionCancelledException(
          detailCode: 'media-session-deadline-expired',
        ),
        StackTrace.current,
      );
      _requestCancel();
      return null;
    }
    return Timer(Duration(microseconds: remaining), () {
      _fail(
        failure,
        const SteganographyMediaSessionCancelledException(
          detailCode: 'media-session-deadline-expired',
        ),
        StackTrace.current,
      );
      _requestCancel();
    });
  }

  void _fail(Completer<TResult> failure, Object error, StackTrace stackTrace) {
    if (!failure.isCompleted) {
      failure.completeError(error, stackTrace);
    }
  }
}

void _requireOpenTransaction(
  SteganographyOutputTransaction<Object?, Object?> transaction,
) {
  if (transaction.state != SteganographyOutputTransactionState.open) {
    throw StateError('Media output transaction is not open.');
  }
}

void _validateWriteReport(
  SteganographyMediaWriteReport report, {
  required SteganographyMediaSessionOperation operation,
  required SteganographyCarrierProbeMatch probe,
  required SteganographyCarrierPayloadLayout? expectedLayout,
  required SteganographyMediaSessionBudget budget,
}) {
  if (report.operation != operation ||
      report.codecId != probe.codecId ||
      report.outputProfile.id != probe.capabilities.outputProfile?.id ||
      report.sourceBytes != probe.metadata.sourceBytes ||
      report.outputBytes > budget.maxOutputBytes) {
    throw StateError('Media session write report is inconsistent.');
  }
  final capacity = report.capacity;
  if (expectedLayout != null && capacity?.layout != expectedLayout) {
    throw StateError('Media embed report changed the payload layout.');
  }
}

Future<Object?> _cleanupWrite<TSink, TOutput>(
  SteganographyMediaOperationSession<Object?>? session,
  SteganographyOutputTransaction<TSink, TOutput>? transaction,
) async {
  Object? cleanupError = await _cleanupSession(session);
  if (transaction != null &&
      transaction.state != SteganographyOutputTransactionState.committed &&
      transaction.state != SteganographyOutputTransactionState.rolledBack) {
    try {
      await transaction.rollback();
    } catch (error) {
      cleanupError ??= error;
    }
  }
  return cleanupError;
}

Future<Object?> _cleanupSession(
  SteganographyMediaOperationSession<Object?>? session,
) async {
  if (session == null) {
    return null;
  }
  Object? cleanupError;
  try {
    await session.cancel();
  } catch (error) {
    cleanupError = error;
  }
  try {
    await session.close();
  } catch (error) {
    cleanupError ??= error;
  }
  return cleanupError;
}
