import 'dart:async';

import 'durable_job_ports.dart';

/// A bounded failure returned when a native durable job cannot be completed.
///
/// The exception intentionally contains only operation/status metadata. It
/// never carries protocol bytes, receipts, or application plaintext.
final class SecureCommunicationDurableJobFailure implements Exception {
  const SecureCommunicationDurableJobFailure({
    required this.operation,
    required this.status,
    required this.errorCode,
    this.commitOutcome = SecureCommunicationCommitOutcome.recoveryRequired,
  });

  final SecureCommunicationDurableJobOperation operation;
  final SecureCommunicationDurableJobStatus status;
  final int errorCode;
  final SecureCommunicationCommitOutcome commitOutcome;

  bool get requiresRecovery =>
      errorCode == 17 ||
      commitOutcome == SecureCommunicationCommitOutcome.recoveryRequired ||
      commitOutcome == SecureCommunicationCommitOutcome.committed;

  @override
  String toString() =>
      'SecureCommunicationDurableJobFailure('
      'operation=${operation.name}, status=${status.name}, '
      'errorCode=$errorCode)';
}

/// Signals that the caller stopped waiting before the native operation became
/// observable as terminal. A `tooLate` cancellation means the transaction may
/// already have crossed its commit barrier; callers must recover/inspect the
/// durable aggregate before retrying instead of assuming rollback.
final class SecureCommunicationDurableJobTimeout implements Exception {
  const SecureCommunicationDurableJobTimeout({
    required this.operation,
    required this.timeout,
    required this.cancelDisposition,
    required this.outcomeMayHaveCommitted,
  });

  final SecureCommunicationDurableJobOperation operation;
  final Duration timeout;
  final SecureCommunicationDurableJobCancellation? cancelDisposition;
  final bool outcomeMayHaveCommitted;

  @override
  String toString() =>
      'SecureCommunicationDurableJobTimeout('
      'operation=${operation.name}, timeout=${timeout.inMilliseconds}ms, '
      'outcomeMayHaveCommitted=$outcomeMayHaveCommitted)';
}

typedef SecureCommunicationDurableJobDelay = Future<void> Function(
  Duration duration,
);

/// Converts the synchronous opaque job ABI into a bounded asynchronous
/// application operation. The native handle is always destroyed in `finally`;
/// a taken protected result remains independently owned by the returned value.
final class SecureCommunicationDurableJobRunner {
  SecureCommunicationDurableJobRunner(
    this.useCases, {
    this.pollInterval = const Duration(milliseconds: 50),
    this.defaultTimeout = const Duration(seconds: 30),
    SecureCommunicationDurableJobDelay? delay,
    this.revalidate,
  }) : _delay = delay ?? Future<void>.delayed {
    _validateDuration(pollInterval, 'pollInterval', _maxPollInterval);
    _validateDuration(defaultTimeout, 'defaultTimeout', _maxTimeout);
  }

  static const _maxPollInterval = Duration(seconds: 1);
  static const _maxTimeout = Duration(minutes: 5);

  final SecureCommunicationDurableJobUseCases useCases;
  final Duration pollInterval;
  final Duration defaultTimeout;
  final SecureCommunicationDurableJobDelay _delay;
  final Future<void> Function()? revalidate;

  Future<SecureCommunicationDurableJobResult> run(
    SecureCommunicationDurableJobRequest request, {
    Duration? timeout,
  }) async {
    final budget = timeout ?? defaultTimeout;
    _validateDuration(budget, 'timeout', _maxTimeout, allowZero: true);
    try {
      await revalidate?.call();
    } on Object {
      throw SecureCommunicationDurableJobFailure(
        operation: request.operation,
        status: SecureCommunicationDurableJobStatus.failed,
        errorCode: 12,
        commitOutcome: SecureCommunicationCommitOutcome.notCommitted,
      );
    }
    final job = useCases.start(request);
    final stopwatch = Stopwatch()..start();
    var interval = pollInterval;
    SecureCommunicationDurableJobStatus? previous;
    try {
      while (true) {
        final snapshot = job.poll();
        interval = snapshot.status == previous
            ? Duration(
                microseconds: (interval.inMicroseconds * 2).clamp(
                  pollInterval.inMicroseconds,
                  _maxPollInterval.inMicroseconds,
                ),
              )
            : pollInterval;
        previous = snapshot.status;
        if (snapshot.operation != request.operation) {
          throw SecureCommunicationDurableJobFailure(
            operation: request.operation,
            status: SecureCommunicationDurableJobStatus.failed,
            errorCode: 4,
          );
        }
        final terminal = await _takeTerminal(job, snapshot, request.operation);
        if (terminal != null) {
          return terminal;
        }
        final remaining = budget - stopwatch.elapsed;
        if (remaining <= Duration.zero) {
          throw _timeout(job, request.operation, budget);
        }
        await _delay(remaining < interval ? remaining : interval);
      }
    } finally {
      job.dispose();
    }
  }

  Future<SecureCommunicationDurableJobResult?> _takeTerminal(
    SecureCommunicationDurableJob job,
    SecureCommunicationDurableJobSnapshot snapshot,
    SecureCommunicationDurableJobOperation operation,
  ) async {
    switch (snapshot.status) {
      case SecureCommunicationDurableJobStatus.succeeded:
        SecureCommunicationDurableJobResult result;
        try {
          await revalidate?.call();
          result = job.takeResult();
        } on Object {
          throw SecureCommunicationDurableJobFailure(
            operation: operation,
            status: SecureCommunicationDurableJobStatus.failed,
            errorCode: 12,
            commitOutcome: snapshot.commitOutcome,
          );
        }
        if (result.operation != operation) {
          result.dispose();
          throw SecureCommunicationDurableJobFailure(
            operation: operation,
            status: SecureCommunicationDurableJobStatus.failed,
            errorCode: 4,
          );
        }
        return result;
      case SecureCommunicationDurableJobStatus.failed:
      case SecureCommunicationDurableJobStatus.cancelled:
      case SecureCommunicationDurableJobStatus.resultTaken:
        throw SecureCommunicationDurableJobFailure(
          operation: operation,
          status: snapshot.status,
          errorCode: snapshot.errorCode,
          commitOutcome: snapshot.commitOutcome,
        );
      case SecureCommunicationDurableJobStatus.queued:
      case SecureCommunicationDurableJobStatus.running:
      case SecureCommunicationDurableJobStatus.committing:
        return null;
    }
  }

  SecureCommunicationDurableJobTimeout _timeout(
    SecureCommunicationDurableJob job,
    SecureCommunicationDurableJobOperation operation,
    Duration budget,
  ) {
    SecureCommunicationDurableJobCancellation? disposition;
    try {
      disposition = job.cancel();
    } on Object {
      disposition = null;
    }
    return SecureCommunicationDurableJobTimeout(
      operation: operation,
      timeout: budget,
      cancelDisposition: disposition,
      outcomeMayHaveCommitted:
          disposition == null ||
          disposition == SecureCommunicationDurableJobCancellation.terminal ||
          disposition == SecureCommunicationDurableJobCancellation.tooLate,
    );
  }

  static void _validateDuration(
    Duration value,
    String name,
    Duration maximum, {
    bool allowZero = false,
  }) {
    if ((allowZero ? value < Duration.zero : value <= Duration.zero) ||
        value > maximum) {
      throw ArgumentError.value(value, name);
    }
  }
}
