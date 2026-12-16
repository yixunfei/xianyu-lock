import 'dart:async';

final class PasswordVaultV1MutationContext<TSession, TEntry, TVersion> {
  const PasswordVaultV1MutationContext({
    required this.session,
    required this.entry,
    required this.version,
  });

  final TSession session;
  final TEntry entry;
  final TVersion version;
}

final class PasswordVaultV1MutationLease<TSession, TEntry, TVersion> {
  const PasswordVaultV1MutationLease._({
    required this.context,
    required this.epoch,
    required this.sequence,
  });

  final PasswordVaultV1MutationContext<TSession, TEntry, TVersion> context;
  final int epoch;
  final int sequence;

  TSession get session => context.session;
  TEntry get entry => context.entry;
  TVersion get version => context.version;
}

final class PasswordVaultV1MutationStale implements Exception {
  const PasswordVaultV1MutationStale();
}

typedef PasswordVaultV1MutationLeaseValidator<TSession, TEntry, TVersion> =
    bool Function(
      PasswordVaultV1MutationLease<TSession, TEntry, TVersion> lease,
    );

final class PasswordVaultV1MutationCoordinator<TSession, TEntry, TVersion> {
  Future<void> _tail = Future<void>.value();
  var _epoch = 0;
  var _sequence = 0;
  var _disposed = false;

  Future<TResult> run<TResult>({
    required PasswordVaultV1MutationContext<TSession, TEntry, TVersion>
    Function()
    capture,
    required PasswordVaultV1MutationLeaseValidator<TSession, TEntry, TVersion>
    isCurrent,
    required Future<TResult> Function(
      PasswordVaultV1MutationLease<TSession, TEntry, TVersion> lease,
    )
    operation,
    required FutureOr<void> Function(
      PasswordVaultV1MutationLease<TSession, TEntry, TVersion> lease,
      TResult result,
      bool isCurrent,
    )
    apply,
  }) async {
    final lease = _captureLease(capture);
    final predecessor = _tail;
    final completed = Completer<void>();
    _tail = completed.future;
    try {
      await predecessor;
      _ensureCurrent(lease, isCurrent);
      final result = await operation(lease);
      final currentAfterOperation = _isCurrent(lease, isCurrent);
      await apply(lease, result, currentAfterOperation);
      return result;
    } on Object {
      invalidate();
      rethrow;
    } finally {
      completed.complete();
    }
  }

  void invalidate() {
    _epoch++;
  }

  void dispose() {
    _disposed = true;
    invalidate();
  }

  PasswordVaultV1MutationLease<TSession, TEntry, TVersion> _captureLease(
    PasswordVaultV1MutationContext<TSession, TEntry, TVersion> Function()
    capture,
  ) {
    if (_disposed) {
      throw const PasswordVaultV1MutationStale();
    }
    return PasswordVaultV1MutationLease<TSession, TEntry, TVersion>._(
      context: capture(),
      epoch: _epoch,
      sequence: _sequence++,
    );
  }

  bool _isCurrent(
    PasswordVaultV1MutationLease<TSession, TEntry, TVersion> lease,
    PasswordVaultV1MutationLeaseValidator<TSession, TEntry, TVersion> validator,
  ) {
    return !_disposed && lease.epoch == _epoch && validator(lease);
  }

  void _ensureCurrent(
    PasswordVaultV1MutationLease<TSession, TEntry, TVersion> lease,
    PasswordVaultV1MutationLeaseValidator<TSession, TEntry, TVersion> validator,
  ) {
    if (!_isCurrent(lease, validator)) {
      throw const PasswordVaultV1MutationStale();
    }
  }
}
