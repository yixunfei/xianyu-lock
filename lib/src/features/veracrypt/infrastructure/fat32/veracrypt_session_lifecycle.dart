import 'dart:async';

import 'package:meta/meta.dart';

/// Admission and draining boundary for an unlocked session's async work.
@internal
final class VeraCryptSessionLifecycle {
  final VeraCryptSessionOperationGate _operationGate =
      VeraCryptSessionOperationGate();
  final Object _scopeKey = Object();
  bool _closing = false;

  bool get isClosing => _closing;

  bool get hasActiveScope {
    final lease = Zone.current[_scopeKey];
    return lease is VeraCryptSessionLifecycleLease && lease.isActive;
  }

  void ensureAccess() {
    if (_closing && !hasActiveScope) {
      throw StateError('VeraCrypt session is closed');
    }
  }

  void startClosing() => _closing = true;

  Future<T> runOperation<T>(Future<T> Function() operation) {
    ensureAccess();
    return _operationGate.run(operation);
  }

  Future<T> runScope<T>(Future<T> Function() action) {
    ensureAccess();
    final lease = VeraCryptSessionLifecycleLease();
    return _operationGate.run(() async {
      try {
        return await runZoned<Future<T>>(
          action,
          zoneValues: <Object, Object>{_scopeKey: lease},
        );
      } finally {
        lease.release();
      }
    });
  }

  Future<void> drain() => _operationGate.drain();
}

@internal
final class VeraCryptSessionLifecycleLease {
  bool isActive = true;

  void release() => isActive = false;
}

@internal
final class VeraCryptSessionOperationGate {
  int _activeOperations = 0;
  Completer<void>? _drained;

  Future<T> run<T>(Future<T> Function() operation) {
    _activeOperations += 1;
    return (() async {
      try {
        return await operation();
      } finally {
        _activeOperations -= 1;
        if (_activeOperations == 0) {
          final drained = _drained;
          _drained = null;
          if (drained != null && !drained.isCompleted) {
            drained.complete();
          }
        }
      }
    })();
  }

  Future<void> drain() {
    if (_activeOperations == 0) {
      return Future<void>.value();
    }
    return (_drained ??= Completer<void>()).future;
  }
}
