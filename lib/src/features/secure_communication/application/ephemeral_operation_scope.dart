import 'dart:async';

/// Owns outstanding asynchronous work for one non-recoverable conversation.
/// Completed work unregisters its cancellation hook instead of retaining one
/// listener on a never-completing cancellation future for every message.
final class EphemeralOperationScope {
  final Set<void Function()> _pending = {};
  bool _revoked = false;

  Future<T> observe<T>(Future<T> operation, {void Function(T)? disposeLate}) {
    final result = Completer<T>();
    void cancel() {
      if (!result.isCompleted) {
        result.completeError(StateError('Ephemeral operation revoked.'));
      }
    }

    if (_revoked) {
      cancel();
    } else {
      _pending.add(cancel);
    }
    operation.then<void>(
      (value) {
        _pending.remove(cancel);
        if (result.isCompleted) {
          disposeLate?.call(value);
        } else {
          result.complete(value);
        }
      },
      onError: (Object error, StackTrace stack) {
        _pending.remove(cancel);
        if (!result.isCompleted) result.completeError(error, stack);
      },
    );
    return result.future;
  }

  void revoke() {
    if (_revoked) return;
    _revoked = true;
    for (final cancel in _pending) {
      cancel();
    }
    _pending.clear();
  }
}
