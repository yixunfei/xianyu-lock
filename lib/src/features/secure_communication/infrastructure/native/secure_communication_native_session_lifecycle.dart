import 'secure_communication_native_models.dart';

/// Local fail-closed guard for an opaque Rust-owned MLS session handle.
///
/// This type is intentionally kept in the native infrastructure package and
/// is not exported from the secure-communication public barrel.
final class SecureCommunicationNativeSessionLifecycle {
  bool _disposed = false;
  bool _frozen = false;
  bool _disposeRetry = false;

  bool get isDisposed => _disposed;

  bool get isFrozen => _frozen;

  void markFrozen() {
    if (!_disposed) {
      _frozen = true;
    }
  }

  void requireUsable() {
    if (_disposed || _frozen) {
      throw SecureCommunicationNativeException(
        operation: _frozen ? 'session_handle_frozen' : 'session_handle',
        code: 9,
      );
    }
  }

  /// Starts destruction once, or retries an explicitly reported failure.
  bool beginDispose() {
    if (_disposed && !_disposeRetry) {
      return false;
    }
    _disposed = true;
    _disposeRetry = false;
    return true;
  }

  /// Allows destruction to be retried while permanently prohibiting use.
  void cancelDispose() {
    _disposeRetry = true;
  }
}
