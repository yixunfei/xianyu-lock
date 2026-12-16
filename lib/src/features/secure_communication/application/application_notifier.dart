import 'dart:async';

/// Minimal application-layer observer contract without a Flutter dependency.
/// UI adapters may subscribe to state changes without importing framework code.
abstract class ApplicationNotifier {
  final List<void Function()> _listeners = [];
  bool _disposed = false;

  void addListener(void Function() listener) {
    if (_disposed) return;
    if (!_listeners.contains(listener)) _listeners.add(listener);
  }

  void removeListener(void Function() listener) => _listeners.remove(listener);

  void notifyListeners() {
    if (_disposed) return;
    for (final listener in List<void Function()>.of(_listeners)) {
      if (_disposed) break;
      if (!_listeners.contains(listener)) continue;
      try {
        listener();
      } on Object catch (error, stack) {
        // One observer must not prevent revocation reaching other owners.
        Zone.current.handleUncaughtError(error, stack);
      }
    }
  }

  void dispose() {
    _disposed = true;
    _listeners.clear();
  }
}
