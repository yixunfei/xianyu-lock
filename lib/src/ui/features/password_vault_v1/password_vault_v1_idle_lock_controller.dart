import 'dart:async';

typedef PasswordVaultV1IdleTimerFactory = Timer Function(
  Duration duration,
  void Function() callback,
);

final class PasswordVaultV1IdleLockController {
  PasswordVaultV1IdleLockController({
    PasswordVaultV1IdleTimerFactory? timerFactory,
  }) : _timerFactory = timerFactory ?? Timer.new;

  final PasswordVaultV1IdleTimerFactory _timerFactory;
  Timer? _timer;
  bool _disposed = false;

  void reset({
    required bool unlocked,
    required Duration timeout,
    required void Function() onTimeout,
  }) {
    if (_disposed) {
      return;
    }
    _timer?.cancel();
    _timer = null;
    if (!unlocked) {
      return;
    }
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    _timer = _timerFactory(timeout, () {
      _timer = null;
      if (!_disposed) {
        onTimeout();
      }
    });
  }

  void cancel() {
    _timer?.cancel();
    _timer = null;
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    cancel();
  }
}
