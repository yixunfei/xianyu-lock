import 'dart:async';

import 'transport_ports.dart';

/// Shared monotonic budget across carrier encoding, verification and network
/// stages. Transport ownership supplies the timer and awaits cleanup on abort.
final class SecureArtifactOperationBudget {
  SecureArtifactOperationBudget(this.timeout, {Duration? idleTimeout})
    : idleTimeout = idleTimeout ?? timeout {
    if (timeout <= Duration.zero ||
        timeout > const Duration(minutes: 30) ||
        this.idleTimeout <= Duration.zero ||
        this.idleTimeout > timeout) {
      throw ArgumentError.value(timeout, 'timeout');
    }
  }

  final Duration timeout;
  // Carrier/provider stages expose no trustworthy payload-byte progress, so
  // none of their intermediate status callbacks can refresh this deadline.
  final Duration idleTimeout;
  final _clock = Stopwatch()..start();
  bool _cancelled = false;

  void cancel() => _cancelled = true;

  void check() {
    if (_cancelled) throw const SecureTransportCancelledException();
    if (_clock.elapsed >= timeout) throw TimeoutException('total_timeout');
    if (_clock.elapsed >= idleTimeout) throw TimeoutException('idle_timeout');
  }

  Duration get remaining {
    check();
    return idleTimeout - _clock.elapsed;
  }
}
