import 'secure_communication_limits.dart';

/// Frozen protocol clock: floor(UTC Unix milliseconds / 60,000).
///
/// POSIX time semantics apply, so leap seconds do not create extra slots.
abstract final class SecureTimeSlot {
  static const int millisecondsPerSlot = Duration.millisecondsPerMinute;
  static const int _maxDateTimeMillisecondsSinceEpoch = 8640000000000000;
  static int _lastObservedSlot = 0;

  /// Returns an isolate-local monotonic wall-clock slot. Native admission also
  /// checks OS-clock skew and the durable identity's anchored clock floor.
  static int now() {
    final observed = fromDateTime(DateTime.now());
    if (observed > _lastObservedSlot) _lastObservedSlot = observed;
    return _lastObservedSlot;
  }

  static int fromDateTime(DateTime value) {
    final milliseconds = value.toUtc().millisecondsSinceEpoch;
    if (milliseconds < 0) {
      throw ArgumentError.value(value, 'value');
    }
    final slot = milliseconds ~/ millisecondsPerSlot;
    SecureCommunicationLimits.requireUint64(slot, 'slot');
    return slot;
  }

  static DateTime start(int slot) {
    SecureCommunicationLimits.requireUint64(slot, 'slot');
    if (slot > _maxDateTimeMillisecondsSinceEpoch ~/ millisecondsPerSlot) {
      throw ArgumentError.value(slot, 'slot');
    }
    final milliseconds = slot * millisecondsPerSlot;
    return DateTime.fromMillisecondsSinceEpoch(milliseconds, isUtc: true);
  }
}
