import 'package:meta/meta.dart';

@internal
abstract final class SensitiveClipboardExitAuthorizationIssuer {
  static const Duration authorizationLifetime = Duration(seconds: 10);
  static final Stopwatch _monotonicClock = Stopwatch()..start();

  static SensitiveClipboardExitAuthorization issue(
    Duration ttl, {
    required bool Function() isCurrent,
    int Function()? clockMicros,
  }) {
    if (ttl <= Duration.zero) {
      throw ArgumentError.value(ttl, 'ttl');
    }
    final clock = clockMicros ?? _readMonotonicClock;
    final issuedAtMicros = clock();
    return SensitiveClipboardExitAuthorization._(
      ttl,
      isCurrent,
      clock,
      issuedAtMicros,
      issuedAtMicros + authorizationLifetime.inMicroseconds,
    );
  }

  static int _readMonotonicClock() => _monotonicClock.elapsedMicroseconds;
}

final class SensitiveClipboardExitAuthorization {
  SensitiveClipboardExitAuthorization._(
    this._ttl,
    this._isCurrent,
    this._clockMicros,
    this._issuedAtMicros,
    this._expiresAtMicros,
  );

  Duration _ttl;
  Duration get ttl => _ttl;

  /// A code may expire earlier than the limit approved by the user.
  /// Keep the same single-use authorization and its original expiry.
  void limitTtl(Duration maximum) {
    if (maximum <= Duration.zero) {
      throw ArgumentError.value(maximum, 'maximum');
    }
    if (maximum < _ttl) _ttl = maximum;
  }

  final bool Function() _isCurrent;
  final int Function() _clockMicros;
  final int _issuedAtMicros;
  final int _expiresAtMicros;
  bool _used = false;

  bool consume() {
    if (_used) {
      return false;
    }
    _used = true;
    try {
      final nowMicros = _clockMicros();
      return nowMicros >= _issuedAtMicros &&
          nowMicros < _expiresAtMicros &&
          _isCurrent();
    } on Object {
      return false;
    }
  }
}
