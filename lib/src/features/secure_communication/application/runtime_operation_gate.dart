import '../domain/conversation_models.dart';
import 'runtime_capability_admission.dart';

/// Refreshes real native/platform evidence at operation boundaries. A late
/// probe may never reopen a security generation that has been revoked.
final class SecureCommunicationRuntimeOperationGate {
  SecureCommunicationRuntimeOperationGate({
    required this.probe,
    required this.revokeNative,
    this.timeout = const Duration(seconds: 5),
    this.leaseDuration = const Duration(seconds: 5),
  }) {
    if (timeout <= Duration.zero ||
        timeout > const Duration(seconds: 10) ||
        leaseDuration <= Duration.zero ||
        leaseDuration > const Duration(seconds: 5)) {
      throw ArgumentError('Invalid runtime evidence budget.');
    }
  }

  final Future<SecureCommunicationRuntimeAdmission> Function() probe;
  final void Function() revokeNative;
  final Duration timeout;
  final Duration leaseDuration;
  final Stopwatch _clock = Stopwatch()..start();
  Duration? _expires;
  int _generation = 0;
  int _request = 0;
  bool _active = true;
  bool _strict = false;

  bool get available => _strict && localAvailable;
  bool get localAvailable =>
      _active && _expires != null && _clock.elapsed < _expires!;

  void setActive(bool active) {
    if (!active) revoke();
    _active = active;
  }

  void revoke() {
    _generation++;
    _expires = null;
    revokeNative();
  }

  Future<void> revalidate({bool localPreparation = false}) async {
    if (!_active) throw StateError('Communication inactive.');
    if (_expires != null &&
        _clock.elapsed < _expires! &&
        (localPreparation || _strict)) {
      return;
    }
    final generation = _generation;
    final request = ++_request;
    final started = _clock.elapsed;
    _expires = null;
    var abandoned = false;
    try {
      final result = await probe()
          .then((result) {
            if (abandoned) revoke();
            return result;
          })
          .timeout(timeout);
      if (!_active ||
          generation != _generation ||
          request != _request ||
          _clock.elapsed - started >= leaseDuration ||
          !(localPreparation
              ? result.localIdentityPreparationAvailable
              : result.isProfileAvailable(
                  SecureCommunicationProfile.strictV1,
                ))) {
        throw StateError('Communication evidence unavailable or revoked.');
      }
      _expires = started + leaseDuration;
      _strict = !localPreparation;
    } on Object {
      revoke();
      rethrow;
    } finally {
      abandoned = true;
    }
  }
}
