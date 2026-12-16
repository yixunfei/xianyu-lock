import 'secure_keyboard_challenge.dart';
import 'secure_keyboard_policy.dart';
import 'secure_keyboard_signal_models.dart';

SecureKeyboardSignalEmitter createSecureKeyboardSignalEmitter() {
  return _UnsupportedSecureKeyboardSignalEmitter();
}

final class _UnsupportedSecureKeyboardSignalEmitter
    implements SecureKeyboardSignalEmitter {
  @override
  Future<SecureKeyboardSignalCapability> probe(
    SecureKeyboardSideChannelConfig config,
  ) async => const SecureKeyboardSignalCapability.unavailable(
    SecureKeyboardSignalFailure.unsupportedPlatform,
  );

  @override
  Future<void> emit(
    SecureKeyboardChallenge challenge,
    SecureKeyboardSideChannelConfig config,
  ) {
    throw const SecureKeyboardSignalException(
      SecureKeyboardSignalFailure.unsupportedPlatform,
    );
  }

  @override
  Future<void> dispose() async {}
}
