import 'secure_keyboard_challenge.dart';
import 'secure_keyboard_policy.dart';

enum SecureKeyboardSignalChannel { haptic, privateAudio, unavailable }

enum SecureKeyboardSignalFailure {
  unsupportedPlatform,
  hardwareUnavailable,
  permissionRejected,
  privateAudioNotAcknowledged,
  privateAudioRouteUnavailable,
  privateAudioRouteConfirmationRequired,
  privateAudioRouteChanged,
  platformProtocolRejected,
  capabilityTimedOut,
  playbackRejected,
  playbackTimedOut,
}

final class SecureKeyboardSignalCapability {
  const SecureKeyboardSignalCapability({
    required this.channel,
    required this.available,
    this.supportsAmplitudeControl = false,
    this.failure,
  });

  const SecureKeyboardSignalCapability.unavailable(
    SecureKeyboardSignalFailure this.failure,
  ) : channel = SecureKeyboardSignalChannel.unavailable,
      available = false,
      supportsAmplitudeControl = false;

  final SecureKeyboardSignalChannel channel;
  final bool available;
  final bool supportsAmplitudeControl;
  final SecureKeyboardSignalFailure? failure;
}

final class SecureKeyboardSignalException implements Exception {
  const SecureKeyboardSignalException(this.failure);

  final SecureKeyboardSignalFailure failure;

  @override
  String toString() => 'SecureKeyboardSignalException(${failure.name})';
}

abstract interface class SecureKeyboardSignalEmitter {
  Future<SecureKeyboardSignalCapability> probe(
    SecureKeyboardSideChannelConfig config,
  );

  Future<void> emit(
    SecureKeyboardChallenge challenge,
    SecureKeyboardSideChannelConfig config,
  );

  Future<void> dispose();
}
