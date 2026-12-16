import '../../../services/secure_input/secure_keyboard_signal.dart';

String secureKeyboardSignalFailureTextKey(
  SecureKeyboardSignalFailure? failure, {
  required String fallbackKey,
}) {
  return switch (failure) {
    SecureKeyboardSignalFailure.hardwareUnavailable =>
      'cipher_vault.settings.secure_keyboard.signal.hardware_unavailable',
    SecureKeyboardSignalFailure.permissionRejected =>
      'cipher_vault.settings.secure_keyboard.signal.permission_rejected',
    SecureKeyboardSignalFailure.privateAudioNotAcknowledged =>
      'cipher_vault.settings.secure_keyboard.signal.private_audio_required',
    SecureKeyboardSignalFailure.privateAudioRouteUnavailable => 'cipher_vault.settings.secure_keyboard.signal.private_audio_route_unavailable',
    SecureKeyboardSignalFailure.privateAudioRouteConfirmationRequired => 'cipher_vault.settings.secure_keyboard.signal.private_audio_route_confirmation_required',
    SecureKeyboardSignalFailure.privateAudioRouteChanged => 'cipher_vault.settings.secure_keyboard.signal.private_audio_route_changed',
    SecureKeyboardSignalFailure.unsupportedPlatform =>
      'cipher_vault.settings.secure_keyboard.signal.unsupported',
    SecureKeyboardSignalFailure.capabilityTimedOut ||
    SecureKeyboardSignalFailure.playbackTimedOut =>
      'cipher_vault.settings.secure_keyboard.signal.timed_out',
    SecureKeyboardSignalFailure.platformProtocolRejected =>
      'cipher_vault.settings.secure_keyboard.signal.service_unavailable',
    SecureKeyboardSignalFailure.playbackRejected || null => fallbackKey,
  };
}
