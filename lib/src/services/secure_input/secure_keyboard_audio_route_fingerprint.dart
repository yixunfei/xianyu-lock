const int secureKeyboardAudioRouteFingerprintLength = 64;

final RegExp _secureKeyboardAudioRouteFingerprintPattern = RegExp(
  r'^[0-9a-f]{64}$',
);

/// Accepts only the canonical lowercase SHA-256 representation emitted by the
/// Windows host. Endpoint identifiers themselves never cross into Dart.
bool isValidSecureKeyboardAudioRouteFingerprint(Object? value) {
  return value is String &&
      value.length == secureKeyboardAudioRouteFingerprintLength &&
      _secureKeyboardAudioRouteFingerprintPattern.hasMatch(value);
}
