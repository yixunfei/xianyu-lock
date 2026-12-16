import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Android haptics are permissioned, registered, and duration padded', () {
    final manifest = _read('android/app/src/main/AndroidManifest.xml');
    final activity = _read(
      'android/app/src/main/kotlin/app/vocabulary/'
      'cipher_vault_toolbox/MainActivity.kt',
    );
    final plugin = _read(
      'android/app/src/main/kotlin/app/vocabulary/'
      'cipher_vault_toolbox/SecureKeyboardSignalPlugin.kt',
    );

    expect(manifest, contains('android.permission.VIBRATE'));
    expect(manifest, contains('android.hardware.vibrator'));
    expect(manifest, contains('android:required="false"'));
    expect(activity, contains('secureKeyboardSignalPlugin.register('));
    expect(activity, contains('secureKeyboardSignalPlugin.close()'));
    expect(plugin, contains('cipher_vault/secure_keyboard_signal'));
    expect(plugin, contains('VibratorManager::class.java'));
    expect(plugin, contains('VibrationEffect.createWaveform'));
    expect(plugin, contains('VibrationAttributes.USAGE_ALARM'));
    expect(plugin, contains('AudioAttributes.USAGE_ALARM'));
    expect(plugin, contains('mutableListOf<Long>()'));
    expect(plugin, contains('maximumPatternDurationMs(request)'));
    expect(plugin, contains('maximumDuration - timings.sum()'));
    expect(plugin, contains('KEY_DURATION_MS to pattern.durationMs'));
  });

  test('iOS haptics pad and report a fixed maximum duration', () {
    final project = _read('ios/Runner.xcodeproj/project.pbxproj');
    final registry = _read('ios/Runner/RunnerSecurityPluginRegistry.swift');
    final plugin = _read('ios/Runner/SecureKeyboardSignalPlugin.swift');

    expect(project, contains('SecureKeyboardSignalPlugin.swift'));
    expect(registry, contains('secureKeyboardSignalPlugin.register('));
    expect(plugin, contains('CHHapticEngine'));
    expect(plugin, contains('let maximumGroup = 4 * pulseDuration'));
    expect(plugin, contains('let fixedDuration ='));
    expect(plugin, contains('let paddingDuration = fixedDuration - position'));
    expect(plugin, contains('.hapticIntensity, value: 0'));
    expect(plugin, contains('duration: paddingDuration'));
    expect(plugin, contains('pattern.duration * 1_000'));
  });

  test('private audio routing is wired on every supported desktop host', () {
    final android = _read(
      'android/app/src/main/kotlin/app/vocabulary/'
      'cipher_vault_toolbox/SecureKeyboardSignalPlugin.kt',
    );
    final ios = _read('ios/Runner/SecureKeyboardSignalPlugin.swift');
    final cmake = _read('windows/runner/CMakeLists.txt');
    final window = _read('windows/runner/flutter_window.cpp');
    final windows = _read('windows/runner/secure_keyboard_signal_channel.cpp');

    expect(android, contains('routes.all { route -> isPrivateAudioDevice'));
    expect(ios, contains('outputs.allSatisfy'));
    expect(cmake, contains('secure_keyboard_signal_channel.cpp'));
    expect(window, contains('SecureKeyboardSignalChannel'));
    expect(windows, contains('constexpr int32_t kProtocolVersion = 1'));
    expect(windows, contains('InspectAudioRoute'));
    expect(windows, contains('FindProcessPlaybackEndpoint'));
    expect(windows, contains('EndpointHasActiveProcessSession'));
    expect(windows, contains('AudioSessionStateActive'));
    expect(windows, contains('eRender, eMultimedia'));
    expect(windows, contains('IsPrivateFormFactor'));
    expect(windows, contains('HashEndpointId'));
    expect(windows, contains('BCRYPT_SHA256_ALGORITHM'));
    expect(windows, contains('endpointFingerprint'));
    expect(windows, isNot(contains('"endpointId"')));
  });
}

String _read(String path) => File(path).readAsStringSync();
