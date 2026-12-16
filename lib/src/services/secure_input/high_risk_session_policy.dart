import 'package:flutter/foundation.dart';

import 'secure_input_runtime.dart';

abstract final class HighRiskSessionPolicy {
  static const Duration maximumClipboardTtl = Duration(seconds: 10);
  static const Duration maximumRevealTtl = Duration(seconds: 10);

  static bool get enabled => SecureInputRuntime.highRiskModeLatched;

  static bool get sensitiveOperationsAvailable =>
      SecureInputRuntime.installed && !SecureInputRuntime.blocked;

  static bool supportsProtectedDisplay({TargetPlatform? platform}) {
    final target = platform ?? defaultTargetPlatform;
    return !kIsWeb && target != TargetPlatform.linux;
  }

  static bool get canUseSensitiveSurface =>
      sensitiveOperationsAvailable &&
      (!enabled ||
          supportsProtectedDisplay() &&
              SecureInputRuntime.nativeSensitiveSurfaceAvailable);

  static Duration clipboardTtl(Duration requested) =>
      enabled ? _clampPositive(requested, maximumClipboardTtl) : requested;

  static Duration revealTtl(Duration requested) =>
      enabled ? _clampPositive(requested, maximumRevealTtl) : requested;

  static Duration _clampPositive(Duration requested, Duration maximum) {
    if (requested <= Duration.zero) {
      throw ArgumentError.value(requested, 'requested');
    }
    return requested > maximum ? maximum : requested;
  }
}
