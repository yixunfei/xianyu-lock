import 'dart:async';

import 'package:meta/meta.dart';

import '../secure_secret/secure_secret_models.dart';
import '../toolbox_native_prompt_interaction.dart';
import 'controlled_external_operation.dart';
import 'secure_input_models.dart';
import 'secure_input_strategy.dart';

typedef PlatformSecureInputPrompt =
    Future<ToolboxSecureSecretResult> Function();

enum SecureInputBoundaryReadiness { ready, denied, timedOut }

final class SecureInputRuntime {
  const SecureInputRuntime._();

  static SecureInputMode _mode = SecureInputMode.flutterSecure;
  static SecureInputStrategyRouter? _router;
  static SecureInputStrategy? _installOwner;
  static bool _modeLatched = false;
  static bool _blocked = false;
  static bool _installed = false;
  static bool _nativeBoundaryRequired = false;
  static bool _nativeBoundarySynchronized = false;
  static bool _nativeSensitiveSurfaceAllowed = true;
  static ToolboxSecureInputDiagnostic? _nativeBoundaryDiagnostic;
  static Completer<bool>? _nativeBoundaryReadiness;
  static int _nativeBoundarySynchronizationEpoch = 0;
  static int _sessionInvalidationGeneration = 0;

  /// Rejects ordinary clipboard results that outlive a security invalidation.
  static int get sessionInvalidationGeneration =>
      _sessionInvalidationGeneration;

  static SecureInputMode get mode => _mode;

  static bool get blocked => _blocked;

  static bool get installed => _installed;

  static bool get nativeSensitiveSurfaceAvailable =>
      !_nativeBoundaryRequired ||
      _nativeBoundarySynchronized && _nativeSensitiveSurfaceAllowed;

  static ToolboxSecureInputDiagnostic? get nativeBoundaryDiagnostic =>
      _nativeBoundaryDiagnostic;

  static int get nativeBoundarySynchronizationEpoch =>
      _nativeBoundarySynchronizationEpoch;

  /// Whether this process has latched the high-risk identity.
  ///
  /// Blocking or uninstalling the active strategy must not downgrade the
  /// process identity. In particular, memory-lock consent remains forbidden
  /// until a full process restart clears the latch.
  static bool get highRiskModeLatched => _modeLatched && _mode.isHighRisk;

  static void install({
    required SecureInputMode mode,
    required SecureInputStrategy flutterStrategy,
    required SecureInputStrategy platformStrategy,
  }) {
    if (flutterStrategy.mode != SecureInputMode.flutterSecure) {
      throw ArgumentError.value(flutterStrategy.mode, 'flutterStrategy');
    }
    if (platformStrategy.mode != SecureInputMode.platformNative) {
      throw ArgumentError.value(platformStrategy.mode, 'platformStrategy');
    }
    if (_modeLatched && _mode != mode) {
      blockAndInvalidate();
      throw StateError(
        'Changing secure input mode requires a process restart.',
      );
    }
    if (_installed && !identical(_installOwner, flutterStrategy)) {
      throw StateError(
        'The process-wide secure input mode has already been installed.',
      );
    }
    if (_installed) {
      return;
    }
    _router?.invalidateAll();
    _mode = mode;
    _modeLatched = true;
    _router = SecureInputStrategyRouter(
      mode: mode,
      strategies: <SecureInputStrategy>[flutterStrategy, platformStrategy],
    );
    _installOwner = flutterStrategy;
    _installed = true;
  }

  static void uninstall(SecureInputStrategy strategy) {
    if (!identical(_installOwner, strategy)) {
      return;
    }
    _router?.invalidateAll();
    _router = null;
    _installOwner = null;
    _installed = false;
  }

  static Future<ToolboxSecureSecretResult> routePrompt(
    ToolboxSecureSecretPrompt prompt, {
    required PlatformSecureInputPrompt platformPrompt,
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) async {
    if (_blocked) {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
      );
    }
    final router = _router;
    if (router == null) {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
      );
    }
    return router.prompt(
      prompt,
      platformPrompt: platformPrompt,
      promptInteractionCoordinator: promptInteractionCoordinator,
    );
  }

  static void blockAndInvalidate() {
    if (_blocked) {
      return;
    }
    _blocked = true;
    _sessionInvalidationGeneration++;
    ControlledExternalOperationRegistry.revokePickers();
    _router?.invalidateAll();
  }

  static void invalidateActiveSessions() {
    _sessionInvalidationGeneration++;
    _router?.invalidateActive();
  }

  static int requireNativeBoundarySynchronization() {
    final previousReadiness = _nativeBoundaryReadiness;
    if (previousReadiness != null && !previousReadiness.isCompleted) {
      previousReadiness.complete(false);
    }
    _nativeBoundarySynchronizationEpoch += 1;
    _nativeBoundaryRequired = true;
    _nativeBoundarySynchronized = false;
    _nativeSensitiveSurfaceAllowed = false;
    _nativeBoundaryDiagnostic = null;
    _nativeBoundaryReadiness = Completer<bool>();
    return _nativeBoundarySynchronizationEpoch;
  }

  static bool updateNativeSecurityBoundary({
    required int synchronizationEpoch,
    required bool sensitiveSurfaceAllowed,
    ToolboxSecureInputDiagnostic? diagnostic,
  }) {
    if (!_nativeBoundaryRequired ||
        synchronizationEpoch != _nativeBoundarySynchronizationEpoch) {
      return false;
    }
    _nativeBoundarySynchronized = true;
    _nativeSensitiveSurfaceAllowed = sensitiveSurfaceAllowed;
    _nativeBoundaryDiagnostic = sensitiveSurfaceAllowed ? null : diagnostic;
    final readiness = _nativeBoundaryReadiness;
    if (readiness != null && !readiness.isCompleted) {
      readiness.complete(sensitiveSurfaceAllowed);
    }
    return true;
  }

  static Future<SecureInputBoundaryReadiness> waitForNativeBoundary({
    Duration timeout = const Duration(seconds: 5),
  }) async {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    if (!_nativeBoundaryRequired) {
      return SecureInputBoundaryReadiness.ready;
    }
    if (_nativeBoundarySynchronized) {
      return _nativeSensitiveSurfaceAllowed
          ? SecureInputBoundaryReadiness.ready
          : SecureInputBoundaryReadiness.denied;
    }
    final readiness = _nativeBoundaryReadiness ??= Completer<bool>();
    try {
      final allowed = await readiness.future.timeout(timeout);
      return allowed
          ? SecureInputBoundaryReadiness.ready
          : SecureInputBoundaryReadiness.denied;
    } on TimeoutException {
      return SecureInputBoundaryReadiness.timedOut;
    }
  }

  @visibleForTesting
  static void resetForTesting() {
    _router?.invalidateAll();
    _mode = SecureInputMode.flutterSecure;
    _router = null;
    _installOwner = null;
    _modeLatched = false;
    _blocked = false;
    _installed = false;
    _nativeBoundaryRequired = false;
    _nativeBoundarySynchronized = false;
    _nativeSensitiveSurfaceAllowed = true;
    _nativeBoundaryDiagnostic = null;
    _nativeBoundaryReadiness = null;
    _nativeBoundarySynchronizationEpoch = 0;
  }
}
