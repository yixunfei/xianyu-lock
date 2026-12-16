import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:local_auth/local_auth.dart';

import '../../../services/secure_input/android_hardware_auth.dart';
import '../../../services/secure_input/controlled_external_operation_domain.dart';
import 'asymmetric_key_access_focus_recovery.dart';

abstract interface class ToolboxAsymmetricKeyAuthenticator {
  Future<bool> authenticate({
    required String localizedReason,
    required bool biometricOnly,
    required bool sensitiveTransaction,
    required bool persistAcrossBackgrounding,
  });

  Future<bool> isDeviceSupported();

  Future<List<BiometricType>> getAvailableBiometrics();

  Future<bool> stopAuthentication();
}

ToolboxAsymmetricKeyAuthenticator createToolboxAsymmetricKeyAuthenticator([
  LocalAuthentication? delegate,
]) {
  return _LocalAuthAsymmetricKeyAuthenticator(delegate);
}

final class _LocalAuthAsymmetricKeyAuthenticator
    implements ToolboxAsymmetricKeyAuthenticator {
  _LocalAuthAsymmetricKeyAuthenticator([LocalAuthentication? delegate])
    : _delegate = delegate ?? LocalAuthentication();

  final LocalAuthentication _delegate;
  final _androidGate = AndroidHardwareAuth('asymmetric');

  @override
  Future<bool> authenticate({
    required String localizedReason,
    required bool biometricOnly,
    required bool sensitiveTransaction,
    required bool persistAcrossBackgrounding,
  }) {
    if (Platform.isAndroid) return _androidGate.authenticate(localizedReason);
    return _delegate.authenticate(
      localizedReason: localizedReason,
      biometricOnly: biometricOnly,
      sensitiveTransaction: sensitiveTransaction,
      persistAcrossBackgrounding: persistAcrossBackgrounding,
    );
  }

  @override
  Future<List<BiometricType>> getAvailableBiometrics() {
    return _delegate.getAvailableBiometrics();
  }

  @override
  Future<bool> isDeviceSupported() => _delegate.isDeviceSupported();

  @override
  Future<bool> stopAuthentication() => Platform.isAndroid
      ? _androidGate.cancel()
      : _delegate.stopAuthentication();
}

bool isToolboxAsymmetricKeyAuthenticationPlatformSupported() {
  if (kIsWeb) {
    return false;
  }
  return Platform.isAndroid ||
      Platform.isIOS ||
      Platform.isMacOS ||
      Platform.isWindows;
}

bool isToolboxAsymmetricKeyAuthenticationMobilePlatformSupported() {
  if (kIsWeb) {
    return false;
  }
  return Platform.isAndroid || Platform.isIOS;
}

bool shouldPersistToolboxAsymmetricKeyAuthenticationAcrossBackgrounding({
  required bool highRiskMode,
  bool? requested,
  bool? mobilePlatformSupportedForTesting,
}) {
  if (highRiskMode || Platform.isAndroid) {
    return false;
  }
  return requested ??
      (mobilePlatformSupportedForTesting ??
          isToolboxAsymmetricKeyAuthenticationMobilePlatformSupported());
}

enum ToolboxAsymmetricKeyAuthenticationAvailability {
  available,
  unavailable,
  failed,
}

final class ToolboxAsymmetricKeyAuthenticationCapability {
  const ToolboxAsymmetricKeyAuthenticationCapability({
    required this.availability,
    this.biometrics = const <BiometricType>[],
  });

  final ToolboxAsymmetricKeyAuthenticationAvailability availability;
  final List<BiometricType> biometrics;
}

Future<ToolboxAsymmetricKeyAuthenticationCapability>
inspectToolboxAsymmetricKeyAuthentication(
  ToolboxAsymmetricKeyAuthenticator authenticator, {
  bool? platformSupportedForTesting,
}) async {
  final platformSupported =
      platformSupportedForTesting ??
      isToolboxAsymmetricKeyAuthenticationPlatformSupported();
  if (!platformSupported) {
    return const ToolboxAsymmetricKeyAuthenticationCapability(
      availability: ToolboxAsymmetricKeyAuthenticationAvailability.unavailable,
    );
  }
  try {
    if (!await authenticator.isDeviceSupported()) {
      return const ToolboxAsymmetricKeyAuthenticationCapability(
        availability:
            ToolboxAsymmetricKeyAuthenticationAvailability.unavailable,
      );
    }
    List<BiometricType> biometrics;
    try {
      biometrics = await authenticator.getAvailableBiometrics();
    } on Object {
      biometrics = const <BiometricType>[];
    }
    return ToolboxAsymmetricKeyAuthenticationCapability(
      availability: ToolboxAsymmetricKeyAuthenticationAvailability.available,
      biometrics: List<BiometricType>.unmodifiable(biometrics),
    );
  } on Object {
    return const ToolboxAsymmetricKeyAuthenticationCapability(
      availability: ToolboxAsymmetricKeyAuthenticationAvailability.failed,
    );
  }
}

enum ToolboxAsymmetricKeyAuthenticationOutcome {
  authenticated,
  rejected,
  cancelled,
}

/// Rejects late system-authentication results after a lifecycle boundary.
final class ToolboxAsymmetricKeyAuthenticationGuard {
  ToolboxAsymmetricKeyAuthenticationGuard(
    this._authenticator,
    this._onFailClosedBoundary, {
    AppLifecycleState initialLifecycleState = AppLifecycleState.resumed,
    bool initialViewFocused = true,
    Duration focusRestoreTimeout = const Duration(seconds: 5),
    Duration returnedFocusLeaseDuration = const Duration(milliseconds: 750),
    ToolboxAsymmetricKeyAccessFocusRecovery? focusRecovery,
    // The constructor is the only lifecycle-policy owner. Do not add a
    // per-call setup override; first-run and unlock must settle identically.
    this._persistPromptAcrossBackgrounding = false,
    ToolboxExternalOperationDomain? operationDomain,
  }) : _lifecycleState = initialLifecycleState,
       _viewFocused = initialViewFocused,
       _focusRestoreTimeout = focusRestoreTimeout,
       _returnedFocusLeaseDuration = returnedFocusLeaseDuration,
       _operationDomain =
           operationDomain ??
           ToolboxExternalOperationDomain(
             scope: 'asymmetric-key-auth',
             allowsConcurrentOperations: false,
           ),
       _ownsOperationDomain = operationDomain == null,
       _focusRecovery =
           focusRecovery ?? createToolboxAsymmetricKeyAccessFocusRecovery(),
       assert(!focusRestoreTimeout.isNegative),
       assert(returnedFocusLeaseDuration > Duration.zero);

  final ToolboxAsymmetricKeyAuthenticator _authenticator;
  final VoidCallback _onFailClosedBoundary;
  final Duration _focusRestoreTimeout;
  final Duration _returnedFocusLeaseDuration;
  final ToolboxExternalOperationDomain _operationDomain;
  final bool _ownsOperationDomain;
  final bool _persistPromptAcrossBackgrounding;
  final ToolboxAsymmetricKeyAccessFocusRecovery _focusRecovery;

  AppLifecycleState _lifecycleState;
  bool _viewFocused;
  bool _disposed = false;
  bool _boundaryLatched = false;
  int _attemptSequence = 0;
  _AsymmetricKeyAuthenticationAttempt? _activeAttempt;
  _ReturnedPromptFocusLease? _returnedFocusLease;

  bool get isPromptActive => _activeAttempt != null;

  bool get preservesReturnedPromptFocus => _returnedFocusLease != null;

  bool get preservesPromptAcrossBackgrounding =>
      isPromptActive && (_activeAttempt?.persistAcrossBackgrounding ?? false);

  Future<ToolboxAsymmetricKeyAuthenticationOutcome> authenticate({
    required String localizedReason,
    required int accessEpoch,
    required bool Function(int epoch) isAccessEpochValid,
  }) async {
    if (_disposed ||
        _activeAttempt != null ||
        _returnedFocusLease != null ||
        _lifecycleState != AppLifecycleState.resumed ||
        !_viewFocused ||
        !isAccessEpochValid(accessEpoch)) {
      return ToolboxAsymmetricKeyAuthenticationOutcome.cancelled;
    }
    final externalOperationLease = _operationDomain.tryAcquire(
      purpose: 'system-authentication',
    );
    if (externalOperationLease == null) {
      return ToolboxAsymmetricKeyAuthenticationOutcome.cancelled;
    }
    final attempt = _AsymmetricKeyAuthenticationAttempt(
      sequence: ++_attemptSequence,
      accessEpoch: accessEpoch,
      externalOperationLease: externalOperationLease,
      persistAcrossBackgrounding: _persistPromptAcrossBackgrounding,
    );
    _activeAttempt = attempt;
    try {
      final authenticated = await _authenticator.authenticate(
        localizedReason: localizedReason,
        biometricOnly: false,
        sensitiveTransaction: true,
        persistAcrossBackgrounding: attempt.persistAcrossBackgrounding,
      );
      if (authenticated) {
        // Every accepted native result settles only after the host is restored.
        // This applies to inactive as well as sticky hidden/paused attempts;
        // conditioning it on sticky auth reintroduces the first-setup loop.
        await _restorePromptHost(attempt);
      }
      if (!_accepts(attempt, isAccessEpochValid)) {
        return ToolboxAsymmetricKeyAuthenticationOutcome.cancelled;
      }
      if (authenticated && attempt.hasSystemPromptFocusLease) {
        _beginReturnedFocusLease(attempt.takeExternalOperation());
      }
      return authenticated
          ? ToolboxAsymmetricKeyAuthenticationOutcome.authenticated
          : ToolboxAsymmetricKeyAuthenticationOutcome.rejected;
    } on Object {
      if (!_accepts(attempt, isAccessEpochValid)) {
        return ToolboxAsymmetricKeyAuthenticationOutcome.cancelled;
      }
      rethrow;
    } finally {
      if (identical(_activeAttempt, attempt)) {
        _activeAttempt = null;
      }
      attempt.releaseExternalOperation();
    }
  }

  void handleLifecycleState(AppLifecycleState state) {
    if (_disposed) {
      return;
    }
    _lifecycleState = state;
    if (state == AppLifecycleState.resumed) {
      _releaseHostWaiterIfReady();
      if (_viewFocused) {
        _boundaryLatched = false;
      }
      return;
    }
    if (state == AppLifecycleState.inactive && isPromptActive) {
      return;
    }
    final returnedLease = _returnedFocusLease;
    if (state == AppLifecycleState.inactive && returnedLease != null) {
      unawaited(_verifyReturnedPromptHost(returnedLease));
      return;
    }
    if (isPromptActive &&
        (_activeAttempt?.persistAcrossBackgrounding ?? false) &&
        (state == AppLifecycleState.hidden ||
            state == AppLifecycleState.paused)) {
      // Android/iOS may report the app as hidden/paused while their owned
      // biometric prompt is still active. local_auth's sticky-auth mode keeps
      // the native transaction alive and retries it after the app resumes;
      // retain the Flutter attempt as well so the page is not reset midway.
      return;
    }
    _failClosedBoundary();
  }

  void handleViewFocus(bool focused) {
    if (_disposed) {
      return;
    }
    _viewFocused = focused;
    if (!focused) {
      final attempt = _activeAttempt;
      if (attempt != null &&
          (_lifecycleState == AppLifecycleState.resumed ||
              _lifecycleState == AppLifecycleState.inactive ||
              (attempt.persistAcrossBackgrounding &&
                  (_lifecycleState == AppLifecycleState.hidden ||
                      _lifecycleState == AppLifecycleState.paused)))) {
        // Windows Hello/PIN temporarily transfers focus to its native
        // UserConsentVerifier window. The inactive and view-focus events are
        // not guaranteed to arrive in a fixed order.
        attempt.hasSystemPromptFocusLease = true;
        return;
      }
      final returnedLease = _returnedFocusLease;
      if (returnedLease != null) {
        unawaited(_verifyReturnedPromptHost(returnedLease));
        return;
      }
      _failClosedBoundary();
      return;
    }
    _releaseHostWaiterIfReady();
    if (_lifecycleState == AppLifecycleState.resumed) {
      _boundaryLatched = false;
    }
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _clearReturnedFocusLease();
    final attempt = _activeAttempt;
    if (attempt != null) {
      attempt.cancelled = true;
      _activeAttempt = null;
      attempt.releaseFocusWaiter();
      attempt.releaseExternalOperation();
      _stopAuthenticationBestEffort();
    }
    if (_ownsOperationDomain) {
      _operationDomain.dispose();
    }
  }

  bool _accepts(
    _AsymmetricKeyAuthenticationAttempt attempt,
    bool Function(int epoch) isAccessEpochValid,
  ) {
    return !_disposed &&
        identical(_activeAttempt, attempt) &&
        !attempt.cancelled &&
        !attempt.sawBackground &&
        attempt.sequence == _attemptSequence &&
        _lifecycleState == AppLifecycleState.resumed &&
        _viewFocused &&
        isAccessEpochValid(attempt.accessEpoch);
  }

  bool get _hostReady =>
      _lifecycleState == AppLifecycleState.resumed && _viewFocused;

  Future<void> _restorePromptHost(
    _AsymmetricKeyAuthenticationAttempt attempt,
  ) async {
    // Android may return biometric success while Flutter is still inactive;
    // sticky attempts can also finish before hidden/paused changes to resumed.
    // Wait for the real foreground instead of discarding that same attempt.
    // High-risk boundaries still cancel before here; do not turn onboarding
    // persistence into authorization or skip this wait to settle early.
    if (attempt.persistAcrossBackgrounding && !_hostReady) {
      final hostRestored = await attempt
          .waitForFocusResolution()
          .then((_) => true)
          .timeout(_focusRestoreTimeout, onTimeout: () => false);
      if ((!hostRestored || !_hostReady) &&
          identical(_activeAttempt, attempt)) {
        _failClosedBoundary();
      }
      return;
    }
    // Allow focus and lifecycle notifications queued behind the native result
    // to run before asking the platform to verify the foreground window.
    await Future<void>.delayed(Duration.zero);
    if (!identical(_activeAttempt, attempt) || _hostReady) {
      return;
    }
    if (!_viewFocused) {
      final foregroundConfirmed = await _focusRecovery
          .restoreAndConfirmForeground();
      if (foregroundConfirmed && identical(_activeAttempt, attempt)) {
        _lifecycleState = AppLifecycleState.resumed;
        _viewFocused = true;
        _boundaryLatched = false;
        attempt.releaseFocusWaiter();
      }
    }
    if (!identical(_activeAttempt, attempt) || _hostReady) {
      return;
    }
    final hostRestored = await attempt
        .waitForFocusResolution()
        .then((_) => true)
        .timeout(_focusRestoreTimeout, onTimeout: () => false);
    if ((!hostRestored || !_hostReady) && identical(_activeAttempt, attempt)) {
      _failClosedBoundary();
    }
  }

  void _releaseHostWaiterIfReady() {
    if (_hostReady) {
      _activeAttempt?.releaseFocusWaiter();
    }
  }

  void _beginReturnedFocusLease(
    ToolboxExternalOperationLease externalOperation,
  ) {
    _clearReturnedFocusLease();
    final lease = _ReturnedPromptFocusLease(externalOperation);
    _returnedFocusLease = lease;
    lease.timer = Timer(
      _returnedFocusLeaseDuration,
      () => unawaited(_finishReturnedFocusLease(lease)),
    );
  }

  Future<void> _verifyReturnedPromptHost(
    _ReturnedPromptFocusLease lease,
  ) async {
    if (!identical(_returnedFocusLease, lease) || _disposed) {
      return;
    }
    final pending = lease.verification;
    if (pending != null) {
      final confirmed = await pending;
      _applyReturnedFocusVerification(lease, confirmed);
      return;
    }
    final verification = _confirmForegroundBestEffort();
    lease.verification = verification;
    final confirmed = await verification;
    _applyReturnedFocusVerification(lease, confirmed);
    await Future<void>.delayed(Duration.zero);
    if (identical(_returnedFocusLease, lease) &&
        identical(lease.verification, verification)) {
      lease.verification = null;
    }
  }

  Future<bool> _confirmForegroundBestEffort() async {
    try {
      return await _focusRecovery.restoreAndConfirmForeground().timeout(
        _focusRestoreTimeout,
        onTimeout: () => false,
      );
    } on Object {
      return false;
    }
  }

  void _applyReturnedFocusVerification(
    _ReturnedPromptFocusLease lease,
    bool confirmed,
  ) {
    if (!identical(_returnedFocusLease, lease) || _disposed) {
      return;
    }
    if (!confirmed) {
      _failClosedBoundary();
      return;
    }
    _lifecycleState = AppLifecycleState.resumed;
    _viewFocused = true;
    _boundaryLatched = false;
  }

  Future<void> _finishReturnedFocusLease(
    _ReturnedPromptFocusLease lease,
  ) async {
    if (!identical(_returnedFocusLease, lease) || _disposed) {
      return;
    }
    if (!_hostReady) {
      await _verifyReturnedPromptHost(lease);
    }
    if (!identical(_returnedFocusLease, lease)) {
      return;
    }
    if (!_hostReady) {
      _failClosedBoundary();
      return;
    }
    _clearReturnedFocusLease();
  }

  void _clearReturnedFocusLease() {
    final lease = _returnedFocusLease;
    _returnedFocusLease = null;
    lease?.timer?.cancel();
    lease?.externalOperation.release();
  }

  void _failClosedBoundary() {
    _clearReturnedFocusLease();
    final attempt = _activeAttempt;
    if (attempt != null) {
      attempt.sawBackground = true;
      attempt.cancelled = true;
      _activeAttempt = null;
      attempt.releaseFocusWaiter();
      attempt.releaseExternalOperation();
    }
    if (!_boundaryLatched) {
      _boundaryLatched = true;
      _onFailClosedBoundary();
    }
    if (attempt != null) {
      _stopAuthenticationBestEffort();
    }
  }

  void _stopAuthenticationBestEffort() {
    unawaited(
      _authenticator.stopAuthentication().catchError((Object _) => false),
    );
  }
}

final class _ReturnedPromptFocusLease {
  _ReturnedPromptFocusLease(this.externalOperation);

  final ToolboxExternalOperationLease externalOperation;
  Timer? timer;
  Future<bool>? verification;
}

final class _AsymmetricKeyAuthenticationAttempt {
  _AsymmetricKeyAuthenticationAttempt({
    required this.sequence,
    required this.accessEpoch,
    required this.externalOperationLease,
    required this.persistAcrossBackgrounding,
  });

  final int sequence;
  final int accessEpoch;
  final bool persistAcrossBackgrounding;
  bool sawBackground = false;
  bool cancelled = false;
  bool hasSystemPromptFocusLease = false;
  ToolboxExternalOperationLease? externalOperationLease;
  Completer<void>? _focusWaiter;

  ToolboxExternalOperationLease takeExternalOperation() {
    final lease = externalOperationLease;
    if (lease == null) {
      throw StateError('Authentication operation ownership was already moved.');
    }
    externalOperationLease = null;
    return lease;
  }

  void releaseExternalOperation() {
    final lease = externalOperationLease;
    externalOperationLease = null;
    lease?.release();
  }

  Future<void> waitForFocusResolution() {
    if (cancelled) {
      return Future<void>.value();
    }
    return (_focusWaiter ??= Completer<void>()).future;
  }

  void releaseFocusWaiter() {
    final waiter = _focusWaiter;
    _focusWaiter = null;
    if (waiter != null && !waiter.isCompleted) {
      waiter.complete();
    }
  }
}
