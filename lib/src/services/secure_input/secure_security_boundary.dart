import 'dart:async';

import 'package:flutter/services.dart';

import '../secure_secret/secure_secret_models.dart';
import 'controlled_external_operation.dart';
import 'secure_input_runtime.dart';

const String secureSecurityBoundaryEventMethod = 'securityBoundary';
const String configureSecureSecurityBoundaryMethod =
    'configureSecurityBoundary';

enum SecureSecurityBoundaryKind { none, soft, hard }

enum SecureSecurityBoundaryFailure {
  none,
  configurationRejected,
  hostInactive,
  displayProtectionUnavailable,
  remoteSession,
  sessionNotificationsUnavailable,
  nativeCoreIntegrity,
  screenCapture,
}

final class SecureSecurityBoundaryState {
  const SecureSecurityBoundaryState({
    required this.generation,
    required this.sensitiveSurfaceAllowed,
    required this.kind,
    required this.failure,
    required this.nativeCode,
  });

  final int generation;
  final bool sensitiveSurfaceAllowed;
  final SecureSecurityBoundaryKind kind;
  final SecureSecurityBoundaryFailure failure;
  final int? nativeCode;

  ToolboxSecureInputDiagnostic? get diagnostic =>
      _boundaryDiagnostic(failure, nativeCode: nativeCode);
}

/// Navigation retention never changes credential/session invalidation.
bool retainNonSensitiveContextForBoundary(
  SecureSecurityBoundaryState state, {
  required bool enabled,
}) => enabled && _isOrdinaryHostBlur(state);

bool _isOrdinaryHostBlur(SecureSecurityBoundaryState state) =>
    !state.sensitiveSurfaceAllowed &&
    state.kind == SecureSecurityBoundaryKind.soft &&
    state.failure == SecureSecurityBoundaryFailure.hostInactive;

typedef SecureSecurityBoundaryHandler = void Function(
  SecureSecurityBoundaryState state,
);

final class SecureSecurityBoundaryController {
  SecureSecurityBoundaryController({
    MethodChannel? channel,
    required SecureSecurityBoundaryHandler onBoundary,
  }) : this._(
         channel ?? const MethodChannel(toolboxSecureSecretChannelName),
         onBoundary,
       );

  SecureSecurityBoundaryController._(this._channel, this._onBoundary);

  final MethodChannel _channel;
  final SecureSecurityBoundaryHandler _onBoundary;
  int _latestGeneration = -1;
  bool? _latestSensitiveSurfaceAllowed;
  SecureSecurityBoundaryKind _latestKind = SecureSecurityBoundaryKind.none;
  ({SecureSecurityBoundaryState state, bool Function() stillActive})?
  _pendingSoftBoundary;
  VoidCallback? _removeExternalOperationListener;
  Future<void>? _pendingSoftBoundaryReconciliation;
  int _stateRevision = 0;
  int? _runtimeSynchronizationEpoch;
  bool? _highRiskMode;
  bool _disposed = false;

  Future<void> start({required bool highRiskMode}) async {
    if (_disposed) {
      throw StateError('The security boundary controller is disposed.');
    }
    final configuredMode = _highRiskMode;
    if (configuredMode != null) {
      if (configuredMode != highRiskMode) {
        throw StateError(
          'Changing the native security boundary mode requires a restart.',
        );
      }
      return;
    }
    _highRiskMode = highRiskMode;
    _runtimeSynchronizationEpoch =
        SecureInputRuntime.nativeBoundarySynchronizationEpoch;
    _removeExternalOperationListener ??=
        ControlledExternalOperationRegistry.addListener(
          _handleExternalOperationChange,
        );
    final revision = _stateRevision;
    _channel.setMethodCallHandler(_handleNativeCall);
    try {
      final response = await _channel.invokeMethod<Object?>(
        configureSecureSecurityBoundaryMethod,
        <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'highRiskMode': highRiskMode,
        },
      );
      if (_disposed) {
        return;
      }
      final state = _decodeSecureSecurityBoundaryState(response);
      // Foreground changes can share the preceding denial's generation.
      if (_stateRevision == revision || state.generation > _latestGeneration) {
        _apply(state, fromEvent: false);
      }
    } on Object {
      if (!_disposed) {
        _failClosed();
      }
    }
  }

  Future<Object?> _handleNativeCall(MethodCall call) async {
    if (_disposed || call.method != secureSecurityBoundaryEventMethod) {
      return null;
    }
    try {
      _apply(
        _decodeSecureSecurityBoundaryState(call.arguments),
        fromEvent: true,
      );
    } on Object {
      _failClosed();
    }
    return null;
  }

  void _apply(SecureSecurityBoundaryState state, {required bool fromEvent}) {
    if (state.generation < _latestGeneration) {
      return;
    }
    _stateRevision += 1;
    final ordinaryHostBlur = _isOrdinaryHostBlur(state);
    final effectiveKind = !state.sensitiveSurfaceAllowed && !ordinaryHostBlur
        ? SecureSecurityBoundaryKind.hard
        : state.kind;
    final advancesGeneration = state.generation > _latestGeneration;
    final escalatesCurrentBoundary =
        state.generation == _latestGeneration &&
        _boundaryRank(effectiveKind) > _boundaryRank(_latestKind);
    final entersDeniedState =
        !state.sensitiveSurfaceAllowed &&
        _latestSensitiveSurfaceAllowed != false;
    _latestGeneration = state.generation;
    _latestSensitiveSurfaceAllowed = state.sensitiveSurfaceAllowed;
    _latestKind = effectiveKind;
    SecureInputRuntime.updateNativeSecurityBoundary(
      synchronizationEpoch: _runtimeSynchronizationEpoch ?? -1,
      sensitiveSurfaceAllowed: state.sensitiveSurfaceAllowed,
      diagnostic: state.diagnostic,
    );

    if (state.sensitiveSurfaceAllowed) {
      _pendingSoftBoundary = null;
    }

    final replaysMissedBoundary =
        !fromEvent && advancesGeneration && state.generation > 0;
    final reportsBoundary =
        fromEvent && (advancesGeneration || escalatesCurrentBoundary) ||
        replaysMissedBoundary ||
        entersDeniedState;
    if (!reportsBoundary) {
      return;
    }

    if (ordinaryHostBlur && _deferSoftBoundary(state)) {
      return;
    }
    _invalidateForBoundary(state);
  }

  bool _deferSoftBoundary(SecureSecurityBoundaryState state) {
    final pending = _pendingSoftBoundary;
    if (pending != null) {
      // A higher native generation records another exit even if the matching
      // foreground event never reached Flutter.
      return pending.state.generation == state.generation &&
          pending.stillActive();
    }
    final stillActive =
        ControlledExternalOperationRegistry.captureSoftBoundaryAllowance();
    if (!stillActive()) return false;
    _pendingSoftBoundary = (state: state, stillActive: stillActive);
    return true;
  }

  void _handleExternalOperationChange() {
    final pending = _pendingSoftBoundary;
    if (_disposed || pending == null || pending.stillActive()) {
      return;
    }
    _pendingSoftBoundaryReconciliation ??= _reconcilePendingSoftBoundary()
        .whenComplete(() {
          _pendingSoftBoundaryReconciliation = null;
          _handleExternalOperationChange();
        });
  }

  Future<void> _reconcilePendingSoftBoundary() async {
    final highRiskMode = _highRiskMode;
    if (highRiskMode == null) {
      _failClosed();
      return;
    }
    final stateRevision = _stateRevision;
    final pendingState = _pendingSoftBoundary?.state;
    if (pendingState == null) {
      return;
    }
    try {
      final response = await _channel
          .invokeMethod<Object?>(
            configureSecureSecurityBoundaryMethod,
            <String, Object?>{
              'protocolVersion': toolboxSecureSecretProtocolVersion,
              'highRiskMode': highRiskMode,
            },
          )
          .timeout(const Duration(seconds: 5));
      if (_disposed) {
        return;
      }
      final state = _decodeSecureSecurityBoundaryState(response);
      final stateChangedWhileReading = _stateRevision != stateRevision;
      if (!stateChangedWhileReading || state.generation > _latestGeneration) {
        _apply(state, fromEvent: false);
      }
      if (stateChangedWhileReading || _latestSensitiveSurfaceAllowed != false) {
        return;
      }
      final pending = _pendingSoftBoundary;
      if (!identical(pending?.state, pendingState)) {
        return;
      }
      _pendingSoftBoundary = null;
      _invalidateForBoundary(pendingState);
    } on Object {
      if (!_disposed &&
          _stateRevision == stateRevision &&
          identical(_pendingSoftBoundary?.state, pendingState)) {
        _failClosed();
      }
    }
  }

  void _invalidateForBoundary(SecureSecurityBoundaryState state) {
    _pendingSoftBoundary = null;
    ControlledExternalOperationRegistry.revokePickers();
    SecureInputRuntime.invalidateActiveSessions();
    _onBoundary(state);
  }

  void _failClosed() {
    final generation = _latestGeneration + 1;
    _apply(
      SecureSecurityBoundaryState(
        generation: generation,
        sensitiveSurfaceAllowed: false,
        kind: SecureSecurityBoundaryKind.hard,
        failure: SecureSecurityBoundaryFailure.configurationRejected,
        nativeCode: null,
      ),
      fromEvent: true,
    );
  }

  Future<void> dispose() async {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _pendingSoftBoundary = null;
    _pendingSoftBoundaryReconciliation = null;
    _removeExternalOperationListener?.call();
    _removeExternalOperationListener = null;
    _channel.setMethodCallHandler(null);
  }
}

int _boundaryRank(SecureSecurityBoundaryKind kind) => switch (kind) {
  SecureSecurityBoundaryKind.none => 0,
  SecureSecurityBoundaryKind.soft => 1,
  SecureSecurityBoundaryKind.hard => 2,
};

ToolboxSecureInputDiagnostic? _boundaryDiagnostic(
  SecureSecurityBoundaryFailure failure, {
  required int? nativeCode,
}) => switch (failure) {
  SecureSecurityBoundaryFailure.none => null,
  SecureSecurityBoundaryFailure.configurationRejected =>
    ToolboxSecureInputDiagnostic(
      reason: ToolboxSecureInputFailureReason.protocolRejected,
      operation: 'security_boundary_configuration',
      recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
      nativeCode: nativeCode,
    ),
  SecureSecurityBoundaryFailure.hostInactive => ToolboxSecureInputDiagnostic(
    reason: ToolboxSecureInputFailureReason.hostNotForeground,
    operation: 'security_boundary_host',
    recoveryAction: ToolboxSecureInputRecoveryAction.retryInForeground,
    nativeCode: nativeCode,
  ),
  SecureSecurityBoundaryFailure.nativeCoreIntegrity =>
    ToolboxSecureInputDiagnostic(
      reason: ToolboxSecureInputFailureReason.nativeCoreUnavailable,
      operation: 'native_core_integrity',
      recoveryAction: ToolboxSecureInputRecoveryAction.repairInstallation,
      nativeCode: nativeCode,
    ),
  SecureSecurityBoundaryFailure.sessionNotificationsUnavailable =>
    ToolboxSecureInputDiagnostic(
      reason: ToolboxSecureInputFailureReason.platformRejected,
      operation: 'session_notifications',
      recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
      nativeCode: nativeCode,
    ),
  SecureSecurityBoundaryFailure.displayProtectionUnavailable =>
    ToolboxSecureInputDiagnostic(
      reason: ToolboxSecureInputFailureReason.displayProtectionDenied,
      operation: 'display_protection',
      recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
      nativeCode: nativeCode,
    ),
  SecureSecurityBoundaryFailure.remoteSession => ToolboxSecureInputDiagnostic(
    reason: ToolboxSecureInputFailureReason.displayProtectionDenied,
    operation: 'remote_session',
    recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
    nativeCode: nativeCode,
  ),
  SecureSecurityBoundaryFailure.screenCapture => ToolboxSecureInputDiagnostic(
    reason: ToolboxSecureInputFailureReason.displayProtectionDenied,
    operation: 'screen_capture',
    recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
    nativeCode: nativeCode,
  ),
};

SecureSecurityBoundaryState _decodeSecureSecurityBoundaryState(Object? value) {
  if (value is! Map<Object?, Object?> ||
      value.length != 6 ||
      !value.keys.toSet().containsAll(const <String>{
        'protocolVersion',
        'generation',
        'sensitiveSurfaceAllowed',
        'boundaryKind',
        'failureReason',
        'nativeCode',
      })) {
    throw const FormatException('Invalid security boundary response schema.');
  }
  final protocolVersion = value['protocolVersion'];
  final generation = value['generation'];
  final sensitiveSurfaceAllowed = value['sensitiveSurfaceAllowed'];
  final kind = switch (value['boundaryKind']) {
    'none' => SecureSecurityBoundaryKind.none,
    'soft' => SecureSecurityBoundaryKind.soft,
    'hard' => SecureSecurityBoundaryKind.hard,
    _ => null,
  };
  final failure = switch (value['failureReason']) {
    'none' => SecureSecurityBoundaryFailure.none,
    'configurationRejected' =>
      SecureSecurityBoundaryFailure.configurationRejected,
    'hostInactive' => SecureSecurityBoundaryFailure.hostInactive,
    'displayProtectionUnavailable' =>
      SecureSecurityBoundaryFailure.displayProtectionUnavailable,
    'remoteSession' => SecureSecurityBoundaryFailure.remoteSession,
    'sessionNotificationsUnavailable' =>
      SecureSecurityBoundaryFailure.sessionNotificationsUnavailable,
    'nativeCoreIntegrity' => SecureSecurityBoundaryFailure.nativeCoreIntegrity,
    'screenCapture' => SecureSecurityBoundaryFailure.screenCapture,
    _ => null,
  };
  final nativeCode = value['nativeCode'];
  if (protocolVersion is! int ||
      protocolVersion != toolboxSecureSecretProtocolVersion ||
      generation is! int ||
      generation < 0 ||
      sensitiveSurfaceAllowed is! bool ||
      kind == null ||
      failure == null ||
      nativeCode != null && nativeCode is! int ||
      sensitiveSurfaceAllowed &&
          failure != SecureSecurityBoundaryFailure.none ||
      !sensitiveSurfaceAllowed &&
          failure == SecureSecurityBoundaryFailure.none) {
    throw const FormatException('Invalid security boundary response values.');
  }
  return SecureSecurityBoundaryState(
    generation: generation,
    sensitiveSurfaceAllowed: sensitiveSurfaceAllowed,
    kind: kind,
    failure: failure,
    nativeCode: nativeCode as int?,
  );
}
