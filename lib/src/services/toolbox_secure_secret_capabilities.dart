import 'dart:async';

import 'package:flutter/services.dart';

import 'crypto_native/crypto_native.dart';
import 'secure_secret/secure_secret_models.dart';
import 'secure_secret/secure_secret_protocol_codec.dart';
import 'secure_input/high_risk_session_policy.dart';
import 'secure_input/secure_input_models.dart';
import 'secure_input/secure_input_runtime.dart';
import 'secure_input/secure_input_session.dart';
import 'secure_input/secure_input_session_factory.dart';
import 'toolbox_secure_secret_base.dart';

mixin Capabilities on ToolboxSecureSecretDelegateBase {
  Future<ToolboxSecureSecretCapabilities> capabilities() async {
    final admission = await admitCapabilityProbe();
    if (admission != null) {
      return admission;
    }
    if (SecureInputRuntime.mode.isHighRisk) {
      return probeLocalCapabilitySafely();
    }
    try {
      final response = await channel.invokeMethod<Object?>('getCapabilities', {
        'protocolVersion': toolboxSecureSecretProtocolVersion,
      });
      if (!HighRiskSessionPolicy.canUseSensitiveSurface) {
        return _unavailable(
          ToolboxSecureInputFailureReason.displayProtectionDenied,
          operation: 'sensitive_surface_admission',
          recovery: ToolboxSecureInputRecoveryAction.restartApplication,
        );
      }
      final capabilities = decodeSecureSecretCapabilities(response);
      if (capabilities.available || capabilities.diagnostic != null) {
        return capabilities;
      }
      return ToolboxSecureSecretCapabilities(
        available: false,
        maximumUtf8Bytes: capabilities.maximumUtf8Bytes,
        diagnostic:
            SecureInputRuntime.nativeBoundaryDiagnostic ??
            const ToolboxSecureInputDiagnostic(
              reason: ToolboxSecureInputFailureReason.platformRejected,
              operation: 'native_capabilities',
              recoveryAction:
                  ToolboxSecureInputRecoveryAction.restartApplication,
            ),
      );
    } on MissingPluginException {
      return _unavailable(
        ToolboxSecureInputFailureReason.pluginUnavailable,
        operation: 'native_capabilities',
        recovery: ToolboxSecureInputRecoveryAction.repairInstallation,
      );
    } on SecureSecretProtocolException {
      return _unavailable(
        ToolboxSecureInputFailureReason.protocolRejected,
        operation: 'native_capabilities_decode',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      );
    } on PlatformException catch (error) {
      return _unavailable(
        ToolboxSecureInputFailureReason.platformRejected,
        operation: 'native_capabilities',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
        nativeCode: safePlatformCode(error.code),
      );
    } on Object {
      return _unavailable(
        ToolboxSecureInputFailureReason.unexpectedFailure,
        operation: 'native_capabilities',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      );
    }
  }

  @override
  Future<ToolboxSecureSecretCapabilities?> admitCapabilityProbe() async {
    if (!SecureInputRuntime.installed) {
      return _unavailable(
        ToolboxSecureInputFailureReason.runtimeNotInstalled,
        operation: 'runtime_installation',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      );
    }
    if (SecureInputRuntime.blocked) {
      return _unavailable(
        ToolboxSecureInputFailureReason.runtimeBlocked,
        operation: 'runtime_admission',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      );
    }
    if (SecureInputRuntime.mode.isHighRisk &&
        !HighRiskSessionPolicy.supportsProtectedDisplay()) {
      return _unavailable(
        ToolboxSecureInputFailureReason.protectedDisplayUnsupported,
        operation: 'protected_display_support',
        recovery: ToolboxSecureInputRecoveryAction.useSupportedDevice,
      );
    }
    // Native platforms require the boundary handshake in both modes. Standard
    // mode still permits the platform prompt, but probing before configuration
    // completes can produce a false "device unavailable" result.
    final boundary = await SecureInputRuntime.waitForNativeBoundary(
      timeout: boundaryReadinessTimeout,
    );
    if (boundary == SecureInputBoundaryReadiness.timedOut) {
      return _unavailable(
        ToolboxSecureInputFailureReason.displayProtectionPending,
        operation: 'display_boundary_start',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      );
    }
    if (boundary == SecureInputBoundaryReadiness.denied &&
        SecureInputRuntime.mode.isHighRisk) {
      final diagnostic = SecureInputRuntime.nativeBoundaryDiagnostic;
      return diagnostic == null
          ? _unavailable(
              ToolboxSecureInputFailureReason.displayProtectionDenied,
              operation: 'display_boundary_admission',
              recovery: ToolboxSecureInputRecoveryAction.restartApplication,
            )
          : ToolboxSecureSecretCapabilities(
              available: false,
              maximumUtf8Bytes: 0,
              diagnostic: diagnostic,
            );
    }
    if (boundary == SecureInputBoundaryReadiness.denied) {
      // Standard mode does not require protected-display guarantees, but the
      // native prompt still needs a configured foreground host. Keep the
      // native capability probe responsible for reporting its concrete reason.
      return null;
    }
    if (!SecureInputRuntime.mode.isHighRisk) {
      return null;
    }
    return null;
  }

  static ToolboxSecureSecretCapabilities _unavailable(
    ToolboxSecureInputFailureReason reason, {
    required String operation,
    required ToolboxSecureInputRecoveryAction recovery,
    int? nativeCode,
  }) => ToolboxSecureSecretCapabilities(
    available: false,
    maximumUtf8Bytes: 0,
    diagnostic: ToolboxSecureInputDiagnostic(
      reason: reason,
      operation: operation,
      recoveryAction: recovery,
      nativeCode: nativeCode,
    ),
  );
  static ToolboxSecureSecretCapabilities probeLocalSecureInputCapability() {
    SecureInputSession? session;
    try {
      session = createSecureInputSession(
        kind: SensitiveValueKind.operationPassphrase,
        maximumUtf8Bytes: 1,
      );
      return const ToolboxSecureSecretCapabilities(
        available: true,
        maximumUtf8Bytes: 64 * 1024,
      );
    } on CryptoNativeException catch (error) {
      return _unavailable(
        error.isMemoryLockUnavailable
            ? ToolboxSecureInputFailureReason.sessionCreationFailed
            : ToolboxSecureInputFailureReason.nativeCoreUnavailable,
        operation: _safeCryptoOperation(error.operation),
        recovery: error.isMemoryLockUnavailable
            ? ToolboxSecureInputRecoveryAction.reviewMemoryProtection
            : ToolboxSecureInputRecoveryAction.repairInstallation,
        nativeCode: error.code,
      );
    } on UnsupportedError {
      return _unavailable(
        ToolboxSecureInputFailureReason.nativeCoreUnavailable,
        operation: 'secure_input_local_probe',
        recovery: ToolboxSecureInputRecoveryAction.useSupportedDevice,
      );
    } on Object {
      return _unavailable(
        ToolboxSecureInputFailureReason.nativeCoreUnavailable,
        operation: 'secure_input_local_probe',
        recovery: ToolboxSecureInputRecoveryAction.repairInstallation,
      );
    } finally {
      session?.dispose();
    }
  }

  ToolboxSecureSecretCapabilities probeLocalCapabilitySafely() {
    try {
      return localCapabilityProbe();
    } on Object {
      return _unavailable(
        ToolboxSecureInputFailureReason.nativeCoreUnavailable,
        operation: 'secure_input_local_probe',
        recovery: ToolboxSecureInputRecoveryAction.repairInstallation,
      );
    }
  }

  static String _safeCryptoOperation(String value) =>
      value.length <= 96 && RegExp(r'^[a-z0-9_]+$').hasMatch(value)
      ? value
      : 'secure_input_local_probe';
}
