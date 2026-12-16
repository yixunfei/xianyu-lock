import 'dart:async';

import 'package:flutter/services.dart';

import 'secure_secret/secure_secret_models.dart';
import 'secure_secret/secure_secret_protocol_codec.dart';
import 'secure_input/high_risk_session_policy.dart';
import 'secure_input/secure_input_runtime.dart';
import 'secure_input/platform_native_secure_input_strategy.dart';
import 'toolbox_secure_secret_base.dart';

mixin PromptOperations on ToolboxSecureSecretDelegateBase {
  Future<ToolboxSecureSecretResult> promptCredential(
    ToolboxSecureSecretPrompt prompt,
  ) async {
    validatePrompt(prompt);
    final admission = await _promptAdmissionFailure();
    if (admission != null) {
      return admission;
    }
    return SecureInputRuntime.routePrompt(
      prompt,
      platformPrompt: () => _promptPlatformCredential(prompt),
      promptInteractionCoordinator: promptInteractionCoordinator,
    );
  }

  PlatformNativeSecureInputStrategy createPlatformNativeInputStrategy() =>
      PlatformNativeSecureInputStrategy(
        promptHandler: _promptPlatformCredential,
      );
  Future<ToolboxSecureSecretResult> _promptPlatformCredential(
    ToolboxSecureSecretPrompt prompt,
  ) async {
    final method = prompt.allowSystemIme
        ? 'promptPayloadCredential'
        : 'promptCredential';
    return runNativePrompt<ToolboxSecureSecretResult>(
      purpose: prompt.allowSystemIme
          ? 'payload-input-system-ime'
          : 'credential-input',
      busyResult: () => ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.busy,
        diagnostic: const ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.platformRejected,
          operation: 'native_prompt_ownership',
          recoveryAction:
              ToolboxSecureInputRecoveryAction.closeOtherPromptAndRetry,
        ),
      ),
      unavailableResult: () => ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
        diagnostic: const ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.hostNotForeground,
          operation: 'native_prompt_foreground',
          recoveryAction: ToolboxSecureInputRecoveryAction.retryInForeground,
        ),
      ),
      cancelledResult: () => ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.cancelled,
      ),
      disposeRejected: (result) => result.credential?.dispose(),
      invoke: () async {
        try {
          final response = await channel.invokeMethod<Object?>(method, {
            'protocolVersion': toolboxSecureSecretProtocolVersion,
            'title': prompt.title,
            'message': prompt.message,
            'confirmLabel': prompt.confirmLabel,
            'cancelLabel': prompt.cancelLabel,
            'invalidLabel': prompt.invalidLabel,
            'maxUtf8Bytes': prompt.maximumUtf8Bytes,
            'allowEmpty': prompt.allowEmpty,
            if (prompt.allowSystemIme)
              'pasteLabel': prompt.payloadPasteLabel ?? '',
          });
          return decodeSecureSecretResult(response);
        } on MissingPluginException {
          return ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
            diagnostic: const ToolboxSecureInputDiagnostic(
              reason: ToolboxSecureInputFailureReason.pluginUnavailable,
              operation: 'native_promptchannel',
              recoveryAction:
                  ToolboxSecureInputRecoveryAction.repairInstallation,
            ),
          );
        } on SecureSecretProtocolException {
          return ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.invalid,
            diagnostic: const ToolboxSecureInputDiagnostic(
              reason: ToolboxSecureInputFailureReason.protocolRejected,
              operation: 'native_prompt_decode',
              recoveryAction:
                  ToolboxSecureInputRecoveryAction.restartApplication,
            ),
          );
        } on PlatformException catch (error) {
          final code = safePlatformCode(error.code);
          return ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
            nativeCode: code,
            diagnostic: ToolboxSecureInputDiagnostic(
              reason: ToolboxSecureInputFailureReason.platformRejected,
              operation: 'native_promptchannel',
              recoveryAction:
                  ToolboxSecureInputRecoveryAction.restartApplication,
              nativeCode: code,
            ),
          );
        } on Object {
          return ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
            diagnostic: const ToolboxSecureInputDiagnostic(
              reason: ToolboxSecureInputFailureReason.unexpectedFailure,
              operation: 'native_prompt_invoke',
              recoveryAction:
                  ToolboxSecureInputRecoveryAction.restartApplication,
            ),
          );
        }
      },
    );
  }

  Future<ToolboxSecureSecretResult?> _promptAdmissionFailure() async {
    final failure = await admitCapabilityProbe();
    if (failure != null) {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
        diagnostic: failure.diagnostic,
      );
    }
    if (!HighRiskSessionPolicy.canUseSensitiveSurface) {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
        diagnostic: const ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.displayProtectionDenied,
          operation: 'sensitive_surface_admission',
          recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
        ),
      );
    }
    return null;
  }
}
