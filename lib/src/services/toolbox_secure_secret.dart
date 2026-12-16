import 'package:flutter/services.dart';

import 'crypto_native/crypto_native.dart';
import 'secure_secret/secure_secret_models.dart';
import 'secure_input/secure_input_session.dart';
import 'secure_input/platform_native_secure_input_strategy.dart';
import 'toolbox_native_prompt_interaction.dart';
import 'toolbox_window_focus_recovery.dart';
import 'secure_input/sensitive_exit_authorization.dart';
import 'toolbox_secure_secret_delegate.dart';
import 'toolbox_secure_secret_capabilities.dart';

export 'secure_secret/secure_secret_models.dart';

typedef SecureInputLocalCapabilityProbe =
    ToolboxSecureSecretCapabilities Function();

abstract interface class ToolboxSecureMemoryService {
  ToolboxSecureMemoryRisk probeCredentialMemory({int bytes = 4096});
  ToolboxSecureMemoryRisk probeArgon2Workspace({required int memoryKib});
  void authorizeDegradedProtectionForCurrentSession();
  void revokeDegradedProtectionForCurrentSession();
}

final class ToolboxSecureSecretService implements ToolboxSecureMemoryService {
  ToolboxSecureSecretService({
    MethodChannel? channel,
    this.promptInteractionCoordinator,
    ToolboxWindowFocusRecovery? windowFocusRecovery,
    this.promptAdoptionTimeout = const Duration(seconds: 10),
    this.boundaryReadinessTimeout = const Duration(seconds: 5),
    SecureInputLocalCapabilityProbe? localCapabilityProbe,
  }) : _channel =
           channel ?? const MethodChannel(toolboxSecureSecretChannelName),
       _windowFocusRecovery =
           windowFocusRecovery ?? createToolboxWindowFocusRecovery(),
       _localCapabilityProbe =
           localCapabilityProbe ?? _probeLocalSecureInputCapability {
    _delegate = ToolboxSecureSecretDelegate(
      channel: _channel,
      promptInteractionCoordinator: promptInteractionCoordinator,
      windowFocusRecovery: _windowFocusRecovery,
      promptAdoptionTimeout: promptAdoptionTimeout,
      boundaryReadinessTimeout: boundaryReadinessTimeout,
      localCapabilityProbe: _localCapabilityProbe,
    );
    if (promptAdoptionTimeout <= Duration.zero) {
      throw ArgumentError.value(promptAdoptionTimeout, 'promptAdoptionTimeout');
    }
    if (boundaryReadinessTimeout <= Duration.zero) {
      throw ArgumentError.value(
        boundaryReadinessTimeout,
        'boundaryReadinessTimeout',
      );
    }
  }

  final MethodChannel _channel;
  final ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator;
  final ToolboxWindowFocusRecovery _windowFocusRecovery;
  final Duration promptAdoptionTimeout;
  final Duration boundaryReadinessTimeout;
  final SecureInputLocalCapabilityProbe _localCapabilityProbe;
  late final ToolboxSecureSecretDelegate _delegate;

  ToolboxSecureSecretService withPromptInteractionCoordinator(
    ToolboxNativePromptInteractionCoordinator coordinator,
  ) {
    if (identical(promptInteractionCoordinator, coordinator)) return this;
    return ToolboxSecureSecretService(
      channel: _channel,
      promptInteractionCoordinator: coordinator,
      windowFocusRecovery: _windowFocusRecovery,
      promptAdoptionTimeout: promptAdoptionTimeout,
      boundaryReadinessTimeout: boundaryReadinessTimeout,
      localCapabilityProbe: _localCapabilityProbe,
    );
  }

  Future<ToolboxSecureSecretCapabilities> capabilities() =>
      _delegate.capabilities();
  Future<ToolboxSecureSecretResult> promptCredential(
    ToolboxSecureSecretPrompt p,
  ) => _delegate.promptCredential(p);
  PlatformNativeSecureInputStrategy createPlatformNativeInputStrategy() =>
      _delegate.createPlatformNativeInputStrategy();
  Future<ToolboxSecureSecretActionResult> revealCredential(
    CryptoNativeCredentialHandle c,
    ToolboxSecureSecretReveal r,
  ) => _delegate.revealCredential(c, r);
  Future<ToolboxSecureSecretActionResult> revealCommunicationMessage(
    CryptoNativeCredentialHandle c,
    ToolboxSecureSecretReveal r,
  ) => _delegate.revealCommunicationMessage(c, r);
  Future<ToolboxSecureSecretActionResult> cancelActiveSensitiveAction() =>
      _delegate.cancelActiveSensitiveAction();
  Future<ToolboxSecureSecretActionResult> copyCredentialToClipboard(
    CryptoNativeCredentialHandle c, {
    required Duration ttl,
  }) => _delegate.copyCredentialToClipboard(c, ttl: ttl);
  Future<ToolboxSecureSecretActionResult>
  copyCredentialToClipboardWithExitAuthorization(
    CryptoNativeCredentialHandle c, {
    required SensitiveClipboardExitAuthorization authorization,
  }) => _delegate.copyCredentialToClipboardWithExitAuthorization(
    c,
    authorization: authorization,
  );
  Future<ToolboxSecureSecretActionResult> clearOwnedClipboard() =>
      _delegate.clearOwnedClipboard();
  Future<ToolboxSecureSecretPasteResult> pasteClipboardIntoSession(
    SecureInputSession s,
  ) => _delegate.pasteClipboardIntoSession(s);

  @override
  ToolboxSecureMemoryRisk probeCredentialMemory({int bytes = 4096}) =>
      _delegate.probeCredentialMemory(bytes: bytes);
  @override
  ToolboxSecureMemoryRisk probeArgon2Workspace({required int memoryKib}) =>
      _delegate.probeArgon2Workspace(memoryKib: memoryKib);
  @override
  void authorizeDegradedProtectionForCurrentSession() =>
      _delegate.authorizeDegradedProtectionForCurrentSession();
  @override
  void revokeDegradedProtectionForCurrentSession() =>
      _delegate.revokeDegradedProtectionForCurrentSession();

  static ToolboxSecureSecretCapabilities _probeLocalSecureInputCapability() =>
      Capabilities.probeLocalSecureInputCapability();
}
