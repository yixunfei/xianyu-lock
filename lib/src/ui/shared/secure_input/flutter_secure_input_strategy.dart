import 'dart:async';

import 'package:flutter/material.dart';

import '../../../app/cipher_vault_settings_controller.dart';
import '../../../services/secure_input/secure_input_models.dart';
import '../../../services/secure_input/secure_input_strategy.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import 'flutter_secure_input_dialog.dart';

final class FlutterSecureInputStrategy implements SecureInputStrategy {
  FlutterSecureInputStrategy({required this.navigatorKey, this.systemAuthGate});

  final GlobalKey<NavigatorState> navigatorKey;
  final SecureInputSystemAuthGate? systemAuthGate;

  final Set<FlutterSecureInputCancellation> _active =
      <FlutterSecureInputCancellation>{};
  Completer<void>? _idleCompleter;
  int _generation = 0;

  @override
  SecureInputMode get mode => SecureInputMode.flutterSecure;

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) async {
    final context = navigatorKey.currentContext;
    if (context == null) {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
        diagnostic: const ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.navigatorUnavailable,
          operation: 'secure_input_navigator',
          recoveryAction: ToolboxSecureInputRecoveryAction.retryInForeground,
        ),
      );
    }
    final policy =
        CipherVaultSettingsScope.maybeOf(context)?.secureKeyboardPolicy ??
        const SecureKeyboardPolicy();
    final generation = _generation;
    final cancellation = FlutterSecureInputCancellation();
    if (_active.isEmpty) {
      _idleCompleter = Completer<void>();
    }
    _active.add(cancellation);
    try {
      final result = await showModalBottomSheet<ToolboxSecureSecretResult>(
        context: context,
        enableDrag: false,
        isDismissible: false,
        isScrollControlled: true,
        useSafeArea: false,
        backgroundColor: Colors.transparent,
        builder: (_) => FlutterSecureInputDialog(
          prompt: prompt,
          cancellation: cancellation,
          policy: policy,
          systemAuthGate: systemAuthGate,
          nativePromptCoordinator: promptInteractionCoordinator,
          // Character keys and the mask stay outside the accessibility tree;
          // system clipboard paste remains unavailable in this mode.
          privacyHardened: true,
        ),
      );
      if (generation != _generation) {
        result?.credential?.dispose();
        return ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.cancelled,
        );
      }
      return result ??
          ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.cancelled,
          );
    } on Object {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
        diagnostic: const ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.unexpectedFailure,
          operation: 'secure_input_present',
          recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
        ),
      );
    } finally {
      _active.remove(cancellation);
      cancellation.dispose();
      if (_active.isEmpty) {
        final idle = _idleCompleter;
        _idleCompleter = null;
        if (idle != null && !idle.isCompleted) {
          idle.complete();
        }
      }
    }
  }

  Future<bool> waitUntilIdle({
    Duration timeout = const Duration(seconds: 2),
  }) async {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    final pending = _idleCompleter?.future;
    if (pending == null) {
      return true;
    }
    try {
      await pending.timeout(timeout);
      return true;
    } on TimeoutException {
      return false;
    }
  }

  @override
  void invalidate() {
    _generation += 1;
    for (final cancellation in _active.toList(growable: false)) {
      cancellation.cancel(immediate: true);
    }
  }
}
