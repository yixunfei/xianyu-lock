import 'package:flutter/services.dart';

import '../services/secure_input/secure_input_models.dart';
import '../services/secure_input/secure_input_runtime.dart';
import 'cipher_vault_settings_controller.dart';

typedef SecureModeExitRequest = Future<void> Function();

final class SecureModeRestartResult {
  const SecureModeRestartResult({
    required this.exitRequestAccepted,
    this.saved = true,
  });

  final bool saved;
  final bool exitRequestAccepted;
}

/// Stages one process-wide input-mode transition and invalidates every active
/// secure-input epoch before requesting application exit.
final class SecureModeRestartCoordinator {
  const SecureModeRestartCoordinator({SecureModeExitRequest? exitRequest})
    : _exitRequest = exitRequest ?? SystemNavigator.pop;

  final SecureModeExitRequest _exitRequest;

  Future<SecureModeRestartResult> stageAndRequestExit({
    required CipherVaultSettingsController settings,
    required SecureInputMode mode,
    Future<bool> Function()? verify,
  }) async {
    if (mode == settings.secureInputMode &&
        !settings.secureInputRestartRequired) {
      return const SecureModeRestartResult(exitRequestAccepted: true);
    }
    if (!await settings.stageSecureInputMode(mode, verify: verify)) {
      return const SecureModeRestartResult(
        exitRequestAccepted: false,
        saved: false,
      );
    }
    SecureInputRuntime.blockAndInvalidate();
    try {
      await _exitRequest();
      return const SecureModeRestartResult(exitRequestAccepted: true);
    } on Object {
      return const SecureModeRestartResult(exitRequestAccepted: false);
    }
  }
}
