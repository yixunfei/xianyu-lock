import 'dart:io';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/app/secure_mode_restart_coordinator.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_strategy.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(SecureInputRuntime.resetForTesting);
  tearDown(SecureInputRuntime.resetForTesting);

  test(
    'a rejected mode write never requests exit and remains retryable',
    () async {
      var writes = 0;
      var exits = 0;
      final settings = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async {
            writes++;
            throw const FileSystemException('read-only test store');
          },
        ),
      );
      addTearDown(settings.dispose);
      final coordinator = SecureModeRestartCoordinator(
        exitRequest: () async {
          exits++;
        },
      );
      for (var attempt = 0; attempt < 2; attempt++) {
        final result = await coordinator.stageAndRequestExit(
          settings: settings,
          mode: SecureInputMode.platformNative,
        );
        expect(result.saved, isFalse);
        expect(result.exitRequestAccepted, isFalse);
        expect(settings.pendingSecureInputMode, isNull);
      }
      expect(exits, isZero);
      expect(writes, 2);
    },
  );

  test(
    'mode restart invalidates sessions and stays blocked on exit failure',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'secure_mode_restart_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final settings = CipherVaultSettingsController(
        settingsStore: CipherVaultSettingsStore(
          directoryProvider: () async => directory,
        ),
      );
      addTearDown(settings.dispose);
      final flutterStrategy = _FakeStrategy(SecureInputMode.flutterSecure);
      final nativeStrategy = _FakeStrategy(SecureInputMode.platformNative);
      SecureInputRuntime.install(
        mode: SecureInputMode.flutterSecure,
        flutterStrategy: flutterStrategy,
        platformStrategy: nativeStrategy,
      );
      final coordinator = SecureModeRestartCoordinator(
        exitRequest: () async => throw StateError('simulated exit failure'),
      );

      final result = await coordinator.stageAndRequestExit(
        settings: settings,
        mode: SecureInputMode.platformNative,
      );

      expect(result.exitRequestAccepted, isFalse);
      expect(SecureInputRuntime.blocked, isTrue);
      expect(flutterStrategy.invalidations, 1);
      expect(nativeStrategy.invalidations, 1);
      expect(settings.pendingSecureInputMode, SecureInputMode.platformNative);
    },
  );
}

final class _FakeStrategy implements SecureInputStrategy {
  _FakeStrategy(this.mode);

  @override
  final SecureInputMode mode;

  int invalidations = 0;

  @override
  void invalidate() {
    invalidations += 1;
  }

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) {
    return Future<ToolboxSecureSecretResult>.value(
      ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.unavailable),
    );
  }
}
