import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_strategy.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';

void installSecureInputModeForTesting(
  SecureInputMode mode, {
  SecureInputStrategy? platformStrategy,
}) {
  final flutterStrategy = _TestSecureInputStrategy(
    SecureInputMode.flutterSecure,
  );
  SecureInputRuntime.install(
    mode: mode,
    flutterStrategy: flutterStrategy,
    platformStrategy:
        platformStrategy ??
        const _TestSecureInputStrategy(SecureInputMode.platformNative),
  );
}

void installPlatformSecureInputServiceForTesting(
  ToolboxSecureSecretService service,
) {
  installSecureInputModeForTesting(
    SecureInputMode.platformNative,
    platformStrategy: service.createPlatformNativeInputStrategy(),
  );
}

void resetSecureInputRuntimeForTesting() =>
    SecureInputRuntime.resetForTesting();

final class _TestSecureInputStrategy implements SecureInputStrategy {
  const _TestSecureInputStrategy(this.mode);

  @override
  final SecureInputMode mode;

  @override
  void invalidate() {}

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
