import '../secure_secret/secure_secret_models.dart';
import '../toolbox_native_prompt_interaction.dart';
import 'secure_input_models.dart';
import 'secure_input_strategy.dart';

typedef PlatformNativePromptHandler =
    Future<ToolboxSecureSecretResult> Function(
      ToolboxSecureSecretPrompt prompt,
    );

final class PlatformNativeSecureInputStrategy implements SecureInputStrategy {
  PlatformNativeSecureInputStrategy({required this.promptHandler});

  final PlatformNativePromptHandler promptHandler;
  int _generation = 0;

  @override
  SecureInputMode get mode => SecureInputMode.platformNative;

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) async {
    final generation = _generation;
    final result = await promptHandler(prompt);
    if (generation != _generation) {
      result.credential?.dispose();
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.cancelled,
      );
    }
    return result;
  }

  @override
  void invalidate() {
    _generation += 1;
  }
}
