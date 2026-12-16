import '../secure_secret/secure_secret_models.dart';
import '../toolbox_native_prompt_interaction.dart';
import 'secure_input_models.dart';

typedef SecureInputPlatformPrompt =
    Future<ToolboxSecureSecretResult> Function();

abstract interface class SecureInputStrategy {
  SecureInputMode get mode;

  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  });

  void invalidate();
}

final class SecureInputStrategyRouter {
  SecureInputStrategyRouter({
    required this.mode,
    required Iterable<SecureInputStrategy> strategies,
  }) : _strategies = <SecureInputMode, SecureInputStrategy>{
         for (final strategy in strategies) strategy.mode: strategy,
       } {
    if (_strategies.length != SecureInputMode.values.length) {
      throw ArgumentError('Every secure input mode requires one strategy.');
    }
  }

  final SecureInputMode mode;
  final Map<SecureInputMode, SecureInputStrategy> _strategies;
  bool _blocked = false;
  int _epoch = 0;

  int get epoch => _epoch;

  bool get blocked => _blocked;

  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    SecureInputPlatformPrompt? platformPrompt,
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) async {
    if (_blocked) {
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
      );
    }
    final operationEpoch = _epoch;
    final result =
        platformPrompt != null &&
            (mode == SecureInputMode.platformNative || prompt.allowSystemIme)
        ? await platformPrompt()
        : await _strategies[mode]!.prompt(
            prompt,
            promptInteractionCoordinator: promptInteractionCoordinator,
          );
    if (_blocked || operationEpoch != _epoch) {
      result.credential?.dispose();
      return ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.cancelled,
      );
    }
    return result;
  }

  void invalidateActive() {
    if (_blocked) {
      return;
    }
    _epoch += 1;
    for (final strategy in _strategies.values) {
      strategy.invalidate();
    }
  }

  void invalidateAll() {
    if (_blocked) {
      return;
    }
    invalidateActive();
    _blocked = true;
  }
}
