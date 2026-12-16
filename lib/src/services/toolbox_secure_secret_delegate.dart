import 'toolbox_secure_secret_base.dart';
import 'toolbox_secure_secret_capabilities.dart';
import 'toolbox_secure_secret_prompt_operations.dart';
import 'toolbox_secure_secret_action_operations.dart';
import 'toolbox_secure_secret_memory_operations.dart';

final class ToolboxSecureSecretDelegate extends ToolboxSecureSecretDelegateBase
    with Capabilities, PromptOperations, ActionOperations, MemoryOperations {
  ToolboxSecureSecretDelegate({
    required super.channel,
    required super.promptInteractionCoordinator,
    required super.windowFocusRecovery,
    required super.promptAdoptionTimeout,
    required super.boundaryReadinessTimeout,
    required super.localCapabilityProbe,
  });
}
