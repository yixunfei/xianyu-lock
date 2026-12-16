import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(ControlledExternalOperationRegistry.resetForTesting);
  _registerMainPart1();
  _registerMainPart2();
}

void _registerMainPart1() {
  test('prompt result waits for the resumed and focused host', () async {
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final interaction = coordinator.tryBegin(purpose: 'test-prompt')!;

    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    expect(isControlledNativePromptSoftBoundary(interaction), isTrue);
    expect(coordinator.markPromptReturned(interaction), isTrue);

    var adopted = false;
    final adoption = coordinator
        .waitUntilAdoptable(interaction, timeout: const Duration(seconds: 1))
        .then((value) => adopted = value);
    await Future<void>.delayed(Duration.zero);
    expect(adopted, isFalse);

    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
    await Future<void>.delayed(Duration.zero);
    expect(adopted, isFalse);

    coordinator.updateViewFocused(true);
    await adoption;
    expect(adopted, isTrue);
    expect(coordinator.complete(interaction), isTrue);
    expect(interaction.phase, ToolboxNativePromptInteractionPhase.completed);
  });

  test('prompt adoption waits through a late focus flap', () async {
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final interaction = coordinator.tryBegin(purpose: 'test-prompt')!;
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    expect(coordinator.markPromptReturned(interaction), isTrue);

    var adopted = false;
    final adoption = coordinator
        .waitUntilAdoptable(
          interaction,
          timeout: const Duration(seconds: 1),
          stability: const Duration(milliseconds: 40),
        )
        .then((value) => adopted = value);
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
    coordinator.updateViewFocused(true);
    await Future<void>.delayed(const Duration(milliseconds: 10));
    coordinator.updateViewFocused(false);
    await Future<void>.delayed(const Duration(milliseconds: 10));
    coordinator.updateViewFocused(true);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(adopted, isFalse);

    await adoption;
    expect(adopted, isTrue);
    expect(coordinator.complete(interaction), isTrue);
  });

  test('hard background boundary rejects a late native result', () async {
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final interaction = coordinator.tryBegin(purpose: 'test-prompt')!;

    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.paused);

    expect(interaction.phase, ToolboxNativePromptInteractionPhase.cancelled);
    expect(
      interaction.cancellationReason,
      ToolboxNativePromptCancellationReason.hardLifecycleBoundary,
    );
    expect(coordinator.markPromptReturned(interaction), isFalse);
  });
}

void _registerMainPart2() {
  test('failed soft-boundary prompt clears an abandoned page', () async {
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    final guard = ToolboxNativePromptSoftBoundaryGuard();
    addTearDown(guard.dispose);
    addTearDown(coordinator.dispose);
    final interaction = coordinator.tryBegin(purpose: 'test-prompt')!;
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    var clearCount = 0;

    guard.preserveActiveBoundary(
      coordinator: coordinator,
      shouldClear: () => !coordinator.hostReady,
      onAbandoned: () => clearCount += 1,
    );
    coordinator.cancel(
      interaction,
      reason: ToolboxNativePromptCancellationReason.promptFailed,
    );
    await Future<void>.delayed(Duration.zero);

    expect(clearCount, 1);
  });

  test(
    'hard-boundary cancellation is handled synchronously by the page',
    () async {
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      final guard = ToolboxNativePromptSoftBoundaryGuard();
      addTearDown(guard.dispose);
      addTearDown(coordinator.dispose);
      final interaction = coordinator.tryBegin(purpose: 'test-prompt')!;
      coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
      var clearCount = 0;

      guard.preserveActiveBoundary(
        coordinator: coordinator,
        shouldClear: () => true,
        onAbandoned: () => clearCount += 1,
      );
      coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.hidden);
      await Future<void>.delayed(Duration.zero);

      expect(interaction.phase, ToolboxNativePromptInteractionPhase.cancelled);
      expect(clearCount, 0);
    },
  );

  test('coordinator serializes application-owned native prompts', () {
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);

    expect(coordinator.tryBegin(purpose: 'first-prompt'), isNotNull);
    expect(coordinator.tryBegin(purpose: 'second-prompt'), isNull);
  });

  test('native-prompt lease is released after cancellation', () {
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final interaction = coordinator.tryBegin(purpose: 'test-prompt')!;

    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
    coordinator.cancel(interaction);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });
}
