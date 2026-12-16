import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation_domain.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_external_navigation_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(ControlledExternalOperationRegistry.resetForTesting);
  _registerMainPart1();
  _registerMainPart2();
  _registerMainPart3();
}

void _registerMainPart1() {
  test('a shared page domain excludes prompt and navigation overlap', () {
    final domain = ToolboxExternalOperationDomain(
      scope: 'navigation-prompt-test',
      allowsConcurrentOperations: false,
    );
    final prompt = ToolboxNativePromptInteractionCoordinator(
      operationDomain: domain,
    );
    final navigation = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'navigation-prompt-test',
      operationDomain: domain,
    );
    addTearDown(domain.dispose);
    addTearDown(navigation.dispose);
    addTearDown(prompt.dispose);

    final promptInteraction = prompt.tryBegin(purpose: 'credential')!;
    expect(navigation.tryBegin(purpose: 'browser'), isNull);
    prompt.cancel(promptInteraction);

    final navigationInteraction = navigation.tryBegin(purpose: 'browser')!;
    expect(prompt.tryBegin(purpose: 'credential'), isNull);
    navigation.markLaunchResult(navigationInteraction, opened: false);
    expect(domain.hasActiveOperation, isFalse);
  });

  test('a second hand-off is rejected until the first completes', () async {
    final coordinator = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'external-link-test',
    );
    addTearDown(coordinator.dispose);
    final first = coordinator.tryBegin(purpose: 'first')!;
    final second = coordinator.tryBegin(purpose: 'second');
    expect(second, isNull);

    coordinator.markLaunchResult(first, opened: false);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);

    final retry = coordinator.tryBegin(purpose: 'second');
    expect(retry, isNotNull);
    coordinator.markLaunchResult(retry!, opened: false);
  });

  test(
    'successful hand-off completes only after departure and return',
    () async {
      final coordinator = ToolboxExternalNavigationInteractionCoordinator(
        scope: 'external-return-test',
      );
      addTearDown(coordinator.dispose);
      final interaction = coordinator.tryBegin(purpose: 'browser')!;
      coordinator.markLaunchResult(interaction, opened: true);

      coordinator.updateViewFocused(false);
      expect(interaction.phase, ToolboxExternalNavigationPhase.awaitingReturn);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

      coordinator.updateViewFocused(true);
      await interaction.whenTerminated;

      expect(interaction.phase, ToolboxExternalNavigationPhase.completed);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    },
  );
}

void _registerMainPart2() {
  test('focus-transfer timeout releases the single active interaction', () {
    final coordinator = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'external-timeout-test',
    );
    addTearDown(coordinator.dispose);
    final first = coordinator.tryBegin(purpose: 'first')!;
    expect(coordinator.tryBegin(purpose: 'second'), isNull);
    coordinator.markLaunchResult(first, opened: true);

    expect(coordinator.expireFocusTransfer(first), isTrue);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });

  test('a retry after return gets a fresh focus hand-off', () async {
    final coordinator = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'external-overlap-return-test',
    );
    addTearDown(coordinator.dispose);
    final first = coordinator.tryBegin(purpose: 'first')!;
    expect(coordinator.tryBegin(purpose: 'second'), isNull);
    coordinator.markLaunchResult(first, opened: true);

    coordinator.updateViewFocused(false);
    coordinator.updateViewFocused(true);
    await first.whenTerminated;

    final second = coordinator.tryBegin(purpose: 'second');
    expect(second, isNotNull);
    expect(coordinator.markLaunchResult(second!, opened: true), isTrue);
    expect(second.phase, ToolboxExternalNavigationPhase.awaitingDeparture);
    expect(coordinator.isCurrent(second), isTrue);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

    coordinator.updateViewFocused(false);
    coordinator.updateViewFocused(true);
    await second.whenTerminated;
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });

  test(
    'focus loss while launching cancels and ignores a late result',
    () async {
      final coordinator = ToolboxExternalNavigationInteractionCoordinator(
        scope: 'external-launch-interrupt-test',
      );
      addTearDown(coordinator.dispose);
      final interaction = coordinator.tryBegin(purpose: 'browser')!;
      coordinator.updateViewFocused(false);
      expect(
        interaction.cancellationReason,
        ToolboxExternalNavigationCancellationReason.launchInterrupted,
      );
      expect(coordinator.markLaunchResult(interaction, opened: true), isFalse);
    },
  );

  test('a launcher that never settles is bounded and released', () async {
    final coordinator = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'external-launch-timeout-test',
    );
    addTearDown(coordinator.dispose);
    final result = await runPurposeBoundExternalNavigation(
      coordinator: coordinator,
      purpose: 'browser',
      launch: () => Completer<bool>().future,
      launchTimeout: const Duration(milliseconds: 1),
      focusTransferTimeout: const Duration(seconds: 1),
      maximumAwayDuration: const Duration(seconds: 2),
    );
    expect(result, isFalse);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });
}

void _registerMainPart3() {
  test(
    'purpose-bound runner returns before a launch transfers focus',
    () async {
      final coordinator = ToolboxExternalNavigationInteractionCoordinator(
        scope: 'external-runner-test',
      );
      addTearDown(coordinator.dispose);

      final openedFuture = runPurposeBoundExternalNavigation(
        coordinator: coordinator,
        purpose: 'browser',
        launch: () async => true,
        focusTransferTimeout: const Duration(seconds: 1),
        maximumAwayDuration: const Duration(seconds: 2),
      );

      expect(await openedFuture, isTrue);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

      coordinator.updateViewFocused(false);
      coordinator.updateViewFocused(true);
      await Future<void>.delayed(Duration.zero);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    },
  );

  test('detached monitor expires a launch that keeps focus', () async {
    final coordinator = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'external-runner-timeout-test',
    );
    addTearDown(coordinator.dispose);

    expect(
      await runPurposeBoundExternalNavigation(
        coordinator: coordinator,
        purpose: 'browser',
        launch: () async => true,
        focusTransferTimeout: const Duration(milliseconds: 1),
        maximumAwayDuration: const Duration(milliseconds: 10),
      ),
      isTrue,
    );
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
    await Future<void>.delayed(const Duration(milliseconds: 5));
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });

  test('hard lifecycle boundary cancels all controlled hand-offs', () async {
    final coordinator = ToolboxExternalNavigationInteractionCoordinator(
      scope: 'external-hard-boundary-test',
    );
    addTearDown(coordinator.dispose);
    final interaction = coordinator.tryBegin(purpose: 'browser')!;
    coordinator.markLaunchResult(interaction, opened: true);

    coordinator.updateLifecycle(
      ToolboxExternalNavigationHostLifecycle.detached,
    );
    await interaction.whenTerminated;

    expect(interaction.phase, ToolboxExternalNavigationPhase.cancelled);
    expect(
      interaction.cancellationReason,
      ToolboxExternalNavigationCancellationReason.hardLifecycleBoundary,
    );
  });
}
