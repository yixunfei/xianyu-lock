import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_input/secure_input_system_auth_runner.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerLeaseAndDisposalTests();
  _registerTerminationTests();
}

void _registerLeaseAndDisposalTests() {
  test('system authentication has one process-wide owner', () async {
    final firstGate = Completer<bool>();
    final firstCoordinator = ToolboxNativePromptInteractionCoordinator();
    final secondCoordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(firstCoordinator.dispose);
    addTearDown(secondCoordinator.dispose);
    var secondGateCalls = 0;
    final first = SecureInputSystemAuthRunner(
      coordinator: firstCoordinator,
      gate: ({required localizedReason}) => firstGate.future,
      adoptionTimeout: const Duration(seconds: 1),
      adoptionStability: Duration.zero,
    );
    final second = SecureInputSystemAuthRunner(
      coordinator: secondCoordinator,
      gate: ({required localizedReason}) async {
        secondGateCalls += 1;
        return true;
      },
      adoptionTimeout: const Duration(seconds: 1),
      adoptionStability: Duration.zero,
    );

    final firstResult = first.run(
      localizedReason: 'First',
      canAdopt: () => true,
    );
    await Future<void>.delayed(Duration.zero);
    expect(
      await second.run(localizedReason: 'Second', canAdopt: () => true),
      isFalse,
    );
    expect(secondGateCalls, 0);

    firstGate.complete(true);
    expect(await firstResult, isTrue);
    expect(
      await second.run(localizedReason: 'Second', canAdopt: () => true),
      isTrue,
    );
    expect(secondGateCalls, 1);
  });

  test(
    'dispose stops active authentication before releasing its lease',
    () async {
      final gate = Completer<bool>();
      final cancellationStarted = Completer<void>();
      final releaseCancellation = Completer<void>();
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final runner = SecureInputSystemAuthRunner(
        coordinator: coordinator,
        gate: ({required localizedReason}) => gate.future,
        cancelGate: () async {
          cancellationStarted.complete();
          await releaseCancellation.future;
        },
        adoptionTimeout: const Duration(seconds: 1),
        adoptionStability: Duration.zero,
      );

      final authentication = runner.run(
        localizedReason: 'Authenticate',
        canAdopt: () => true,
      );
      await Future<void>.delayed(Duration.zero);
      expect(coordinator.active, isNotNull);

      runner.dispose();
      await cancellationStarted.future.timeout(const Duration(seconds: 1));
      expect(coordinator.active, isNotNull);

      releaseCancellation.complete();
      await runner.whenShutdown;
      expect(coordinator.active, isNull);
      gate.complete(false);
      expect(await authentication, isFalse);
    },
  );
}

void _registerTerminationTests() {
  test(
    'termination settles a hung gate and releases the process owner',
    () async {
      final neverCompletes = Completer<bool>();
      final firstCoordinator = ToolboxNativePromptInteractionCoordinator();
      final secondCoordinator = ToolboxNativePromptInteractionCoordinator();
      addTearDown(firstCoordinator.dispose);
      addTearDown(secondCoordinator.dispose);
      final first = SecureInputSystemAuthRunner(
        coordinator: firstCoordinator,
        gate: ({required localizedReason}) => neverCompletes.future,
        adoptionTimeout: const Duration(seconds: 1),
        adoptionStability: Duration.zero,
      );
      final second = SecureInputSystemAuthRunner(
        coordinator: secondCoordinator,
        gate: ({required localizedReason}) async => true,
        adoptionTimeout: const Duration(seconds: 1),
        adoptionStability: Duration.zero,
      );
      addTearDown(second.dispose);

      final authentication = first.run(
        localizedReason: 'First',
        canAdopt: () => true,
      );
      await Future<void>.delayed(Duration.zero);
      first.dispose();

      expect(await authentication.timeout(const Duration(seconds: 1)), isFalse);
      expect(firstCoordinator.active, isNull);
      expect(
        await second.run(localizedReason: 'Second', canAdopt: () => true),
        isTrue,
      );
    },
  );

  test('hard lifecycle cancellation stops the native authentication', () async {
    final gate = Completer<bool>();
    final cancellationStarted = Completer<void>();
    final releaseCancellation = Completer<void>();
    var cancellationCalls = 0;
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final runner = SecureInputSystemAuthRunner(
      coordinator: coordinator,
      gate: ({required localizedReason}) => gate.future,
      cancelGate: () async {
        cancellationCalls += 1;
        cancellationStarted.complete();
        await releaseCancellation.future;
      },
      adoptionTimeout: const Duration(seconds: 1),
      adoptionStability: Duration.zero,
    );

    final authentication = runner.run(
      localizedReason: 'Authenticate',
      canAdopt: () => true,
    );
    await Future<void>.delayed(Duration.zero);
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.paused);

    await cancellationStarted.future.timeout(const Duration(seconds: 1));
    expect(coordinator.active, isNull);
    runner.dispose();
    var shutdownCompleted = false;
    runner.whenShutdown.then((_) => shutdownCompleted = true);
    await Future<void>.delayed(Duration.zero);
    expect(shutdownCompleted, isFalse);
    expect(cancellationCalls, 1);

    releaseCancellation.complete();
    await runner.whenShutdown;
    expect(shutdownCompleted, isTrue);
    expect(cancellationCalls, 1);
    gate.complete(false);
    expect(await authentication, isFalse);
  });
}
