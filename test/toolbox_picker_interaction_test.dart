import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_platform_file_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_window_focus_recovery.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation_domain.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_picker_platform_policy.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/sensitive_ui_operation_epoch.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('blocked security session revokes the picker and refuses a new one', () {
    addTearDown(SecureInputRuntime.resetForTesting);
    final coordinator = ToolboxPickerInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final active = coordinator.begin(purpose: 'before-block');
    SecureInputRuntime.blockAndInvalidate();
    expect(active.isCancelled, isTrue);
    expect(() => coordinator.begin(purpose: 'after-block'), throwsStateError);
    expect(coordinator.active, isNull);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });
  test(
    'cancelled platform picker waits for host before releasing lease',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final result = Completer<PlatformFile?>();
      final pending = runPurposeBoundPlatformFilePicker<Object>(
        interactionCoordinator: coordinator,
        purpose: 'cancel-return',
        picker: () => result.future,
        materialize: (_) => throw StateError('cancel must not read'),
        disposeMaterialized: (_) {},
      );
      coordinator.updateViewFocused(false);
      result.complete(null);
      await Future<void>.delayed(Duration.zero);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
      coordinator.updateViewFocused(true);
      expect(await pending, isNull);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
      coordinator.dispose();
    },
  );
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(ControlledExternalOperationRegistry.resetForTesting);

  _registerInactivePickerResultIsAdoptedOnlyAfterTheSameHostResumes();

  _registerTemporaryPickerFocusLossRequiresRefocusBeforeReading();

  _registerMobilePickerSuspensionWaitsForForegroundAdoption();

  _registerMobilePickerSuspensionPreservesSensitiveUiBoundary();

  _registerPlatformSuspensionPolicy();

  for (final hardState in <ToolboxPickerHostLifecycle>[
    ToolboxPickerHostLifecycle.hidden,
    ToolboxPickerHostLifecycle.paused,
    ToolboxPickerHostLifecycle.detached,
  ]) {
    test('$hardState invalidates a pending picker and every late result', () {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final interaction = coordinator.begin(purpose: 'file-source');

      coordinator.updateLifecycle(hardState);

      expect(interaction.isCancelled, isTrue);
      expect(
        interaction.cancellationReason,
        ToolboxPickerCancellationReason.hardLifecycleBoundary,
      );
      expect(coordinator.markPickerReturned(interaction), isFalse);
      expect(coordinator.beginProviderMaterialization(interaction), isFalse);
    });
  }

  _registerASecondPickerAtomicallyReplacesTheFirstIdentity();

  _registerIndependentCoordinatorLeasesRemainCountedUntilBothEnd();

  _registerSharedPickerGateRejectsConcurrentCoordinators();

  _registerSharedPickerGateReleasesAfterEveryTerminalPath();

  _registerPageDomainRejectsOtherExternalSurfaces();

  _registerStaleLeaseCannotReleaseCurrentOperation();

  _registerMaterializationFocusLossCompletesProviderCancellation();

  _registerInactiveDuringProviderMaterializationIsAHardBoundary();

  _registerAdoptionTimeoutRevokesTheInteraction();

  _registerResetAndDisposeRevokeCurrentCapabilities();

  _registerBeginRejectsAnInactiveOrUnfocusedHost();

  _registerSensitiveEpochPreservationForExactPicker();
  _registerSecondFocusLossBeforeAdoption();
  _registerPickerReturnBeforeBlurEvent();
  _registerDelayedFocusProof();
}

void _registerDelayedFocusProof() {
  test(
    'an older foreground confirmation cannot overrule a newer host loss',
    () async {
      final recovery = _PendingFocusRecovery();
      final coordinator = ToolboxPickerInteractionCoordinator(
        focusRecovery: recovery,
      );
      addTearDown(coordinator.dispose);
      final interaction = coordinator.begin(purpose: 'save');
      coordinator.updateViewFocused(false);
      coordinator.markPickerReturned(interaction);
      final adoption = coordinator.waitUntilAdoptable(interaction);
      await recovery.started.future;
      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
      recovery.response.complete(true);
      await Future<void>.delayed(Duration.zero);
      expect(coordinator.hostReady, isFalse);
      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
      coordinator.updateViewFocused(true);
      expect(await adoption, isTrue);
    },
  );
}

class _PendingFocusRecovery implements ToolboxWindowFocusRecovery {
  final started = Completer<void>();
  final response = Completer<bool>();

  @override
  Future<bool> restoreAndConfirmForeground() {
    started.complete();
    return response.future;
  }
}

void _registerPickerReturnBeforeBlurEvent() {
  test(
    'a returned picker waits if the initial blur event arrives late',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final interaction = coordinator.begin(purpose: 'source');
      expect(coordinator.markPickerReturned(interaction), isTrue);
      final pending = coordinator.waitUntilAdoptable(interaction);
      coordinator.updateViewFocused(false);
      var settled = false;
      unawaited(pending.then((_) => settled = true));
      await Future<void>.delayed(Duration.zero);
      expect(settled, isFalse);
      coordinator.updateViewFocused(true);
      expect(await pending, isTrue);
      expect(coordinator.beginProviderMaterialization(interaction), isTrue);
      expect(coordinator.complete(interaction), isTrue);
    },
  );
}

void _registerSecondFocusLossBeforeAdoption() {
  test(
    'a second focus loss before adoption releases the picker lease',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      final interaction = coordinator.begin(purpose: 'source');
      coordinator.updateViewFocused(false);
      expect(coordinator.markPickerReturned(interaction), isTrue);
      final pending = coordinator.waitUntilAdoptable(interaction);

      coordinator.updateViewFocused(true);
      coordinator.updateViewFocused(false);

      expect(await pending, isFalse);
      expect(coordinator.active, isNull);
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    },
  );
}

void _registerPageDomainRejectsOtherExternalSurfaces() {
  test('a page operation domain excludes picker and native prompt overlap', () {
    final domain = ToolboxExternalOperationDomain(
      scope: 'picker-prompt-test',
      allowsConcurrentOperations: false,
    );
    final picker = ToolboxPickerInteractionCoordinator(operationDomain: domain);
    final prompt = ToolboxNativePromptInteractionCoordinator(
      operationDomain: domain,
    );

    final pickerInteraction = picker.begin(purpose: 'file-open');
    expect(prompt.tryBegin(purpose: 'credential'), isNull);
    picker.cancel(pickerInteraction);

    final promptInteraction = prompt.tryBegin(purpose: 'credential');
    expect(promptInteraction, isNotNull);
    expect(() => picker.begin(purpose: 'file-open'), throwsStateError);
    prompt.cancel(promptInteraction!);

    expect(domain.hasActiveOperation, isFalse);
    picker.dispose();
    prompt.dispose();
    domain.dispose();
  });
}

void _registerStaleLeaseCannotReleaseCurrentOperation() {
  test('a stale lease cannot release a newer page operation', () {
    final domain = ToolboxExternalOperationDomain(
      scope: 'stale-lease-test',
      allowsConcurrentOperations: false,
    );
    final first = domain.tryAcquire(purpose: 'first')!;
    first.release();
    final second = domain.tryAcquire(purpose: 'second')!;

    first.release();

    expect(second.isCurrent, isTrue);
    expect(domain.tryAcquire(purpose: 'overlap'), isNull);
    second.release();
    expect(domain.hasActiveOperation, isFalse);
    domain.dispose();
  });
}

void _registerSharedPickerGateRejectsConcurrentCoordinators() {
  test('a shared picker gate rejects a second coordinator atomically', () {
    final gate = ToolboxPickerInteractionGate();
    final firstCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);
    final secondCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);
    final first = firstCoordinator.begin(purpose: 'media-open');

    expect(
      () => secondCoordinator.begin(purpose: 'media-save'),
      throwsStateError,
    );
    expect(secondCoordinator.active, isNull);
    expect(firstCoordinator.active, same(first));
    expect(first.isCancelled, isFalse);
    expect(gate.hasActiveOperation, isTrue);

    firstCoordinator.cancel(first);
    expect(gate.hasActiveOperation, isFalse);
    firstCoordinator.dispose();
    secondCoordinator.dispose();
  });
}

void _registerSharedPickerGateReleasesAfterEveryTerminalPath() {
  test(
    'a shared picker gate is released after cancellation and completion',
    () async {
      final gate = ToolboxPickerInteractionGate();
      final firstCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);
      final secondCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);

      final cancelled = firstCoordinator.begin(purpose: 'cancelled');
      firstCoordinator.cancel(cancelled);
      final replacement = secondCoordinator.begin(purpose: 'replacement');
      secondCoordinator.cancel(replacement);
      expect(gate.hasActiveOperation, isFalse);

      final completed = firstCoordinator.begin(purpose: 'completed');
      expect(firstCoordinator.markPickerReturned(completed), isTrue);
      expect(await firstCoordinator.waitUntilAdoptable(completed), isTrue);
      expect(firstCoordinator.beginProviderMaterialization(completed), isTrue);
      expect(firstCoordinator.complete(completed), isTrue);
      expect(gate.hasActiveOperation, isFalse);

      firstCoordinator.dispose();
      secondCoordinator.dispose();
    },
  );

  test('a picker exception releases a shared gate', () async {
    final gate = ToolboxPickerInteractionGate();
    final firstCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);

    await expectLater(
      runPurposeBoundPlatformFilePicker<void>(
        interactionCoordinator: firstCoordinator,
        purpose: 'exception',
        picker: () async => throw StateError('picker failed'),
        materialize: (_) {},
        disposeMaterialized: (_) {},
      ),
      throwsStateError,
    );
    expect(gate.hasActiveOperation, isFalse);

    final secondCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);
    final interaction = secondCoordinator.begin(purpose: 'after-exception');
    secondCoordinator.cancel(interaction);
    firstCoordinator.dispose();
    secondCoordinator.dispose();
  });

  test('a picker timeout releases a shared gate', () async {
    final gate = ToolboxPickerInteractionGate();
    final firstCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);
    final pending = Completer<PlatformFile?>();

    await runPurposeBoundPlatformFilePicker<void>(
      interactionCoordinator: firstCoordinator,
      purpose: 'timeout',
      picker: () => pending.future,
      materialize: (_) {},
      disposeMaterialized: (_) {},
      pickerTimeout: const Duration(milliseconds: 1),
    );
    expect(gate.hasActiveOperation, isFalse);

    final secondCoordinator = ToolboxPickerInteractionCoordinator(gate: gate);
    final interaction = secondCoordinator.begin(purpose: 'after-timeout');
    secondCoordinator.cancel(interaction);
    pending.complete(null);
    firstCoordinator.dispose();
    secondCoordinator.dispose();
  });
}

void _registerIndependentCoordinatorLeasesRemainCountedUntilBothEnd() {
  test('independent picker coordinators retain separate external leases', () {
    final firstCoordinator = ToolboxPickerInteractionCoordinator();
    final secondCoordinator = ToolboxPickerInteractionCoordinator();
    final first = firstCoordinator.begin(purpose: 'media-source');
    final second = secondCoordinator.begin(purpose: 'save-output');

    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
    firstCoordinator.cancel(first);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
    secondCoordinator.cancel(second);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);

    firstCoordinator.dispose();
    secondCoordinator.dispose();
  });
}

void _registerSensitiveEpochPreservationForExactPicker() {
  test('exact picker preserves an operation epoch until focused adoption', () {
    final epoch = SensitiveUiOperationEpoch();
    final operation = epoch.begin();
    final coordinator = ToolboxPickerInteractionCoordinator();
    coordinator.begin(purpose: 'media-source');

    final preservesPicker = ToolboxPickerSoftBoundaryGuard()
        .hasControlledBoundary(<ToolboxPickerInteractionCoordinator>[
          coordinator,
        ]);
    epoch.setLifecycleActive(false, preserveGeneration: preservesPicker);
    epoch.setViewFocused(false, preserveGeneration: preservesPicker);
    expect(epoch.capture(), operation);
    expect(epoch.accepts(operation), isFalse);

    epoch.setLifecycleActive(true, preserveGeneration: preservesPicker);
    epoch.setViewFocused(true, preserveGeneration: preservesPicker);
    expect(epoch.accepts(operation), isTrue);
    epoch.dispose();
    coordinator.dispose();
  });
}

void _registerInactivePickerResultIsAdoptedOnlyAfterTheSameHostResumes() {
  test(
    'inactive picker result is adopted only after the same host resumes',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final interaction = coordinator.begin(purpose: 'file-source');

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
      expect(coordinator.markPickerReturned(interaction), isTrue);
      final adoption = coordinator.waitUntilAdoptable(interaction);
      var settled = false;
      adoption.then((_) => settled = true);
      await Future<void>.delayed(Duration.zero);
      expect(settled, isFalse);

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
      expect(await adoption, isTrue);
      expect(coordinator.beginProviderMaterialization(interaction), isTrue);
      expect(coordinator.complete(interaction), isTrue);
      expect(interaction.phase, ToolboxPickerInteractionPhase.completed);
    },
  );
}

void _registerTemporaryPickerFocusLossRequiresRefocusBeforeReading() {
  test('temporary picker focus loss requires refocus before reading', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final interaction = coordinator.begin(purpose: 'key-files');

    coordinator.updateViewFocused(false);
    expect(coordinator.markPickerReturned(interaction), isTrue);
    final adoption = coordinator.waitUntilAdoptable(interaction);
    coordinator.updateViewFocused(true);

    expect(await adoption, isTrue);
    expect(coordinator.beginProviderMaterialization(interaction), isTrue);
  });
}

void _registerMobilePickerSuspensionWaitsForForegroundAdoption() {
  for (final suspendedState in <ToolboxPickerHostLifecycle>[
    ToolboxPickerHostLifecycle.hidden,
    ToolboxPickerHostLifecycle.paused,
  ]) {
    test(
      '$suspendedState mobile picker waits for foreground adoption',
      () async {
        final coordinator = ToolboxPickerInteractionCoordinator(
          allowHostSuspensionWhilePickerOwnsUi: true,
        );
        final interaction = coordinator.begin(purpose: 'file-source');

        coordinator.updateLifecycle(suspendedState);
        expect(interaction.isCancelled, isFalse);
        expect(coordinator.markPickerReturned(interaction), isTrue);
        final adoption = coordinator.waitUntilAdoptable(interaction);
        var settled = false;
        adoption.then((_) => settled = true);
        await Future<void>.delayed(Duration.zero);
        expect(settled, isFalse);

        coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
        expect(await adoption, isTrue);
        expect(coordinator.beginProviderMaterialization(interaction), isTrue);
        coordinator.updateLifecycle(suspendedState);
        expect(interaction.isCancelled, isTrue);
        expect(
          interaction.cancellationReason,
          ToolboxPickerCancellationReason.hardLifecycleBoundary,
        );
      },
    );
  }
}

void _registerPlatformSuspensionPolicy() {
  test('only non-web mobile platforms allow external picker suspension', () {
    expect(
      cryptoPickerAllowsHostSuspension(
        isAndroid: true,
        isIOS: false,
        isWeb: false,
      ),
      isTrue,
    );
    expect(
      cryptoPickerAllowsHostSuspension(
        isAndroid: false,
        isIOS: true,
        isWeb: false,
      ),
      isTrue,
    );
    expect(
      cryptoPickerAllowsHostSuspension(
        isAndroid: false,
        isIOS: false,
        isWeb: false,
      ),
      isFalse,
    );
    expect(
      cryptoPickerAllowsHostSuspension(
        isAndroid: true,
        isIOS: false,
        isWeb: true,
      ),
      isFalse,
    );
  });
}

void _registerMobilePickerSuspensionPreservesSensitiveUiBoundary() {
  test('mobile picker suspension is a controlled sensitive UI boundary', () {
    final coordinator = ToolboxPickerInteractionCoordinator(
      allowHostSuspensionWhilePickerOwnsUi: true,
    );
    final guard = ToolboxPickerSoftBoundaryGuard();
    coordinator.begin(purpose: 'file-source');
    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden);

    expect(
      preserveSensitiveUiForPickerLifecycle(
        state: AppLifecycleState.hidden,
        guard: guard,
        coordinators: <ToolboxPickerInteractionCoordinator>[coordinator],
        shouldClearAfterAbandonment: () => false,
        onAbandoned: () {},
      ),
      isTrue,
    );
    guard.dispose();
  });
}

void _registerASecondPickerAtomicallyReplacesTheFirstIdentity() {
  test('a second picker atomically replaces the first identity', () {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final first = coordinator.begin(purpose: 'plain-file');
    final second = coordinator.begin(purpose: 'encoded-file');

    expect(first.isCancelled, isTrue);
    expect(first.cancellationReason, ToolboxPickerCancellationReason.replaced);
    expect(coordinator.markPickerReturned(first), isFalse);
    expect(coordinator.markPickerReturned(second), isTrue);
    expect(second.generation, greaterThan(first.generation));
  });
}

void _registerMaterializationFocusLossCompletesProviderCancellation() {
  test('materialization focus loss completes provider cancellation', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final interaction = coordinator.begin(purpose: 'key-files');
    expect(coordinator.markPickerReturned(interaction), isTrue);
    expect(await coordinator.waitUntilAdoptable(interaction), isTrue);
    expect(coordinator.beginProviderMaterialization(interaction), isTrue);
    final cancellation = expectLater(interaction.whenCancelled, completes);

    coordinator.updateViewFocused(false);

    await cancellation;
    expect(interaction.isCancelled, isTrue);
    expect(
      interaction.cancellationReason,
      ToolboxPickerCancellationReason.materializationLostFocus,
    );
    expect(coordinator.isCurrentMaterialization(interaction), isFalse);
  });
}

void _registerInactiveDuringProviderMaterializationIsAHardBoundary() {
  test('inactive during provider materialization is a hard boundary', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final interaction = coordinator.begin(purpose: 'key-files');
    expect(coordinator.markPickerReturned(interaction), isTrue);
    expect(await coordinator.waitUntilAdoptable(interaction), isTrue);
    expect(coordinator.beginProviderMaterialization(interaction), isTrue);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);

    expect(interaction.isCancelled, isTrue);
    expect(
      interaction.cancellationReason,
      ToolboxPickerCancellationReason.hardLifecycleBoundary,
    );
  });
}

void _registerAdoptionTimeoutRevokesTheInteraction() {
  test('adoption timeout revokes the interaction', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final interaction = coordinator.begin(purpose: 'save-file');
    coordinator.updateViewFocused(false);
    expect(coordinator.markPickerReturned(interaction), isTrue);

    expect(
      await coordinator.waitUntilAdoptable(
        interaction,
        timeout: const Duration(milliseconds: 1),
      ),
      isFalse,
    );
    expect(interaction.isCancelled, isTrue);
    expect(
      interaction.cancellationReason,
      ToolboxPickerCancellationReason.adoptionTimedOut,
    );
  });
}

void _registerResetAndDisposeRevokeCurrentCapabilities() {
  test('reset and dispose revoke current capabilities', () {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final resetInteraction = coordinator.begin(purpose: 'first');
    coordinator.reset();
    expect(
      resetInteraction.cancellationReason,
      ToolboxPickerCancellationReason.reset,
    );

    final disposedInteraction = coordinator.begin(purpose: 'second');
    coordinator.dispose();
    expect(
      disposedInteraction.cancellationReason,
      ToolboxPickerCancellationReason.disposed,
    );
    expect(coordinator.isDisposed, isTrue);
    expect(() => coordinator.begin(purpose: 'third'), throwsStateError);
  });
}

void _registerBeginRejectsAnInactiveOrUnfocusedHost() {
  test('begin rejects an inactive or unfocused host', () {
    final inactive = ToolboxPickerInteractionCoordinator();
    inactive.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
    expect(() => inactive.begin(purpose: 'file'), throwsStateError);

    final unfocused = ToolboxPickerInteractionCoordinator();
    unfocused.updateViewFocused(false);
    expect(() => unfocused.begin(purpose: 'file'), throwsStateError);
  });
}
