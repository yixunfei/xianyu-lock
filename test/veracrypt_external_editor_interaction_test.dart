@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_external_editor_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation_domain.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(ControlledExternalOperationRegistry.resetForTesting);
  _registerEditorDepartureAndReturnTests();
  _registerEditorCancellationTests();
  _registerSharedDomainTests();
}

void _registerSharedDomainTests() {
  test('shared page domain serializes editor and location operations', () {
    final domain = ToolboxExternalOperationDomain(
      scope: 'veracrypt-workspace-test',
      allowsConcurrentOperations: false,
    );
    final editor = VeraCryptExternalEditorInteractionCoordinator(
      operationDomain: domain,
      purpose: 'editor',
    );
    final location = VeraCryptExternalEditorInteractionCoordinator(
      operationDomain: domain,
      purpose: 'location',
    );
    final editorInteraction = editor.tryBegin()!;
    final locationInteraction = location.tryBegin();

    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
    expect(locationInteraction, isNull);
    expect(
      editor.markOpenResult(editorInteraction, opened: false),
      VeraCryptExternalEditorBoundaryDisposition.ordinary,
    );
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    final retry = location.tryBegin();
    expect(retry, isNotNull);
    location.markOpenResult(retry!, opened: false);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    editor.dispose();
    location.dispose();
    domain.dispose();
  });

  test('stale release cannot revoke a replacement external operation', () {
    final domain = ToolboxExternalOperationDomain(
      scope: 'veracrypt-replacement-test',
    );
    final coordinator = VeraCryptExternalEditorInteractionCoordinator(
      operationDomain: domain,
    );
    final first = coordinator.tryBegin()!;
    coordinator.reset(
      reason: VeraCryptExternalEditorCancellationReason.replaced,
    );
    final second = coordinator.tryBegin()!;

    expect(coordinator.cancel(first), isFalse);
    expect(coordinator.isCurrent(second), isTrue);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

    coordinator.cancel(second);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    coordinator.dispose();
    domain.dispose();
  });
}

void _registerEditorDepartureAndReturnTests() {
  test(
    'ordinary focus and lifecycle events are not treated as editor return',
    () {
      final coordinator = VeraCryptExternalEditorInteractionCoordinator();

      expect(
        coordinator.handleLifecycleInactive(),
        VeraCryptExternalEditorBoundaryDisposition.ordinary,
      );
      expect(
        coordinator.handleViewFocused(false),
        VeraCryptExternalEditorBoundaryDisposition.ordinary,
      );
    },
  );

  test('one editor departure and return completes the same interaction', () {
    final coordinator = VeraCryptExternalEditorInteractionCoordinator();
    final interaction = coordinator.tryBegin()!;

    expect(
      coordinator.markOpenResult(interaction, opened: true),
      VeraCryptExternalEditorBoundaryDisposition.ordinary,
    );
    expect(
      coordinator.handleViewFocused(false),
      VeraCryptExternalEditorBoundaryDisposition.controlledDeparture,
    );
    expect(
      coordinator.handleViewFocused(true),
      VeraCryptExternalEditorBoundaryDisposition.controlledReturn,
    );
    expect(
      interaction.phase,
      VeraCryptExternalEditorInteractionPhase.completed,
    );
    expect(coordinator.hasActiveInteraction, isFalse);
  });

  test('late successful platform result adopts an already observed return', () {
    final coordinator = VeraCryptExternalEditorInteractionCoordinator();
    final interaction = coordinator.tryBegin()!;

    expect(
      coordinator.handleViewFocused(false),
      VeraCryptExternalEditorBoundaryDisposition.controlledDeparture,
    );
    expect(
      coordinator.handleViewFocused(true),
      VeraCryptExternalEditorBoundaryDisposition.ordinary,
    );
    expect(
      coordinator.markOpenResult(interaction, opened: true),
      VeraCryptExternalEditorBoundaryDisposition.controlledReturn,
    );
    expect(
      interaction.phase,
      VeraCryptExternalEditorInteractionPhase.completed,
    );
  });
}

void _registerEditorCancellationTests() {
  test('hard lifecycle boundary cancels and rejects a late editor result', () {
    final coordinator = VeraCryptExternalEditorInteractionCoordinator();
    final interaction = coordinator.tryBegin()!;

    coordinator.handleLifecycleInactive();
    coordinator.handleHardLifecycleBoundary();

    expect(
      interaction.phase,
      VeraCryptExternalEditorInteractionPhase.cancelled,
    );
    expect(
      interaction.cancellationReason,
      VeraCryptExternalEditorCancellationReason.hardLifecycleBoundary,
    );
    expect(
      coordinator.markOpenResult(interaction, opened: true),
      VeraCryptExternalEditorBoundaryDisposition.ordinary,
    );
    expect(coordinator.hasActiveInteraction, isFalse);
  });

  test('failed launch cancels its interaction', () {
    final coordinator = VeraCryptExternalEditorInteractionCoordinator();
    final interaction = coordinator.tryBegin()!;

    expect(
      coordinator.markOpenResult(interaction, opened: false),
      VeraCryptExternalEditorBoundaryDisposition.ordinary,
    );
    expect(
      interaction.cancellationReason,
      VeraCryptExternalEditorCancellationReason.launchFailed,
    );
    expect(coordinator.hasActiveInteraction, isFalse);
  });

  test(
    'missing focus transfer expires without authorizing later focus loss',
    () {
      final coordinator = VeraCryptExternalEditorInteractionCoordinator();
      final interaction = coordinator.tryBegin()!;
      coordinator.markOpenResult(interaction, opened: true);

      expect(coordinator.expireFocusTransfer(interaction), isTrue);
      expect(
        interaction.cancellationReason,
        VeraCryptExternalEditorCancellationReason.focusTransferTimedOut,
      );
      expect(
        coordinator.handleViewFocused(false),
        VeraCryptExternalEditorBoundaryDisposition.ordinary,
      );
    },
  );

  test('stale platform result cannot complete a replacement interaction', () {
    final coordinator = VeraCryptExternalEditorInteractionCoordinator();
    final first = coordinator.tryBegin()!;
    coordinator.reset(
      reason: VeraCryptExternalEditorCancellationReason.replaced,
    );
    final second = coordinator.tryBegin()!;

    expect(
      coordinator.markOpenResult(first, opened: true),
      VeraCryptExternalEditorBoundaryDisposition.ordinary,
    );
    expect(coordinator.isCurrent(second), isTrue);
    expect(second.phase, VeraCryptExternalEditorInteractionPhase.launching);
  });
}
