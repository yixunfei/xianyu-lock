import '../../../services/secure_input/controlled_external_operation_domain.dart';

enum VeraCryptExternalEditorInteractionPhase {
  launching,
  awaitingReturn,
  completed,
  cancelled,
}

enum VeraCryptExternalEditorBoundaryDisposition {
  ordinary,
  controlledDeparture,
  controlledReturn,
}

enum VeraCryptExternalEditorCancellationReason {
  hardLifecycleBoundary,
  launchFailed,
  focusTransferTimedOut,
  callerCancelled,
  replaced,
  disposed,
}

final class VeraCryptExternalEditorInteraction {
  VeraCryptExternalEditorInteraction._(
    this.generation,
    this._externalOperationLease,
  );

  final int generation;
  final ToolboxExternalOperationLease _externalOperationLease;
  VeraCryptExternalEditorInteractionPhase phase =
      VeraCryptExternalEditorInteractionPhase.launching;
  VeraCryptExternalEditorCancellationReason? cancellationReason;

  bool _platformOpened = false;
  bool _departed = false;
  bool _returned = false;
}

/// Tracks one exact hand-off to an external editor.
///
/// Only `inactive` and view-focus loss can belong to the hand-off. A hard
/// lifecycle boundary is never trusted, even while an editor interaction is
/// active. The interaction is single-use so a stale platform result cannot
/// authorize a later focus transition.
final class VeraCryptExternalEditorInteractionCoordinator {
  VeraCryptExternalEditorInteractionCoordinator({
    ToolboxExternalOperationDomain? operationDomain,
    this.purpose = 'external-editor',
  }) : _operationDomain =
           operationDomain ??
           ToolboxExternalOperationDomain(scope: 'veracrypt-external');

  final ToolboxExternalOperationDomain _operationDomain;
  final String purpose;
  VeraCryptExternalEditorInteraction? _activeInteraction;
  var _generation = 0;
  var _hostResumed = true;
  var _viewFocused = true;
  var _disposed = false;

  bool get hostReady => !_disposed && _hostResumed && _viewFocused;

  bool get hasActiveInteraction => _activeInteraction != null;

  VeraCryptExternalEditorInteraction? tryBegin() {
    if (!hostReady || _activeInteraction != null) {
      return null;
    }
    final lease = _operationDomain.tryAcquire(purpose: purpose);
    if (lease == null) {
      return null;
    }
    final interaction = VeraCryptExternalEditorInteraction._(
      ++_generation,
      lease,
    );
    _activeInteraction = interaction;
    return interaction;
  }

  bool isCurrent(VeraCryptExternalEditorInteraction interaction) =>
      !_disposed &&
      identical(_activeInteraction, interaction) &&
      interaction._externalOperationLease.isCurrent;

  VeraCryptExternalEditorBoundaryDisposition handleLifecycleInactive() {
    _hostResumed = false;
    return _recordDeparture();
  }

  VeraCryptExternalEditorBoundaryDisposition handleLifecycleResumed() {
    _hostResumed = true;
    return _recordReturn();
  }

  void handleHardLifecycleBoundary() {
    _hostResumed = false;
    final interaction = _activeInteraction;
    if (interaction != null) {
      cancel(
        interaction,
        reason: VeraCryptExternalEditorCancellationReason.hardLifecycleBoundary,
      );
    }
  }

  VeraCryptExternalEditorBoundaryDisposition handleViewFocused(bool focused) {
    _viewFocused = focused;
    return focused ? _recordReturn() : _recordDeparture();
  }

  VeraCryptExternalEditorBoundaryDisposition markOpenResult(
    VeraCryptExternalEditorInteraction interaction, {
    required bool opened,
  }) {
    if (!isCurrent(interaction)) {
      return VeraCryptExternalEditorBoundaryDisposition.ordinary;
    }
    if (!opened) {
      cancel(
        interaction,
        reason: VeraCryptExternalEditorCancellationReason.launchFailed,
      );
      return VeraCryptExternalEditorBoundaryDisposition.ordinary;
    }
    interaction._platformOpened = true;
    interaction.phase = VeraCryptExternalEditorInteractionPhase.awaitingReturn;
    if (interaction._departed && interaction._returned) {
      _complete(interaction);
      return VeraCryptExternalEditorBoundaryDisposition.controlledReturn;
    }
    return VeraCryptExternalEditorBoundaryDisposition.ordinary;
  }

  /// Cancels a launch that never caused the host to lose focus.
  ///
  /// Once a departure has occurred, the interaction may legitimately remain
  /// outside the app for an arbitrary editing duration and must not time out.
  bool expireFocusTransfer(VeraCryptExternalEditorInteraction interaction) {
    if (!isCurrent(interaction) || interaction._departed) {
      return false;
    }
    cancel(
      interaction,
      reason: VeraCryptExternalEditorCancellationReason.focusTransferTimedOut,
    );
    return true;
  }

  bool cancel(
    VeraCryptExternalEditorInteraction interaction, {
    VeraCryptExternalEditorCancellationReason reason =
        VeraCryptExternalEditorCancellationReason.callerCancelled,
  }) {
    if (!isCurrent(interaction)) {
      return false;
    }
    _activeInteraction = null;
    interaction.phase = VeraCryptExternalEditorInteractionPhase.cancelled;
    interaction.cancellationReason = reason;
    interaction._externalOperationLease.release();
    return true;
  }

  void reset({
    VeraCryptExternalEditorCancellationReason reason =
        VeraCryptExternalEditorCancellationReason.callerCancelled,
  }) {
    final interaction = _activeInteraction;
    if (interaction != null) {
      cancel(interaction, reason: reason);
    }
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    reset(reason: VeraCryptExternalEditorCancellationReason.disposed);
    _disposed = true;
  }

  VeraCryptExternalEditorBoundaryDisposition _recordDeparture() {
    final interaction = _activeInteraction;
    if (interaction == null) {
      return VeraCryptExternalEditorBoundaryDisposition.ordinary;
    }
    interaction._departed = true;
    interaction.phase = VeraCryptExternalEditorInteractionPhase.awaitingReturn;
    return VeraCryptExternalEditorBoundaryDisposition.controlledDeparture;
  }

  VeraCryptExternalEditorBoundaryDisposition _recordReturn() {
    final interaction = _activeInteraction;
    if (interaction == null || !interaction._departed) {
      return VeraCryptExternalEditorBoundaryDisposition.ordinary;
    }
    interaction._returned = true;
    if (!interaction._platformOpened) {
      return VeraCryptExternalEditorBoundaryDisposition.ordinary;
    }
    _complete(interaction);
    return VeraCryptExternalEditorBoundaryDisposition.controlledReturn;
  }

  void _complete(VeraCryptExternalEditorInteraction interaction) {
    if (!isCurrent(interaction)) {
      return;
    }
    _activeInteraction = null;
    interaction.phase = VeraCryptExternalEditorInteractionPhase.completed;
    interaction._externalOperationLease.release();
  }
}
