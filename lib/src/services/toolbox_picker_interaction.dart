import 'dart:async';

import 'secure_input/controlled_external_operation.dart';
import 'secure_input/controlled_external_operation_domain.dart';
import 'secure_input/secure_input_runtime.dart';
import 'toolbox_window_focus_recovery.dart';

/// Host states relevant to a platform picker interaction.
///
/// Mobile system pickers may move the host through `hidden` and `paused` while
/// their external activity owns the screen. Coordinators remain strict by
/// default; callers must explicitly allow that suspension for a pending picker.
/// `detached` is always a hard trust boundary. View focus may be lost while the
/// picker is visible, but must be restored before provider bytes are read.
enum ToolboxPickerHostLifecycle { resumed, inactive, hidden, paused, detached }

enum ToolboxPickerInteractionPhase {
  invokingPicker,
  awaitingHostAdoption,
  materializingProvider,
  completed,
  cancelled,
}

enum ToolboxPickerCancellationReason {
  replaced,
  externalBoundary,
  hardLifecycleBoundary,
  materializationLostFocus,
  reset,
  disposed,
  adoptionTimedOut,
  pickerTimedOut,
  callerCancelled,
}

/// Caller-visible state for an export whose platform/filesystem commit may be
/// irreversible independently of the current Flutter lifecycle.
enum ToolboxPickerSaveOutcome {
  /// No complete output is known to have crossed a commit boundary.
  cancelledBeforeCommit,

  /// A provider/download accepted the output or a transactional local rename
  /// completed and was verified.
  committed,

  /// Complete bytes may already be visible, but this process cannot prove the
  /// final destination state. Callers must not present retry as known-safe.
  indeterminate,
}

final class ToolboxPickerSaveResult {
  const ToolboxPickerSaveResult({
    required this.outcome,
    required this.displayedName,
    required this.platformCopyIrrevocable,
  });

  final ToolboxPickerSaveOutcome outcome;

  /// A provider-safe basename only. Full paths remain operation-local.
  final String? displayedName;

  /// Whether complete bytes crossed a mobile/Web provider boundary and can no
  /// longer be revoked by this process.
  final bool platformCopyIrrevocable;
}

/// Result of adopting a destination from a path-only save picker.
///
/// No output bytes cross a provider or filesystem commit boundary while this
/// result is produced. A caller that receives [selected] must still use a
/// transactional writer and classify that writer's commit separately.
enum ToolboxPickerSavePathOutcome {
  selected,
  fallbackRequired,
  cancelledBeforeCommit,
}

final class ToolboxPickerSavePathResult {
  const ToolboxPickerSavePathResult({
    required this.outcome,
    this.path,
    this.automatic = false,
  }) : assert(
         (outcome == ToolboxPickerSavePathOutcome.selected) == (path != null),
       );

  final ToolboxPickerSavePathOutcome outcome;
  final bool automatic;

  /// Full destination path kept operation-local for the transactional writer.
  /// Callers must expose only a validated basename to UI, telemetry, or logs.
  final String? path;
}

/// Page-scoped admission gate shared by picker coordinators that observe the
/// same lifecycle and view-focus stream. A returned focus event has no picker
/// identity, therefore only one such operation may own the host at a time.
final class ToolboxPickerInteractionGate {
  bool _active = false;

  bool get hasActiveOperation => _active;

  bool tryAcquire() {
    if (_active) {
      return false;
    }
    _active = true;
    return true;
  }

  void release() {
    _active = false;
  }
}

/// One non-reusable capability for a single picker purpose.
final class ToolboxPickerInteraction {
  ToolboxPickerInteraction._({
    required this.generation,
    required this.purpose,
    required this._externalOperationLease,
    required this._gate,
  });

  final int generation;
  final String purpose;
  final ToolboxExternalOperationLease _externalOperationLease;
  final ToolboxPickerInteractionGate? _gate;

  ToolboxPickerInteractionPhase _phase =
      ToolboxPickerInteractionPhase.invokingPicker;
  ToolboxPickerCancellationReason? _cancellationReason;
  bool _hostLeft = false;
  bool _hostReturned = false;
  final Completer<void> _cancelled = Completer<void>();
  Completer<void> _adoptable = Completer<void>();
  final Completer<void> _terminated = Completer<void>();

  ToolboxPickerInteractionPhase get phase => _phase;
  ToolboxPickerCancellationReason? get cancellationReason =>
      _cancellationReason;
  bool get isCancelled => _phase == ToolboxPickerInteractionPhase.cancelled;
  bool get wasAbandoned => switch (_cancellationReason) {
    ToolboxPickerCancellationReason.replaced ||
    ToolboxPickerCancellationReason.externalBoundary ||
    ToolboxPickerCancellationReason.adoptionTimedOut ||
    ToolboxPickerCancellationReason.pickerTimedOut ||
    ToolboxPickerCancellationReason.callerCancelled => true,
    ToolboxPickerCancellationReason.hardLifecycleBoundary ||
    ToolboxPickerCancellationReason.materializationLostFocus ||
    ToolboxPickerCancellationReason.reset ||
    ToolboxPickerCancellationReason.disposed ||
    null => false,
  };
  Future<void> get whenCancelled => _cancelled.future;
  Future<void> get whenTerminated => _terminated.future;
}

bool isControlledPickerSoftBoundary(ToolboxPickerInteraction? interaction) {
  return interaction != null &&
      (interaction.phase == ToolboxPickerInteractionPhase.invokingPicker ||
          interaction.phase ==
              ToolboxPickerInteractionPhase.awaitingHostAdoption);
}

/// Preserves page state while an OS picker temporarily owns lifecycle/focus.
///
/// A picker timeout or abandoned interaction still clears the page if the host
/// remains outside its active trust boundary. Hard lifecycle transitions are
/// handled synchronously by each page and are deliberately ignored here.
final class ToolboxPickerSoftBoundaryGuard {
  final Set<ToolboxPickerInteraction> _watched = <ToolboxPickerInteraction>{};
  bool _disposed = false;

  bool hasControlledBoundary(
    Iterable<ToolboxPickerInteractionCoordinator> coordinators, {
    bool Function(ToolboxPickerInteraction interaction)? accept,
  }) {
    return coordinators.any((coordinator) {
      final interaction = coordinator.active;
      return isControlledPickerSoftBoundary(interaction) &&
          (accept == null || accept(interaction!));
    });
  }

  void preserveActiveBoundaries({
    required Iterable<ToolboxPickerInteractionCoordinator> coordinators,
    required bool Function() shouldClear,
    required void Function() onAbandoned,
    bool Function(ToolboxPickerInteraction interaction)? accept,
  }) {
    if (_disposed) {
      return;
    }
    for (final coordinator in coordinators) {
      final interaction = coordinator.active;
      if (!isControlledPickerSoftBoundary(interaction) ||
          (accept != null && !accept(interaction!)) ||
          !_watched.add(interaction!)) {
        continue;
      }
      unawaited(
        interaction.whenTerminated.then((_) {
          _watched.remove(interaction);
          if (_disposed || !interaction.wasAbandoned || !shouldClear()) {
            return;
          }
          onAbandoned();
        }),
      );
    }
  }

  void dispose() {
    _disposed = true;
    _watched.clear();
  }
}

/// Serializes picker identities without treating a returned value as a fresh
/// sensitive-operation epoch.
///
/// The coordinator does not claim that a picker or provider is trustworthy.
/// It only proves that a result belongs to the still-current user interaction
/// and that provider materialization starts while the host is resumed and
/// focused. Callers must still validate all metadata, lengths, bytes, paths,
/// symlinks, and commit outcomes independently.
final class ToolboxPickerInteractionCoordinator {
  ToolboxPickerInteractionCoordinator({
    this.allowHostSuspensionWhilePickerOwnsUi = false,
    this.allowsNativeHostBlur = true,
    this.gate,
    this.focusRecovery,
    this.onFocusRecovered,
    ToolboxExternalOperationDomain? operationDomain,
    String scope = 'picker',
  }) : _operationDomain =
           operationDomain ??
           ToolboxExternalOperationDomain(
             scope: scope,
             allowsConcurrentOperations: false,
           ),
       _ownsOperationDomain = operationDomain == null;

  final bool allowHostSuspensionWhilePickerOwnsUi;
  final bool allowsNativeHostBlur;
  final ToolboxPickerInteractionGate? gate;
  final ToolboxWindowFocusRecovery? focusRecovery;
  final void Function()? onFocusRecovered;
  final ToolboxExternalOperationDomain _operationDomain;
  final bool _ownsOperationDomain;
  ToolboxPickerHostLifecycle _lifecycle = ToolboxPickerHostLifecycle.resumed;
  bool _viewFocused = true;
  bool _disposed = false;
  int _hostLossRevision = 0;
  int _generation = 0;
  ToolboxPickerInteraction? _active;

  ToolboxPickerInteraction? get active => _active;
  ToolboxExternalOperationDomain get operationDomain => _operationDomain;
  bool get isDisposed => _disposed;
  bool get hostReady =>
      !_disposed &&
      _lifecycle == ToolboxPickerHostLifecycle.resumed &&
      _viewFocused;

  bool preservesPendingPickerAcross(ToolboxPickerHostLifecycle lifecycle) {
    final active = _active;
    if (active == null ||
        active._hostReturned ||
        !isControlledPickerSoftBoundary(active)) {
      return false;
    }
    return switch (lifecycle) {
      ToolboxPickerHostLifecycle.inactive => true,
      ToolboxPickerHostLifecycle.hidden ||
      ToolboxPickerHostLifecycle.paused => allowHostSuspensionWhilePickerOwnsUi,
      ToolboxPickerHostLifecycle.resumed ||
      ToolboxPickerHostLifecycle.detached => false,
    };
  }

  /// A queued user action may open its picker only in the original session.
  bool Function() capturePendingAdmission() {
    final boundary =
        ControlledExternalOperationRegistry.pickerRevocationGeneration;
    final generation = _generation;
    final focusRevision = _hostLossRevision;
    return () =>
        hostReady &&
        !SecureInputRuntime.blocked &&
        generation == _generation &&
        focusRevision == _hostLossRevision &&
        boundary ==
            ControlledExternalOperationRegistry.pickerRevocationGeneration;
  }

  ToolboxPickerInteraction begin({required String purpose}) {
    if (_disposed) {
      throw StateError('Picker interaction coordinator is disposed.');
    }
    if (SecureInputRuntime.blocked) {
      throw StateError(
        'Picker interaction requires an active security session.',
      );
    }
    if (!hostReady) {
      throw StateError('Picker interaction requires a resumed, focused host.');
    }
    if (purpose.isEmpty || purpose.length > 64) {
      throw ArgumentError.value(purpose, 'purpose');
    }
    _cancelActive(ToolboxPickerCancellationReason.replaced);
    if (gate != null && !gate!.tryAcquire()) {
      throw StateError('Another picker interaction owns this host.');
    }
    final lease = _operationDomain.tryAcquire(
      purpose: purpose,
      canDeferNativeHostBlur: () =>
          allowsNativeHostBlur &&
          _active?._hostReturned == false &&
          isControlledPickerSoftBoundary(_active),
      onPickerRevoked: () =>
          _cancelActive(ToolboxPickerCancellationReason.externalBoundary),
    );
    if (lease == null) {
      gate?.release();
      throw StateError('Another external interaction owns this host.');
    }
    _generation += 1;
    final interaction = ToolboxPickerInteraction._(
      generation: _generation,
      purpose: purpose,
      externalOperationLease: lease,
      gate: gate,
    );
    _active = interaction;
    return interaction;
  }

  void updateLifecycle(ToolboxPickerHostLifecycle lifecycle) {
    if (_disposed || _lifecycle == lifecycle) {
      return;
    }
    _lifecycle = lifecycle;
    if (lifecycle != ToolboxPickerHostLifecycle.resumed) _hostLossRevision++;
    final active = _active;
    if (active == null) {
      return;
    }
    switch (lifecycle) {
      case ToolboxPickerHostLifecycle.detached:
        _cancel(active, ToolboxPickerCancellationReason.hardLifecycleBoundary);
        return;
      case ToolboxPickerHostLifecycle.hidden:
      case ToolboxPickerHostLifecycle.paused:
        if (preservesPendingPickerAcross(lifecycle)) {
          _recordHostTransition(active);
          return;
        }
        _cancel(active, ToolboxPickerCancellationReason.hardLifecycleBoundary);
        return;
      case ToolboxPickerHostLifecycle.inactive:
        if (!preservesPendingPickerAcross(lifecycle)) {
          _cancel(
            active,
            ToolboxPickerCancellationReason.hardLifecycleBoundary,
          );
        } else {
          _recordHostTransition(active);
        }
        return;
      case ToolboxPickerHostLifecycle.resumed:
        _recordHostTransition(active);
        return;
    }
  }

  void updateViewFocused(bool focused) {
    if (_disposed || _viewFocused == focused) {
      return;
    }
    _viewFocused = focused;
    if (!focused) _hostLossRevision++;
    final active = _active;
    if (active == null) {
      return;
    }
    if (!focused &&
        (active._hostReturned ||
            active._phase ==
                ToolboxPickerInteractionPhase.materializingProvider)) {
      _cancel(active, ToolboxPickerCancellationReason.materializationLostFocus);
      return;
    }
    _recordHostTransition(active);
  }

  /// Marks the platform picker Future as settled without adopting its result.
  bool markPickerReturned(ToolboxPickerInteraction interaction) {
    if (!_isCurrentInPhase(
      interaction,
      ToolboxPickerInteractionPhase.invokingPicker,
    )) {
      return false;
    }
    interaction._phase = ToolboxPickerInteractionPhase.awaitingHostAdoption;
    _completeAdoptableIfReady(interaction);
    return true;
  }

  Future<bool> waitUntilAdoptable(
    ToolboxPickerInteraction interaction, {
    Duration timeout = const Duration(seconds: 10),
  }) async {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    if (!_isCurrentInPhase(
      interaction,
      ToolboxPickerInteractionPhase.awaitingHostAdoption,
    )) {
      return false;
    }
    try {
      return await _waitForHost(interaction).timeout(timeout);
    } on TimeoutException {
      _cancel(interaction, ToolboxPickerCancellationReason.adoptionTimedOut);
      return false;
    }
  }

  Future<bool> _waitForHost(ToolboxPickerInteraction interaction) async {
    while (_isCurrentInPhase(
      interaction,
      ToolboxPickerInteractionPhase.awaitingHostAdoption,
    )) {
      _completeAdoptableIfReady(interaction);
      if (!hostReady) unawaited(_recoverReturnedPickerHost(interaction));
      await interaction._adoptable.future;
      if (hostReady) {
        return _isCurrentInPhase(
          interaction,
          ToolboxPickerInteractionPhase.awaitingHostAdoption,
        );
      }
    }
    return false;
  }

  Future<void> _recoverReturnedPickerHost(
    ToolboxPickerInteraction interaction,
  ) async {
    final recovery = focusRecovery;
    if (recovery == null) {
      return;
    }
    // Focus notifications queued behind the platform result get first chance
    // to restore the host without a native round trip.
    await Future<void>.delayed(Duration.zero);
    if (hostReady ||
        !_isCurrentInPhase(
          interaction,
          ToolboxPickerInteractionPhase.awaitingHostAdoption,
        )) {
      return;
    }
    final revision = _hostLossRevision;
    var confirmed = false;
    try {
      confirmed = await recovery.restoreAndConfirmForeground().timeout(
        const Duration(seconds: 2),
        onTimeout: () => false,
      );
    } on Object {
      confirmed = false;
    }
    if (!confirmed ||
        hostReady ||
        revision != _hostLossRevision ||
        !_isCurrentInPhase(
          interaction,
          ToolboxPickerInteractionPhase.awaitingHostAdoption,
        )) {
      return;
    }
    _lifecycle = ToolboxPickerHostLifecycle.resumed;
    _viewFocused = true;
    onFocusRecovered?.call();
    _recordHostTransition(interaction);
  }

  /// Consumes the returned picker result into a provider-read capability.
  ///
  /// This transition is intentionally separate from [markPickerReturned] so a
  /// result delivered while the app is inactive or unfocused cannot be read
  /// until the exact same interaction is resumed and focused again.
  bool beginProviderMaterialization(ToolboxPickerInteraction interaction) {
    if (!_isCurrentInPhase(
      interaction,
      ToolboxPickerInteractionPhase.awaitingHostAdoption,
    )) {
      return false;
    }
    if (!hostReady) {
      _cancel(
        interaction,
        ToolboxPickerCancellationReason.materializationLostFocus,
      );
      return false;
    }
    interaction._phase = ToolboxPickerInteractionPhase.materializingProvider;
    return true;
  }

  bool isCurrentMaterialization(ToolboxPickerInteraction interaction) {
    return hostReady &&
        _isCurrentInPhase(
          interaction,
          ToolboxPickerInteractionPhase.materializingProvider,
        );
  }

  bool complete(ToolboxPickerInteraction interaction) {
    if (!isCurrentMaterialization(interaction)) {
      return false;
    }
    interaction._phase = ToolboxPickerInteractionPhase.completed;
    _active = null;
    interaction._gate?.release();
    interaction._externalOperationLease.release();
    if (!interaction._terminated.isCompleted) {
      interaction._terminated.complete();
    }
    return true;
  }

  void cancel(
    ToolboxPickerInteraction interaction, {
    ToolboxPickerCancellationReason reason =
        ToolboxPickerCancellationReason.callerCancelled,
  }) {
    _cancel(interaction, reason);
  }

  void reset() {
    if (_disposed) {
      return;
    }
    _cancelActive(ToolboxPickerCancellationReason.reset);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _cancelActive(ToolboxPickerCancellationReason.disposed);
    if (_ownsOperationDomain) {
      _operationDomain.dispose();
    }
  }

  bool _isCurrentInPhase(
    ToolboxPickerInteraction interaction,
    ToolboxPickerInteractionPhase phase,
  ) {
    return !_disposed &&
        identical(_active, interaction) &&
        interaction._externalOperationLease.isCurrent &&
        interaction._phase == phase;
  }

  void _recordHostTransition(ToolboxPickerInteraction interaction) {
    if (!hostReady) {
      if (!interaction._hostLeft && interaction._adoptable.isCompleted) {
        interaction._adoptable = Completer<void>();
      }
      interaction._hostLeft = true;
      return;
    }
    interaction._hostReturned = interaction._hostLeft;
    _completeAdoptableIfReady(interaction);
  }

  void _completeAdoptableIfReady(ToolboxPickerInteraction interaction) {
    if (hostReady &&
        _isCurrentInPhase(
          interaction,
          ToolboxPickerInteractionPhase.awaitingHostAdoption,
        ) &&
        !interaction._adoptable.isCompleted) {
      interaction._adoptable.complete();
    }
  }

  void _cancelActive(ToolboxPickerCancellationReason reason) {
    final active = _active;
    if (active != null) {
      _cancel(active, reason);
    }
  }

  void _cancel(
    ToolboxPickerInteraction interaction,
    ToolboxPickerCancellationReason reason,
  ) {
    if (!identical(_active, interaction) ||
        interaction._phase == ToolboxPickerInteractionPhase.completed ||
        interaction._phase == ToolboxPickerInteractionPhase.cancelled) {
      return;
    }
    interaction._phase = ToolboxPickerInteractionPhase.cancelled;
    interaction._cancellationReason = reason;
    _active = null;
    interaction._gate?.release();
    interaction._externalOperationLease.release();
    if (!interaction._cancelled.isCompleted) {
      interaction._cancelled.complete();
    }
    if (!interaction._adoptable.isCompleted) {
      interaction._adoptable.complete();
    }
    if (!interaction._terminated.isCompleted) {
      interaction._terminated.complete();
    }
  }
}
