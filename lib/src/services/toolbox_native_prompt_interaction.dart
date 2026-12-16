import 'dart:async';

import 'secure_input/controlled_external_operation_domain.dart';

/// Host states that affect whether a platform-native prompt result may be
/// adopted by Flutter.
///
/// A native dialog may legitimately make the Flutter host [inactive] and
/// unfocused. Hidden, paused, and detached states remain hard trust
/// boundaries even while an application-owned dialog is visible.
enum ToolboxNativePromptHostLifecycle {
  resumed,
  inactive,
  hidden,
  paused,
  detached,
}

enum ToolboxNativePromptInteractionPhase {
  invokingPrompt,
  awaitingHostAdoption,
  completed,
  cancelled,
}

enum ToolboxNativePromptCancellationReason {
  hardLifecycleBoundary,
  adoptionTimedOut,
  promptFailed,
  callerCancelled,
  disposed,
}

/// One non-reusable capability for a single application-owned native prompt.
final class ToolboxNativePromptInteraction {
  ToolboxNativePromptInteraction._({
    required this.generation,
    required this.purpose,
    required this._externalOperationLease,
  });

  final int generation;
  final String purpose;
  final ToolboxExternalOperationLease _externalOperationLease;

  ToolboxNativePromptInteractionPhase _phase =
      ToolboxNativePromptInteractionPhase.invokingPrompt;
  ToolboxNativePromptCancellationReason? _cancellationReason;
  final Completer<void> _adoptable = Completer<void>();
  final Completer<void> _terminated = Completer<void>();

  ToolboxNativePromptInteractionPhase get phase => _phase;
  ToolboxNativePromptCancellationReason? get cancellationReason =>
      _cancellationReason;
  Future<void> get whenTerminated => _terminated.future;
}

bool isControlledNativePromptSoftBoundary(
  ToolboxNativePromptInteraction? interaction,
) {
  return interaction != null &&
      (interaction.phase ==
              ToolboxNativePromptInteractionPhase.invokingPrompt ||
          interaction.phase ==
              ToolboxNativePromptInteractionPhase.awaitingHostAdoption);
}

/// Preserves a page across an application-owned native dialog while ensuring
/// abandoned or failed interactions still clear sensitive UI.
final class ToolboxNativePromptSoftBoundaryGuard {
  final Set<ToolboxNativePromptInteraction> _watched =
      <ToolboxNativePromptInteraction>{};
  bool _disposed = false;

  bool hasControlledBoundary(
    ToolboxNativePromptInteractionCoordinator coordinator,
  ) => isControlledNativePromptSoftBoundary(coordinator.active);

  void preserveActiveBoundary({
    required ToolboxNativePromptInteractionCoordinator coordinator,
    required bool Function() shouldClear,
    required void Function() onAbandoned,
  }) {
    if (_disposed) {
      return;
    }
    final interaction = coordinator.active;
    if (!isControlledNativePromptSoftBoundary(interaction) ||
        !_watched.add(interaction!)) {
      return;
    }
    unawaited(
      interaction.whenTerminated.then((_) {
        _watched.remove(interaction);
        if (_disposed ||
            interaction.phase !=
                ToolboxNativePromptInteractionPhase.cancelled ||
            !_isAbandonedReason(interaction.cancellationReason) ||
            !shouldClear()) {
          return;
        }
        onAbandoned();
      }),
    );
  }

  void dispose() {
    _disposed = true;
    _watched.clear();
  }

  bool _isAbandonedReason(ToolboxNativePromptCancellationReason? reason) =>
      switch (reason) {
        ToolboxNativePromptCancellationReason.adoptionTimedOut ||
        ToolboxNativePromptCancellationReason.promptFailed ||
        ToolboxNativePromptCancellationReason.callerCancelled ||
        null => true,
        ToolboxNativePromptCancellationReason.hardLifecycleBoundary ||
        ToolboxNativePromptCancellationReason.disposed => false,
      };
}

/// Serializes native prompt identities and delays result adoption until the
/// exact Flutter host is resumed and focused again.
final class ToolboxNativePromptInteractionCoordinator {
  ToolboxNativePromptInteractionCoordinator({
    ToolboxExternalOperationDomain? operationDomain,
    String scope = 'native-prompt',
  }) : _operationDomain =
           operationDomain ??
           ToolboxExternalOperationDomain(
             scope: scope,
             allowsConcurrentOperations: false,
           ),
       _ownsOperationDomain = operationDomain == null;

  final ToolboxExternalOperationDomain _operationDomain;
  final bool _ownsOperationDomain;
  ToolboxNativePromptHostLifecycle _lifecycle =
      ToolboxNativePromptHostLifecycle.resumed;
  bool _viewFocused = true;
  bool _disposed = false;
  int _generation = 0;
  ToolboxNativePromptInteraction? _active;
  Completer<void> _hostStateChanged = Completer<void>();

  ToolboxNativePromptInteraction? get active => _active;
  ToolboxExternalOperationDomain get operationDomain => _operationDomain;
  bool get isDisposed => _disposed;
  bool get hostReady =>
      !_disposed &&
      _lifecycle == ToolboxNativePromptHostLifecycle.resumed &&
      _viewFocused;

  /// Returns null when another prompt owns the coordinator or the host is not
  /// currently eligible to present a new native dialog.
  ToolboxNativePromptInteraction? tryBegin({required String purpose}) {
    if (_disposed) {
      throw StateError('Native prompt coordinator is disposed.');
    }
    if (purpose.isEmpty || purpose.length > 128) {
      throw ArgumentError.value(purpose, 'purpose');
    }
    if (!hostReady || _active != null) {
      return null;
    }
    final lease = _operationDomain.tryAcquire(purpose: purpose);
    if (lease == null) {
      return null;
    }
    _generation += 1;
    final interaction = ToolboxNativePromptInteraction._(
      generation: _generation,
      purpose: purpose,
      externalOperationLease: lease,
    );
    _active = interaction;
    return interaction;
  }

  void updateLifecycle(ToolboxNativePromptHostLifecycle lifecycle) {
    if (_disposed || _lifecycle == lifecycle) {
      return;
    }
    _lifecycle = lifecycle;
    _signalHostStateChanged();
    final active = _active;
    if (active == null) {
      return;
    }
    switch (lifecycle) {
      case ToolboxNativePromptHostLifecycle.hidden:
      case ToolboxNativePromptHostLifecycle.paused:
      case ToolboxNativePromptHostLifecycle.detached:
        _cancel(
          active,
          ToolboxNativePromptCancellationReason.hardLifecycleBoundary,
        );
      case ToolboxNativePromptHostLifecycle.inactive:
        return;
      case ToolboxNativePromptHostLifecycle.resumed:
        _completeAdoptableIfReady(active);
    }
  }

  void updateViewFocused(bool focused) {
    if (_disposed || _viewFocused == focused) {
      return;
    }
    _viewFocused = focused;
    _signalHostStateChanged();
    final active = _active;
    if (active != null) {
      _completeAdoptableIfReady(active);
    }
  }

  bool markPromptReturned(ToolboxNativePromptInteraction interaction) {
    if (!_isCurrentInPhase(
      interaction,
      ToolboxNativePromptInteractionPhase.invokingPrompt,
    )) {
      return false;
    }
    interaction._phase =
        ToolboxNativePromptInteractionPhase.awaitingHostAdoption;
    _completeAdoptableIfReady(interaction);
    return true;
  }

  Future<bool> waitUntilAdoptable(
    ToolboxNativePromptInteraction interaction, {
    Duration timeout = const Duration(seconds: 10),
    Duration stability = Duration.zero,
  }) async {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    if (stability < Duration.zero) {
      throw ArgumentError.value(stability, 'stability');
    }
    if (!_isCurrentInPhase(
      interaction,
      ToolboxNativePromptInteractionPhase.awaitingHostAdoption,
    )) {
      return false;
    }
    final elapsed = Stopwatch()..start();
    _completeAdoptableIfReady(interaction);
    try {
      await interaction._adoptable.future.timeout(timeout);
    } on TimeoutException {
      _cancelForAdoptionTimeout(interaction);
      return false;
    }
    if (stability == Duration.zero) {
      return hostReady && _isAwaitingAdoption(interaction);
    }
    return _waitForStableAdoption(
      interaction,
      timeout: timeout,
      stability: stability,
      elapsed: elapsed,
    );
  }

  bool complete(ToolboxNativePromptInteraction interaction) {
    if (!hostReady ||
        !_isCurrentInPhase(
          interaction,
          ToolboxNativePromptInteractionPhase.awaitingHostAdoption,
        )) {
      return false;
    }
    interaction._phase = ToolboxNativePromptInteractionPhase.completed;
    _active = null;
    interaction._externalOperationLease.release();
    _signalHostStateChanged();
    if (!interaction._terminated.isCompleted) {
      interaction._terminated.complete();
    }
    return true;
  }

  void cancel(
    ToolboxNativePromptInteraction interaction, {
    ToolboxNativePromptCancellationReason reason =
        ToolboxNativePromptCancellationReason.callerCancelled,
  }) {
    _cancel(interaction, reason);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    final active = _active;
    if (active != null) {
      _cancel(active, ToolboxNativePromptCancellationReason.disposed);
    }
    if (_ownsOperationDomain) {
      _operationDomain.dispose();
    }
  }

  bool _isCurrentInPhase(
    ToolboxNativePromptInteraction interaction,
    ToolboxNativePromptInteractionPhase phase,
  ) =>
      !_disposed &&
      identical(_active, interaction) &&
      interaction._phase == phase;

  void _completeAdoptableIfReady(ToolboxNativePromptInteraction interaction) {
    if (hostReady &&
        _isCurrentInPhase(
          interaction,
          ToolboxNativePromptInteractionPhase.awaitingHostAdoption,
        ) &&
        !interaction._adoptable.isCompleted) {
      interaction._adoptable.complete();
    }
  }

  Future<bool> _waitForStableAdoption(
    ToolboxNativePromptInteraction interaction, {
    required Duration timeout,
    required Duration stability,
    required Stopwatch elapsed,
  }) async {
    while (_isAwaitingAdoption(interaction)) {
      final remaining = timeout - elapsed.elapsed;
      if (remaining <= Duration.zero) {
        _cancelForAdoptionTimeout(interaction);
        return false;
      }
      final stateChanged = _hostStateChanged.future;
      if (!hostReady) {
        if (!await _waitForHostStateChange(stateChanged, remaining)) {
          _cancelForAdoptionTimeout(interaction);
          return false;
        }
        continue;
      }
      if (remaining < stability) {
        _cancelForAdoptionTimeout(interaction);
        return false;
      }
      if (!await _waitForHostStateChange(stateChanged, stability)) {
        return hostReady && _isAwaitingAdoption(interaction);
      }
    }
    return false;
  }

  Future<bool> _waitForHostStateChange(
    Future<void> stateChanged,
    Duration timeout,
  ) async {
    try {
      await stateChanged.timeout(timeout);
      return true;
    } on TimeoutException {
      return false;
    }
  }

  bool _isAwaitingAdoption(ToolboxNativePromptInteraction interaction) =>
      _isCurrentInPhase(
        interaction,
        ToolboxNativePromptInteractionPhase.awaitingHostAdoption,
      );

  void _cancelForAdoptionTimeout(ToolboxNativePromptInteraction interaction) {
    _cancel(
      interaction,
      ToolboxNativePromptCancellationReason.adoptionTimedOut,
    );
  }

  void _signalHostStateChanged() {
    final changed = _hostStateChanged;
    _hostStateChanged = Completer<void>();
    if (!changed.isCompleted) {
      changed.complete();
    }
  }

  void _cancel(
    ToolboxNativePromptInteraction interaction,
    ToolboxNativePromptCancellationReason reason,
  ) {
    if (!identical(_active, interaction) ||
        interaction._phase == ToolboxNativePromptInteractionPhase.completed ||
        interaction._phase == ToolboxNativePromptInteractionPhase.cancelled) {
      return;
    }
    interaction._phase = ToolboxNativePromptInteractionPhase.cancelled;
    interaction._cancellationReason = reason;
    _active = null;
    interaction._externalOperationLease.release();
    _signalHostStateChanged();
    if (!interaction._adoptable.isCompleted) {
      interaction._adoptable.complete();
    }
    if (!interaction._terminated.isCompleted) {
      interaction._terminated.complete();
    }
  }
}
