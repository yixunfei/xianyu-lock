import 'dart:async';

import 'secure_input/controlled_external_operation_domain.dart';

enum ToolboxExternalNavigationHostLifecycle {
  resumed,
  inactive,
  hidden,
  paused,
  detached,
}

enum ToolboxExternalNavigationPhase {
  launching,
  awaitingDeparture,
  awaitingReturn,
  completed,
  cancelled,
}

enum ToolboxExternalNavigationCancellationReason {
  launchFailed,
  launchTimedOut,
  launchInterrupted,
  focusTransferTimedOut,
  awayTimedOut,
  hardLifecycleBoundary,
  callerCancelled,
  disposed,
}

final class ToolboxExternalNavigationInteraction {
  ToolboxExternalNavigationInteraction._({
    required this.generation,
    required this.purpose,
    required this._externalOperationLease,
  });

  final int generation;
  final String purpose;
  final ToolboxExternalOperationLease _externalOperationLease;
  final Completer<void> _terminated = Completer<void>();

  ToolboxExternalNavigationPhase _phase =
      ToolboxExternalNavigationPhase.launching;
  ToolboxExternalNavigationCancellationReason? _cancellationReason;
  bool _platformOpened = false;
  bool _departed = false;

  ToolboxExternalNavigationPhase get phase => _phase;
  ToolboxExternalNavigationCancellationReason? get cancellationReason =>
      _cancellationReason;
  Future<void> get whenTerminated => _terminated.future;
}

/// Owns exact hand-offs to browser, viewer, or other external applications.
///
/// A coordinator owns one focus hand-off at a time. Flutter focus/lifecycle
/// events carry no operation identity, so overlapping hand-offs from the same
/// host cannot be attributed safely and are rejected until the first ends.
final class ToolboxExternalNavigationInteractionCoordinator {
  ToolboxExternalNavigationInteractionCoordinator({
    required String scope,
    ToolboxExternalOperationDomain? operationDomain,
  }) : _operationDomain =
           operationDomain ??
           ToolboxExternalOperationDomain(
             scope: scope,
             allowsConcurrentOperations: false,
           ),
       _ownsOperationDomain = operationDomain == null;

  final ToolboxExternalOperationDomain _operationDomain;
  final bool _ownsOperationDomain;
  ToolboxExternalNavigationInteraction? _active;
  ToolboxExternalNavigationHostLifecycle _lifecycle =
      ToolboxExternalNavigationHostLifecycle.resumed;
  bool _viewFocused = true;
  bool _disposed = false;
  bool _completionScheduled = false;
  int _generation = 0;

  bool get hostReady =>
      !_disposed &&
      _lifecycle == ToolboxExternalNavigationHostLifecycle.resumed &&
      _viewFocused;

  bool get hasControlledBoundary => _active != null;
  ToolboxExternalOperationDomain get operationDomain => _operationDomain;

  Iterable<ToolboxExternalNavigationInteraction> get activeInteractions =>
      _active == null
      ? const <ToolboxExternalNavigationInteraction>[]
      : <ToolboxExternalNavigationInteraction>[_active!];

  ToolboxExternalNavigationInteraction? tryBegin({required String purpose}) {
    if (_disposed) {
      throw StateError('External navigation coordinator is disposed.');
    }
    if (!hostReady) {
      return null;
    }
    if (_active != null) {
      return null;
    }
    final lease = _operationDomain.tryAcquire(purpose: purpose);
    if (lease == null) {
      return null;
    }
    final interaction = ToolboxExternalNavigationInteraction._(
      generation: ++_generation,
      purpose: purpose,
      externalOperationLease: lease,
    );
    _active = interaction;
    return interaction;
  }

  bool isCurrent(ToolboxExternalNavigationInteraction interaction) =>
      !_disposed &&
      identical(_active, interaction) &&
      interaction._externalOperationLease.isCurrent;

  void updateLifecycle(ToolboxExternalNavigationHostLifecycle lifecycle) {
    if (_disposed || _lifecycle == lifecycle) {
      return;
    }
    _lifecycle = lifecycle;
    switch (lifecycle) {
      case ToolboxExternalNavigationHostLifecycle.detached:
        _cancelAll(
          ToolboxExternalNavigationCancellationReason.hardLifecycleBoundary,
        );
        return;
      case ToolboxExternalNavigationHostLifecycle.inactive:
      case ToolboxExternalNavigationHostLifecycle.hidden:
      case ToolboxExternalNavigationHostLifecycle.paused:
        _recordDeparture();
        return;
      case ToolboxExternalNavigationHostLifecycle.resumed:
        _scheduleReturnedCompletion();
        return;
    }
  }

  void updateViewFocused(bool focused) {
    if (_disposed || _viewFocused == focused) {
      return;
    }
    _viewFocused = focused;
    if (focused) {
      _scheduleReturnedCompletion();
    } else {
      _recordDeparture();
    }
  }

  bool markLaunchResult(
    ToolboxExternalNavigationInteraction interaction, {
    required bool opened,
  }) {
    if (!isCurrent(interaction)) {
      return false;
    }
    if (!opened) {
      cancel(
        interaction,
        reason: ToolboxExternalNavigationCancellationReason.launchFailed,
      );
      return true;
    }
    interaction._platformOpened = true;
    if (interaction._departed && hostReady) {
      // The host already completed a departure/return cycle before this
      // launch result arrived. That cycle may belong to another overlapping
      // hand-off, so it cannot prove that this interaction has returned.
      interaction._departed = false;
      interaction._phase = ToolboxExternalNavigationPhase.awaitingDeparture;
    } else {
      interaction._phase = interaction._departed
          ? ToolboxExternalNavigationPhase.awaitingReturn
          : ToolboxExternalNavigationPhase.awaitingDeparture;
    }
    return true;
  }

  bool expireFocusTransfer(ToolboxExternalNavigationInteraction interaction) {
    if (!isCurrent(interaction) || interaction._departed) {
      return false;
    }
    cancel(
      interaction,
      reason: ToolboxExternalNavigationCancellationReason.focusTransferTimedOut,
    );
    return true;
  }

  bool expireAway(ToolboxExternalNavigationInteraction interaction) {
    if (!isCurrent(interaction) || !interaction._departed) {
      return false;
    }
    cancel(
      interaction,
      reason: ToolboxExternalNavigationCancellationReason.awayTimedOut,
    );
    return true;
  }

  bool cancel(
    ToolboxExternalNavigationInteraction interaction, {
    ToolboxExternalNavigationCancellationReason reason =
        ToolboxExternalNavigationCancellationReason.callerCancelled,
  }) {
    if (!isCurrent(interaction)) {
      return false;
    }
    _active = null;
    interaction._phase = ToolboxExternalNavigationPhase.cancelled;
    interaction._cancellationReason = reason;
    _terminate(interaction);
    return true;
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _cancelAll(ToolboxExternalNavigationCancellationReason.disposed);
    _disposed = true;
    if (_ownsOperationDomain) {
      _operationDomain.dispose();
    }
  }

  void _recordDeparture() {
    final interaction = _active;
    if (interaction == null) {
      return;
    }
    if (interaction._phase == ToolboxExternalNavigationPhase.launching) {
      // Before the launcher has confirmed success, a focus loss has no
      // attributable external owner. Fail closed and ignore any late result.
      cancel(
        interaction,
        reason: ToolboxExternalNavigationCancellationReason.launchInterrupted,
      );
      return;
    }
    interaction._departed = true;
    interaction._phase = ToolboxExternalNavigationPhase.awaitingReturn;
  }

  void _scheduleReturnedCompletion() {
    if (_completionScheduled || !hostReady || _active == null) {
      return;
    }
    _completionScheduled = true;
    scheduleMicrotask(() {
      _completionScheduled = false;
      if (!hostReady) {
        return;
      }
      final interaction = _active;
      if (interaction != null &&
          interaction._departed &&
          interaction._platformOpened) {
        _complete(interaction);
      }
    });
  }

  void _complete(ToolboxExternalNavigationInteraction interaction) {
    if (!isCurrent(interaction)) {
      return;
    }
    _active = null;
    interaction._phase = ToolboxExternalNavigationPhase.completed;
    _terminate(interaction);
  }

  void _cancelAll(ToolboxExternalNavigationCancellationReason reason) {
    final interaction = _active;
    if (interaction != null) {
      cancel(interaction, reason: reason);
    }
  }

  void _terminate(ToolboxExternalNavigationInteraction interaction) {
    interaction._externalOperationLease.release();
    if (!interaction._terminated.isCompleted) {
      interaction._terminated.complete();
    }
  }
}

/// Watches controlled departures that end before the host safely returns.
final class ToolboxExternalNavigationSoftBoundaryGuard {
  final Set<ToolboxExternalNavigationInteraction> _watched =
      <ToolboxExternalNavigationInteraction>{};
  bool _disposed = false;

  bool hasControlledBoundary(
    ToolboxExternalNavigationInteractionCoordinator coordinator,
  ) => coordinator.hasControlledBoundary;

  void preserveActiveBoundaries({
    required ToolboxExternalNavigationInteractionCoordinator coordinator,
    required bool Function() shouldClear,
    required void Function() onAbandoned,
  }) {
    if (_disposed) {
      return;
    }
    for (final interaction in coordinator.activeInteractions) {
      if (!_watched.add(interaction)) {
        continue;
      }
      unawaited(
        interaction.whenTerminated.then((_) {
          _watched.remove(interaction);
          if (_disposed ||
              interaction.phase != ToolboxExternalNavigationPhase.cancelled ||
              !_isAbandoned(interaction.cancellationReason) ||
              !shouldClear()) {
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

  bool _isAbandoned(ToolboxExternalNavigationCancellationReason? reason) =>
      switch (reason) {
        ToolboxExternalNavigationCancellationReason.launchFailed ||
        ToolboxExternalNavigationCancellationReason.launchTimedOut ||
        ToolboxExternalNavigationCancellationReason.launchInterrupted ||
        ToolboxExternalNavigationCancellationReason.focusTransferTimedOut ||
        ToolboxExternalNavigationCancellationReason.awayTimedOut ||
        ToolboxExternalNavigationCancellationReason.callerCancelled ||
        null => true,
        ToolboxExternalNavigationCancellationReason.hardLifecycleBoundary ||
        ToolboxExternalNavigationCancellationReason.disposed => false,
      };
}

/// Launches an external surface while retaining only the exact hand-off lease.
///
/// A successful launcher result is returned immediately. The exact hand-off
/// lease remains owned by a detached monitor until the host returns or a
/// bounded timeout expires, so UI commands do not wait for another app while
/// lifecycle protection still covers that departure.
Future<bool> runPurposeBoundExternalNavigation({
  required ToolboxExternalNavigationInteractionCoordinator coordinator,
  required String purpose,
  required Future<bool> Function() launch,
  Duration launchTimeout = const Duration(seconds: 15),
  Duration focusTransferTimeout = const Duration(seconds: 5),
  Duration maximumAwayDuration = const Duration(minutes: 5),
}) async {
  if (launchTimeout <= Duration.zero ||
      launchTimeout > const Duration(minutes: 2)) {
    throw ArgumentError.value(launchTimeout, 'launchTimeout');
  }
  if (focusTransferTimeout <= Duration.zero ||
      focusTransferTimeout > const Duration(minutes: 1)) {
    throw ArgumentError.value(focusTransferTimeout, 'focusTransferTimeout');
  }
  if (maximumAwayDuration <= focusTransferTimeout ||
      maximumAwayDuration > const Duration(hours: 1)) {
    throw ArgumentError.value(maximumAwayDuration, 'maximumAwayDuration');
  }
  final interaction = coordinator.tryBegin(purpose: purpose);
  if (interaction == null) {
    return false;
  }
  final bool opened;
  try {
    opened = await Future<bool>.sync(launch).timeout(launchTimeout);
  } on TimeoutException {
    coordinator.cancel(
      interaction,
      reason: ToolboxExternalNavigationCancellationReason.launchTimedOut,
    );
    return false;
  } on Object {
    coordinator.cancel(
      interaction,
      reason: ToolboxExternalNavigationCancellationReason.launchFailed,
    );
    rethrow;
  }
  if (!coordinator.markLaunchResult(interaction, opened: opened) || !opened) {
    return false;
  }
  _monitorExternalNavigation(
    coordinator: coordinator,
    interaction: interaction,
    focusTransferTimeout: focusTransferTimeout,
    maximumAwayDuration: maximumAwayDuration,
  );
  return opened;
}

void _monitorExternalNavigation({
  required ToolboxExternalNavigationInteractionCoordinator coordinator,
  required ToolboxExternalNavigationInteraction interaction,
  required Duration focusTransferTimeout,
  required Duration maximumAwayDuration,
}) {
  final focusTimer = Timer(
    focusTransferTimeout,
    () => coordinator.expireFocusTransfer(interaction),
  );
  final awayTimer = Timer(
    maximumAwayDuration,
    () => coordinator.expireAway(interaction),
  );
  unawaited(
    interaction.whenTerminated.whenComplete(() {
      focusTimer.cancel();
      awayTimer.cancel();
    }),
  );
}
