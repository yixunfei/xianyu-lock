import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/widgets.dart';

import '../../services/toolbox_native_prompt_interaction.dart';
import '../../services/toolbox_external_navigation_interaction.dart';
import '../../services/toolbox_picker_interaction.dart';

/// Monotonic lease used by sensitive UI operations.
///
/// Invalidating the lease cannot cancel work already executing in another
/// isolate, but it prevents a result produced before a lifecycle/focus
/// boundary from being attached to the live widget afterwards.
final class SensitiveUiOperationEpoch {
  int _value = 0;
  bool _lifecycleActive = true;
  bool _viewFocused = true;
  bool _disposed = false;
  Completer<void>? _activeCompleter;

  int begin() {
    _value += 1;
    return _value;
  }

  int capture() => _value;

  void invalidate() {
    _value += 1;
  }

  void setLifecycleActive(bool active, {bool preserveGeneration = false}) {
    if (_disposed || _lifecycleActive == active) {
      return;
    }
    _lifecycleActive = active;
    // Ordinary foreground transitions invalidate on both exit and return. An
    // exact application-owned native-prompt lease may instead suspend result
    // admission without changing generation; callers must still permanently
    // invalidate on every hard or abandoned boundary.
    if (!preserveGeneration) {
      invalidate();
    }
    _completeActiveWaitersIfReady();
  }

  void setViewFocused(bool focused, {bool preserveGeneration = false}) {
    if (_disposed || _viewFocused == focused) {
      return;
    }
    _viewFocused = focused;
    if (!preserveGeneration) {
      invalidate();
    }
    _completeActiveWaitersIfReady();
  }

  /// Called after the active picker has obtained native foreground proof.
  void restorePickerFocus() {
    setLifecycleActive(true, preserveGeneration: true);
    setViewFocused(true, preserveGeneration: true);
  }

  bool accepts(int value) {
    return !_disposed && isActive && value == _value;
  }

  bool get isActive => !_disposed && _lifecycleActive && _viewFocused;

  Future<bool> waitUntilActive({
    Duration timeout = const Duration(seconds: 5),
  }) async {
    if (_disposed) {
      return false;
    }
    if (isActive) {
      return true;
    }
    final completer = _activeCompleter ??= Completer<void>();
    try {
      await completer.future.timeout(timeout);
    } on TimeoutException {
      return false;
    }
    return !_disposed && isActive;
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    invalidate();
    final completer = _activeCompleter;
    _activeCompleter = null;
    if (completer != null && !completer.isCompleted) {
      completer.complete();
    }
  }

  void _completeActiveWaitersIfReady() {
    if (!isActive) {
      return;
    }
    final completer = _activeCompleter;
    _activeCompleter = null;
    if (completer != null && !completer.isCompleted) {
      completer.complete();
    }
  }
}

bool shouldClearSensitiveUiForLifecycle(AppLifecycleState state) {
  return state != AppLifecycleState.resumed;
}

bool shouldClearSensitiveUiForViewFocus(
  BuildContext context,
  ui.ViewFocusEvent event,
) {
  return event.state == ui.ViewFocusState.unfocused &&
      event.viewId == View.of(context).viewId;
}

ToolboxNativePromptHostLifecycle nativePromptHostLifecycle(
  AppLifecycleState state,
) {
  return switch (state) {
    AppLifecycleState.resumed => ToolboxNativePromptHostLifecycle.resumed,
    AppLifecycleState.inactive => ToolboxNativePromptHostLifecycle.inactive,
    AppLifecycleState.hidden => ToolboxNativePromptHostLifecycle.hidden,
    AppLifecycleState.paused => ToolboxNativePromptHostLifecycle.paused,
    AppLifecycleState.detached => ToolboxNativePromptHostLifecycle.detached,
  };
}

ToolboxExternalNavigationHostLifecycle externalNavigationHostLifecycle(
  AppLifecycleState state,
) {
  return switch (state) {
    AppLifecycleState.resumed => ToolboxExternalNavigationHostLifecycle.resumed,
    AppLifecycleState.inactive =>
      ToolboxExternalNavigationHostLifecycle.inactive,
    AppLifecycleState.hidden => ToolboxExternalNavigationHostLifecycle.hidden,
    AppLifecycleState.paused => ToolboxExternalNavigationHostLifecycle.paused,
    AppLifecycleState.detached =>
      ToolboxExternalNavigationHostLifecycle.detached,
  };
}

bool preserveSensitiveUiForExternalNavigationLifecycle({
  required AppLifecycleState state,
  required ToolboxExternalNavigationInteractionCoordinator coordinator,
  required ToolboxExternalNavigationSoftBoundaryGuard guard,
  required bool Function() shouldClearAfterAbandonment,
  required VoidCallback onAbandoned,
}) {
  if (state == AppLifecycleState.detached ||
      !guard.hasControlledBoundary(coordinator)) {
    return false;
  }
  guard.preserveActiveBoundaries(
    coordinator: coordinator,
    shouldClear: shouldClearAfterAbandonment,
    onAbandoned: onAbandoned,
  );
  return true;
}

bool preserveSensitiveUiForExternalNavigationFocus({
  required bool focused,
  required ToolboxExternalNavigationInteractionCoordinator coordinator,
  required ToolboxExternalNavigationSoftBoundaryGuard guard,
  required bool Function() shouldClearAfterAbandonment,
  required VoidCallback onAbandoned,
}) {
  if (focused || !guard.hasControlledBoundary(coordinator)) {
    return false;
  }
  guard.preserveActiveBoundaries(
    coordinator: coordinator,
    shouldClear: shouldClearAfterAbandonment,
    onAbandoned: onAbandoned,
  );
  return true;
}

bool preserveSensitiveUiForNativePromptLifecycle({
  required AppLifecycleState state,
  required ToolboxNativePromptInteractionCoordinator coordinator,
  required ToolboxNativePromptSoftBoundaryGuard guard,
  required bool Function() shouldClearAfterAbandonment,
  required VoidCallback onAbandoned,
}) {
  if (state != AppLifecycleState.inactive ||
      !guard.hasControlledBoundary(coordinator)) {
    return false;
  }
  guard.preserveActiveBoundary(
    coordinator: coordinator,
    shouldClear: shouldClearAfterAbandonment,
    onAbandoned: onAbandoned,
  );
  return true;
}

bool preserveSensitiveUiForNativePromptFocus({
  required bool focused,
  required ToolboxNativePromptInteractionCoordinator coordinator,
  required ToolboxNativePromptSoftBoundaryGuard guard,
  required bool Function() shouldClearAfterAbandonment,
  required VoidCallback onAbandoned,
}) {
  if (focused || !guard.hasControlledBoundary(coordinator)) {
    return false;
  }
  guard.preserveActiveBoundary(
    coordinator: coordinator,
    shouldClear: shouldClearAfterAbandonment,
    onAbandoned: onAbandoned,
  );
  return true;
}

bool preserveSensitiveUiForPickerLifecycle({
  required AppLifecycleState state,
  required ToolboxPickerSoftBoundaryGuard guard,
  required Iterable<ToolboxPickerInteractionCoordinator> coordinators,
  required bool Function() shouldClearAfterAbandonment,
  required VoidCallback onAbandoned,
  bool Function(ToolboxPickerInteraction interaction)? accept,
}) {
  final pickerLifecycle = switch (state) {
    AppLifecycleState.resumed => ToolboxPickerHostLifecycle.resumed,
    AppLifecycleState.inactive => ToolboxPickerHostLifecycle.inactive,
    AppLifecycleState.hidden => ToolboxPickerHostLifecycle.hidden,
    AppLifecycleState.paused => ToolboxPickerHostLifecycle.paused,
    AppLifecycleState.detached => ToolboxPickerHostLifecycle.detached,
  };
  final preservesPendingPicker = coordinators.any((coordinator) {
    final interaction = coordinator.active;
    return interaction != null &&
        (accept == null || accept(interaction)) &&
        coordinator.preservesPendingPickerAcross(pickerLifecycle);
  });
  if (!preservesPendingPicker ||
      !guard.hasControlledBoundary(coordinators, accept: accept)) {
    return false;
  }
  guard.preserveActiveBoundaries(
    coordinators: coordinators,
    shouldClear: shouldClearAfterAbandonment,
    onAbandoned: onAbandoned,
    accept: accept,
  );
  return true;
}

bool preserveSensitiveUiForPickerFocus({
  required bool focused,
  required ToolboxPickerSoftBoundaryGuard guard,
  required Iterable<ToolboxPickerInteractionCoordinator> coordinators,
  required bool Function() shouldClearAfterAbandonment,
  required VoidCallback onAbandoned,
  bool Function(ToolboxPickerInteraction interaction)? accept,
}) {
  if (focused || !guard.hasControlledBoundary(coordinators, accept: accept)) {
    return false;
  }
  guard.preserveActiveBoundaries(
    coordinators: coordinators,
    shouldClear: shouldClearAfterAbandonment,
    onAbandoned: onAbandoned,
    accept: accept,
  );
  return true;
}
