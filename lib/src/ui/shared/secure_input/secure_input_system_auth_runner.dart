import 'dart:async';

import '../../../services/secure_input/secure_keyboard_diagnostics.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';

typedef SecureInputAuthInvocation = Future<bool> Function({
  required String localizedReason,
});
typedef SecureInputAuthCancellation = Future<void> Function();

final class SecureInputSystemAuthRunner {
  SecureInputSystemAuthRunner({
    required this.coordinator,
    required this.gate,
    this.cancelGate,
    required this.adoptionTimeout,
    required this.adoptionStability,
  });

  final ToolboxNativePromptInteractionCoordinator coordinator;
  final SecureInputAuthInvocation gate;
  final SecureInputAuthCancellation? cancelGate;
  final Duration adoptionTimeout;
  final Duration adoptionStability;

  static SecureInputSystemAuthRunner? _processGateOwner;

  ToolboxNativePromptInteraction? _interaction;
  bool _gateActive = false;
  bool _disposed = false;
  Future<void>? _gateCancellation;
  Future<void> _shutdown = Future<void>.value();

  Future<void> get whenShutdown => _shutdown;

  Future<bool> run({
    required String localizedReason,
    required bool Function() canAdopt,
  }) async {
    final interaction = _tryAcquireInteraction();
    if (interaction == null) {
      return false;
    }
    try {
      _gateActive = true;
      late final bool passed;
      try {
        passed = await _awaitGateOrTermination(
          interaction,
          localizedReason: localizedReason,
        );
      } finally {
        _gateActive = false;
      }
      if (!_isCurrent(interaction) || !canAdopt()) {
        SecureKeyboardDiagnostics.record(
          SecureKeyboardDiagnosticEvent.systemAuthAdoptionRejected,
        );
        return false;
      }
      await Future<void>.delayed(Duration.zero);
      if (!_isCurrent(interaction) || !canAdopt()) {
        SecureKeyboardDiagnostics.record(
          SecureKeyboardDiagnosticEvent.systemAuthAdoptionRejected,
        );
        return false;
      }
      if (!coordinator.markPromptReturned(interaction) ||
          !await coordinator.waitUntilAdoptable(
            interaction,
            timeout: adoptionTimeout,
            stability: adoptionStability,
          ) ||
          !_isCurrent(interaction) ||
          !canAdopt() ||
          !coordinator.complete(interaction)) {
        SecureKeyboardDiagnostics.record(
          SecureKeyboardDiagnosticEvent.systemAuthAdoptionRejected,
        );
        return false;
      }
      SecureKeyboardDiagnostics.record(
        passed
            ? SecureKeyboardDiagnosticEvent.systemAuthAccepted
            : SecureKeyboardDiagnosticEvent.systemAuthRejected,
      );
      return passed;
    } on Object {
      if (_isCurrent(interaction)) {
        coordinator.cancel(
          interaction,
          reason: ToolboxNativePromptCancellationReason.promptFailed,
        );
      }
      SecureKeyboardDiagnostics.record(
        SecureKeyboardDiagnosticEvent.systemAuthRejected,
      );
      return false;
    } finally {
      final cancellation = _gateCancellation;
      if (cancellation != null) {
        await cancellation;
      }
      if (_isCurrent(interaction)) {
        coordinator.cancel(interaction);
        _interaction = null;
      }
      if (identical(_processGateOwner, this)) {
        _processGateOwner = null;
      }
    }
  }

  ToolboxNativePromptInteraction? _tryAcquireInteraction() {
    if (_disposed || _processGateOwner != null) {
      _recordLeaseRejected();
      return null;
    }
    final ToolboxNativePromptInteraction? interaction;
    try {
      interaction = coordinator.tryBegin(purpose: 'secure-input-system-auth');
    } on Object {
      _recordLeaseRejected();
      return null;
    }
    if (interaction == null) {
      _recordLeaseRejected();
      return null;
    }
    _processGateOwner = this;
    _interaction = interaction;
    _gateCancellation = null;
    SecureKeyboardDiagnostics.record(
      SecureKeyboardDiagnosticEvent.systemAuthStarted,
    );
    _watchForExternalCancellation(interaction);
    return interaction;
  }

  void _recordLeaseRejected() {
    SecureKeyboardDiagnostics.record(
      SecureKeyboardDiagnosticEvent.systemAuthLeaseRejected,
    );
  }

  Future<bool> _awaitGateOrTermination(
    ToolboxNativePromptInteraction interaction, {
    required String localizedReason,
  }) {
    return Future.any<bool>(<Future<bool>>[
      gate(localizedReason: localizedReason),
      interaction.whenTerminated.then((_) => false),
    ]);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    final interaction = _interaction;
    _interaction = null;
    if (interaction != null) {
      SecureKeyboardDiagnostics.record(
        SecureKeyboardDiagnosticEvent.systemAuthCancelled,
      );
      if (_gateActive && cancelGate != null) {
        _shutdown = _cancelGateAndRelease(interaction);
        unawaited(_shutdown);
      } else {
        coordinator.cancel(interaction);
        final cancellation = _gateCancellation;
        if (cancellation != null) {
          _shutdown = cancellation;
        }
      }
    }
  }

  void _watchForExternalCancellation(
    ToolboxNativePromptInteraction interaction,
  ) {
    unawaited(
      interaction.whenTerminated.then((_) {
        if (!_disposed &&
            identical(_interaction, interaction) &&
            interaction.phase ==
                ToolboxNativePromptInteractionPhase.cancelled &&
            _gateActive) {
          SecureKeyboardDiagnostics.record(
            SecureKeyboardDiagnosticEvent.systemAuthHardBoundary,
          );
          unawaited(_cancelGateBestEffort());
        }
      }),
    );
  }

  Future<void> _cancelGateAndRelease(
    ToolboxNativePromptInteraction interaction,
  ) async {
    await _cancelGateBestEffort();
    coordinator.cancel(interaction);
  }

  Future<void> _cancelGateBestEffort() {
    final pending = _gateCancellation;
    if (pending != null) {
      return pending;
    }
    final cancel = cancelGate;
    if (cancel == null) {
      return Future<void>.value();
    }
    final cancellation = _invokeGateCancellation(cancel);
    _gateCancellation = cancellation;
    return cancellation;
  }

  Future<void> _invokeGateCancellation(
    SecureInputAuthCancellation cancel,
  ) async {
    try {
      await cancel().timeout(const Duration(seconds: 2));
    } on Object {
      // The platform prompt also observes host lifecycle and bounded teardown.
    }
  }

  bool _isCurrent(ToolboxNativePromptInteraction interaction) {
    return !_disposed && identical(_interaction, interaction);
  }
}
