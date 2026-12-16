import 'dart:async';

import 'package:flutter/services.dart';

import 'secure_secret/secure_secret_models.dart';
import 'secure_input/secure_input_models.dart';
import 'toolbox_native_prompt_interaction.dart';
import 'toolbox_window_focus_recovery.dart';

typedef SecureInputLocalCapabilityProbe =
    ToolboxSecureSecretCapabilities Function();

int? safePlatformCode(String value) => int.tryParse(value);

abstract class ToolboxSecureSecretDelegateBase {
  ToolboxSecureSecretDelegateBase({
    required this.channel,
    required this.promptInteractionCoordinator,
    required this.windowFocusRecovery,
    required this.promptAdoptionTimeout,
    required this.boundaryReadinessTimeout,
    required this.localCapabilityProbe,
  });
  final MethodChannel channel;
  final ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator;
  final ToolboxWindowFocusRecovery windowFocusRecovery;
  final Duration promptAdoptionTimeout;
  final Duration boundaryReadinessTimeout;
  final SecureInputLocalCapabilityProbe localCapabilityProbe;
  Future<ToolboxSecureSecretCapabilities?> admitCapabilityProbe();

  void validatePrompt(ToolboxSecureSecretPrompt prompt) {
    for (final label in <String>[
      prompt.title,
      prompt.message,
      prompt.confirmLabel,
      prompt.cancelLabel,
      prompt.invalidLabel,
      ?prompt.payloadPasteLabel,
    ]) {
      if (label.length > 512) {
        throw ArgumentError.value(label.length, 'prompt label length');
      }
    }
    if (prompt.maximumUtf8Bytes <= 0 || prompt.maximumUtf8Bytes > 64 * 1024) {
      throw ArgumentError.value(prompt.maximumUtf8Bytes, 'maximumUtf8Bytes');
    }
    if (prompt.allowSystemIme &&
        prompt.kind != SensitiveValueKind.decryptedDetail) {
      throw ArgumentError.value(
        prompt.kind,
        'kind',
        'System IME is restricted to protected text payload prompts.',
      );
    }
    if (prompt.payloadPasteLabel != null &&
        (!prompt.allowSystemIme || prompt.payloadPasteLabel!.isEmpty)) {
      throw ArgumentError(
        'A paste label is only supported by the native payload prompt.',
      );
    }
  }

  void validateReveal(ToolboxSecureSecretReveal reveal) {
    validateLabel(reveal.title);
    validateLabel(reveal.dismissLabel);
    validateDuration(reveal.maximumDuration);
  }

  void validateLabel(String label) {
    if (label.length > 512) {
      throw ArgumentError.value(label.length, 'label length');
    }
  }

  void validateDuration(Duration duration) {
    if (duration <= Duration.zero ||
        duration.inMilliseconds % Duration.millisecondsPerSecond != 0 ||
        duration.inSeconds > 600) {
      throw ArgumentError.value(duration, 'duration');
    }
  }

  Future<T> runNativePrompt<T>({
    required String purpose,
    required T Function() busyResult,
    required T Function() unavailableResult,
    required T Function() cancelledResult,
    required void Function(T result) disposeRejected,
    required Future<T> Function() invoke,
  }) async {
    final coordinator = promptInteractionCoordinator;
    if (coordinator == null) {
      return invoke();
    }
    final start = await _beginNativePrompt(coordinator, purpose: purpose);
    final interaction = start.interaction;
    if (interaction == null) {
      return switch (start.failure) {
        _NativePromptStartFailure.busy => busyResult(),
        _NativePromptStartFailure.unavailable || null => unavailableResult(),
      };
    }
    late T result;
    var ownsResult = false;
    try {
      result = await invoke();
      ownsResult = true;
      // Windows completes the synchronous platform reply immediately after
      // destroying its owned prompt. Flutter lifecycle and view-focus messages
      // dispatched by that destruction can still be queued behind the reply.
      // Keep the interaction in the invoking phase for one event turn so those
      // messages continue to see a controlled native-prompt boundary.
      await Future<void>.delayed(Duration.zero);
      if (!coordinator.markPromptReturned(interaction) ||
          !await coordinator.waitUntilAdoptable(
            interaction,
            timeout: promptAdoptionTimeout,
          ) ||
          !coordinator.complete(interaction)) {
        disposeRejected(result);
        ownsResult = false;
        return cancelledResult();
      }
      ownsResult = false;
      return result;
    } catch (_) {
      if (ownsResult) {
        disposeRejected(result);
      }
      coordinator.cancel(
        interaction,
        reason: ToolboxNativePromptCancellationReason.promptFailed,
      );
      rethrow;
    }
  }

  Future<_NativePromptStart> _beginNativePrompt(
    ToolboxNativePromptInteractionCoordinator coordinator, {
    required String purpose,
  }) async {
    if (coordinator.isDisposed) {
      return const _NativePromptStart.failed(
        _NativePromptStartFailure.unavailable,
      );
    }
    var interaction = coordinator.tryBegin(purpose: purpose);
    if (interaction != null) {
      return _NativePromptStart.started(interaction);
    }
    if (coordinator.active != null) {
      return const _NativePromptStart.failed(_NativePromptStartFailure.busy);
    }
    if (coordinator.hostReady ||
        !await windowFocusRecovery.restoreAndConfirmForeground()) {
      return const _NativePromptStart.failed(
        _NativePromptStartFailure.unavailable,
      );
    }
    if (coordinator.isDisposed) {
      return const _NativePromptStart.failed(
        _NativePromptStartFailure.unavailable,
      );
    }
    if (coordinator.active != null) {
      return const _NativePromptStart.failed(_NativePromptStartFailure.busy);
    }
    coordinator
      ..updateLifecycle(ToolboxNativePromptHostLifecycle.resumed)
      ..updateViewFocused(true);
    interaction = coordinator.tryBegin(purpose: purpose);
    if (interaction != null) {
      return _NativePromptStart.started(interaction);
    }
    return _NativePromptStart.failed(
      coordinator.active == null
          ? _NativePromptStartFailure.unavailable
          : _NativePromptStartFailure.busy,
    );
  }
}

enum _NativePromptStartFailure { busy, unavailable }

final class _NativePromptStart {
  const _NativePromptStart.started(this.interaction) : failure = null;
  const _NativePromptStart.failed(this.failure) : interaction = null;
  final ToolboxNativePromptInteraction? interaction;
  final _NativePromptStartFailure? failure;
}
