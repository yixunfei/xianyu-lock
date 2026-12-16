import '../app_log_service.dart';
import 'secure_keyboard_signal_models.dart';

enum SecureKeyboardDiagnosticEvent {
  signalProbeStarted,
  signalProbeSucceeded,
  signalProbeFailed,
  signalPlaybackStarted,
  signalPlaybackCompleted,
  signalPlaybackFailed,
  systemAuthStarted,
  systemAuthLeaseRejected,
  systemAuthAccepted,
  systemAuthRejected,
  systemAuthAdoptionRejected,
  systemAuthCancelled,
  systemAuthHardBoundary,
}

/// Opt-in debug diagnostics with an intentionally narrow, non-sensitive API.
/// Cue values, active layers, rules, tokens, and input lengths cannot be
/// supplied to this sink.
abstract final class SecureKeyboardDiagnostics {
  static void record(
    SecureKeyboardDiagnosticEvent event, {
    SecureKeyboardSignalChannel? channel,
    SecureKeyboardSignalFailure? failure,
  }) {
    AppLogService.instance.i(
      'SecureKeyboard',
      event.name,
      data: <String, Object?>{
        if (channel != null) 'channel': channel.name,
        if (failure != null) 'failure': failure.name,
      },
    );
  }
}
