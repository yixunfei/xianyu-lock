import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../i18n/app_i18n.dart';
import '../../../services/secure_input/secure_input_models.dart';
import '../../../services/secure_input/secure_keyboard_models.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';
import '../../../services/secure_input/secure_keyboard_side_channel_session.dart';
import '../../../services/toolbox_secure_secret.dart';
import 'secure_input_mask.dart';
import 'secure_keyboard_signal_error_text.dart';
import 'secure_virtual_keyboard.dart';

final class SecureInputDialogContent extends StatelessWidget {
  const SecureInputDialogContent({
    required this.prompt,
    required this.snapshot,
    required this.keyboardMapping,
    required this.policy,
    required this.sideChannelSession,
    required this.sideChannelActive,
    required this.invalid,
    required this.systemAuthInProgress,
    required this.startupGatesComplete,
    required this.closing,
    required this.inputEnabled,
    required this.cancelEnabled,
    required this.privacyHardened,
    required this.actionAllowed,
    required this.shouldRefreshAfterInsert,
    required this.onPageChanged,
    required this.onChallenge,
    required this.onChanged,
    required this.onError,
    required this.onBackspace,
    required this.onClear,
    required this.onCursorLeft,
    required this.onCursorRight,
    required this.onPaste,
    required this.onCancel,
    required this.onSubmit,
    super.key,
  });

  final ToolboxSecureSecretPrompt prompt;
  final SecureInputSnapshot? snapshot;
  final SecureKeyboardMapping? keyboardMapping;
  final SecureKeyboardPolicy policy;
  final SecureKeyboardSideChannelSession sideChannelSession;
  final bool sideChannelActive;
  final bool invalid;
  final bool systemAuthInProgress;
  final bool startupGatesComplete;
  final bool closing;
  final bool inputEnabled;
  final bool cancelEnabled;
  final bool privacyHardened;
  final bool Function() actionAllowed;
  final bool Function(SecureKeyboardPageFamily family) shouldRefreshAfterInsert;
  final void Function(SecureKeyboardPageFamily family)? onPageChanged;
  final VoidCallback? onChallenge;
  final VoidCallback onChanged;
  final VoidCallback onError;
  final VoidCallback onBackspace;
  final VoidCallback onClear;
  final VoidCallback onCursorLeft;
  final VoidCallback onCursorRight;
  final VoidCallback? onPaste;
  final VoidCallback onCancel;
  final VoidCallback onSubmit;

  @override
  Widget build(BuildContext context) {
    final screen = MediaQuery.sizeOf(context);
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    void requestCancel() {
      if (cancelEnabled && !closing) {
        onCancel();
      }
    }

    return PopScope(
      canPop: closing,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) {
          requestCancel();
        }
      },
      child: CallbackShortcuts(
        bindings: <ShortcutActivator, VoidCallback>{
          const SingleActivator(LogicalKeyboardKey.escape): requestCancel,
        },
        child: SafeArea(
          top: false,
          child: Align(
            alignment: Alignment.bottomCenter,
            child: Material(
              key: const ValueKey<String>('flutter_secure_input_dialog'),
              color: Theme.of(context).colorScheme.surface,
              elevation: 12,
              clipBehavior: Clip.antiAlias,
              shape: const RoundedRectangleBorder(
                borderRadius: BorderRadius.vertical(top: Radius.circular(22)),
              ),
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: 720,
                  maxHeight: math.min(screen.height * 0.92, 760),
                ),
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
                  child: _content(context, i18n),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _content(BuildContext context, AppI18n i18n) {
    final mapping = keyboardMapping;
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Flexible(
          child: SingleChildScrollView(
            key: const ValueKey<String>('secure_input_scrollable_body'),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                _PromptSummary(
                  prompt: prompt,
                  snapshot: snapshot,
                  invalid: invalid,
                  privacyHardened: privacyHardened,
                ),
                if (systemAuthInProgress) ...<Widget>[
                  _SystemAuthStatus(i18n: i18n),
                  const SizedBox(height: 10),
                ],
                if (sideChannelActive &&
                    sideChannelSession.currentFamilyLayered &&
                    sideChannelSession.state !=
                        SecureKeyboardCueState.ready) ...<Widget>[
                  _SideChannelStatus(
                    i18n: i18n,
                    policy: policy,
                    session: sideChannelSession,
                    actionEnabled:
                        startupGatesComplete &&
                        !systemAuthInProgress &&
                        (sideChannelSession.canPlayChallenge ||
                            sideChannelSession.canRetry),
                    onAction: onChallenge,
                  ),
                  const SizedBox(height: 10),
                ],
                if (mapping != null)
                  SecureVirtualKeyboard(
                    enabled: inputEnabled,
                    mapping: mapping,
                    activeLayer: sideChannelSession.activeLayer,
                    layerColors: secureKeyboardPaletteById(
                      policy.sideChannel.paletteId,
                    ),
                    actionAllowed: actionAllowed,
                    shouldRefreshAfterInsert: shouldRefreshAfterInsert,
                    onPageChanged: onPageChanged,
                    onReChallenge: onChallenge,
                    reChallengeEnabled:
                        startupGatesComplete &&
                        !systemAuthInProgress &&
                        (sideChannelSession.canPlayChallenge ||
                            sideChannelSession.canRetry),
                    reChallengeLabel: i18n.t(
                      'cipher_vault.settings.secure_keyboard.rechallenge',
                    ),
                    reChallengeIcon: _secureKeyboardSignalIcon(
                      policy.sideChannel.signalMode,
                    ),
                    privacyHardened: privacyHardened,
                    onChanged: onChanged,
                    onError: onError,
                    onBackspace: onBackspace,
                    onClear: onClear,
                    onCursorLeft: onCursorLeft,
                    onCursorRight: onCursorRight,
                    onPaste: onPaste,
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 8),
        _SecureInputActions(
          prompt: prompt,
          inputEnabled: inputEnabled,
          cancelEnabled: cancelEnabled,
          onCancel: onCancel,
          onSubmit: onSubmit,
        ),
      ],
    );
  }
}

final class _PromptSummary extends StatelessWidget {
  const _PromptSummary({
    required this.prompt,
    required this.snapshot,
    required this.invalid,
    required this.privacyHardened,
  });

  final ToolboxSecureSecretPrompt prompt;
  final SecureInputSnapshot? snapshot;
  final bool invalid;
  final bool privacyHardened;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(prompt.title, style: Theme.of(context).textTheme.titleLarge),
        const SizedBox(height: 8),
        Text(prompt.message),
        const SizedBox(height: 12),
        SecureInputMask(
          key: const ValueKey<String>('flutter_secure_input_mask'),
          hasInput: snapshot?.isEmpty == false,
          privacyHardened: privacyHardened,
        ),
        if (invalid) ...<Widget>[
          const SizedBox(height: 8),
          Semantics(
            container: true,
            liveRegion: true,
            label: prompt.invalidLabel,
            child: ExcludeSemantics(
              child: Text(
                prompt.invalidLabel,
                key: const ValueKey<String>('flutter_secure_input_error'),
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
          ),
        ],
        const SizedBox(height: 10),
      ],
    );
  }
}

final class _SecureInputActions extends StatelessWidget {
  const _SecureInputActions({
    required this.prompt,
    required this.inputEnabled,
    required this.cancelEnabled,
    required this.onCancel,
    required this.onSubmit,
  });

  final ToolboxSecureSecretPrompt prompt;
  final bool inputEnabled;
  final bool cancelEnabled;
  final VoidCallback onCancel;
  final VoidCallback onSubmit;

  @override
  Widget build(BuildContext context) {
    final buttonStyle = TextButton.styleFrom(
      minimumSize: const Size(0, 48),
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
    );
    return OverflowBar(
      alignment: MainAxisAlignment.end,
      overflowAlignment: OverflowBarAlignment.end,
      spacing: 8,
      overflowSpacing: 8,
      children: <Widget>[
        TextButton(
          key: const ValueKey<String>('flutter_secure_input_cancel'),
          autofocus: true,
          onPressed: cancelEnabled ? onCancel : null,
          style: buttonStyle,
          child: Text(prompt.cancelLabel),
        ),
        FilledButton.icon(
          key: const ValueKey<String>('flutter_secure_input_submit'),
          onPressed: inputEnabled ? onSubmit : null,
          style: FilledButton.styleFrom(
            minimumSize: const Size(0, 48),
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
          ),
          icon: const Icon(Icons.check_rounded),
          label: Text(prompt.confirmLabel),
        ),
      ],
    );
  }
}

final class _SystemAuthStatus extends StatelessWidget {
  const _SystemAuthStatus({required this.i18n});

  final AppI18n i18n;

  @override
  Widget build(BuildContext context) {
    final message = i18n.t(
      'cipher_vault.settings.secure_keyboard.system_auth.pending',
    );
    return Semantics(
      container: true,
      liveRegion: true,
      label: message,
      child: ExcludeSemantics(
        child: Row(
          key: const ValueKey<String>('secure_input_system_auth_pending'),
          children: <Widget>[
            const SizedBox.square(
              dimension: 18,
              child: CircularProgressIndicator(strokeWidth: 2),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                message,
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

final class _SideChannelStatus extends StatelessWidget {
  const _SideChannelStatus({
    required this.i18n,
    required this.policy,
    required this.session,
    required this.actionEnabled,
    required this.onAction,
  });

  final AppI18n i18n;
  final SecureKeyboardPolicy policy;
  final SecureKeyboardSideChannelSession session;
  final bool actionEnabled;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    final state = session.state;
    final failed = state == SecureKeyboardCueState.failed;
    final message = i18n.t(_statusKey());
    return Semantics(
      container: true,
      liveRegion: true,
      label: message,
      child: ExcludeSemantics(
        child: Row(
          key: const ValueKey<String>('secure_input_side_channel_status'),
          crossAxisAlignment: CrossAxisAlignment.center,
          children: <Widget>[
            if (state == SecureKeyboardCueState.preparing ||
                state == SecureKeyboardCueState.playing)
              const SizedBox.square(
                dimension: 18,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            else
              Icon(
                failed
                    ? Icons.error_outline_rounded
                    : _secureKeyboardSignalIcon(policy.sideChannel.signalMode),
                size: 20,
                color: failed ? Theme.of(context).colorScheme.error : null,
              ),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                message,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: failed ? Theme.of(context).colorScheme.error : null,
                ),
              ),
            ),
            if (actionEnabled && onAction != null) ...<Widget>[
              const SizedBox(width: 8),
              IconButton(
                key: const ValueKey<String>('secure_input_side_channel_action'),
                tooltip: i18n.t(
                  session.canRetry
                      ? 'cipher_vault.settings.secure_keyboard.signal.retry'
                      : 'cipher_vault.settings.secure_keyboard.signal.play',
                ),
                onPressed: onAction,
                icon: Icon(
                  session.canRetry
                      ? Icons.refresh_rounded
                      : Icons.play_arrow_rounded,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  String _statusKey() {
    return switch (session.state) {
      SecureKeyboardCueState.preparing =>
        'cipher_vault.settings.secure_keyboard.signal.preparing',
      SecureKeyboardCueState.awaiting =>
        'cipher_vault.settings.secure_keyboard.signal.awaiting',
      SecureKeyboardCueState.playing =>
        'cipher_vault.settings.secure_keyboard.signal.playing',
      SecureKeyboardCueState.failed => switch (session.failure) {
        SecureKeyboardCueFailure.calibrationRequired =>
          'cipher_vault.settings.secure_keyboard.signal.calibration_required',
        SecureKeyboardCueFailure.signalUnavailable =>
          secureKeyboardSignalFailureTextKey(
            session.signalFailure,
            fallbackKey:
                'cipher_vault.settings.secure_keyboard.signal.unavailable',
          ),
        SecureKeyboardCueFailure.playbackFailed =>
          secureKeyboardSignalFailureTextKey(
            session.signalFailure,
            fallbackKey:
                'cipher_vault.settings.secure_keyboard.signal.playback_failed',
          ),
        null => 'cipher_vault.settings.secure_keyboard.signal.playback_failed',
      },
      SecureKeyboardCueState.disabled || SecureKeyboardCueState.ready =>
        'cipher_vault.settings.secure_keyboard.signal.ready',
    };
  }
}

IconData _secureKeyboardSignalIcon(SecureKeyboardSignalMode mode) {
  return switch (mode) {
    SecureKeyboardSignalMode.privateAudio => Icons.headphones_rounded,
    SecureKeyboardSignalMode.haptic => Icons.vibration_rounded,
    SecureKeyboardSignalMode.automatic =>
      defaultTargetPlatform == TargetPlatform.android ||
              defaultTargetPlatform == TargetPlatform.iOS
          ? Icons.vibration_rounded
          : Icons.headphones_rounded,
  };
}
