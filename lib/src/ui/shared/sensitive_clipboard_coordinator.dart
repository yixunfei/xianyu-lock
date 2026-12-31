import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../services/toolbox_secure_clipboard.dart';
import '../../services/secure_input/high_risk_session_policy.dart';
import '../../services/secure_input/sensitive_exit_authorization.dart';
import '../pages/toolbox/toolbox_ui_tokens.dart';
import 'crypto_tool_widgets.dart';

const int sensitiveClipboardClearSeconds = 30;

enum SensitiveClipboardGrantMode { platformHints, ordinary }

final class SensitiveClipboardGrant {
  SensitiveClipboardGrant({
    required this.owner,
    required this.generation,
    required this.mode,
    required this.capabilities,
    required this.ttl,
    required this.rememberOtpRiskAfterCommit,
  });

  final SensitiveClipboardCoordinator owner;
  final int generation;
  final SensitiveClipboardGrantMode mode;
  final ToolboxSecureClipboardCapabilities capabilities;
  final Duration ttl;
  final bool rememberOtpRiskAfterCommit;
  bool used = false;
}

final class _SensitiveClipboardRiskDecision {
  const _SensitiveClipboardRiskDecision({
    required this.confirmed,
    this.rememberForSession = false,
  });

  const _SensitiveClipboardRiskDecision.cancelled()
    : confirmed = false,
      rememberForSession = false;

  final bool confirmed;
  final bool rememberForSession;
}

class SensitiveClipboardCoordinator with WidgetsBindingObserver {
  SensitiveClipboardCoordinator({
    this.ttl = const Duration(seconds: sensitiveClipboardClearSeconds),
    ToolboxSecureClipboardClient? client,
  }) : _client = client ?? toolboxSecureClipboardClient {
    WidgetsBinding.instance.addObserver(this);
  }

  final Duration ttl;
  final ToolboxSecureClipboardClient _client;
  Duration get effectiveTtl => HighRiskSessionPolicy.clipboardTtl(ttl);
  // Keep the exact grant used for the successful write, even if policy changes.
  late Duration _committedTtl;
  int get lastCopySeconds => _committedTtl.inSeconds;
  int _generation = 0;
  bool _disposed = false;
  bool _otpRiskAcceptedForSession = false;
  ToolboxClipboardOwnership? _ownedClipboard;
  ValueNotifier<bool>? _activeFlowCancellation;

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) {
      invalidatePendingFlows();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (event.state == ui.ViewFocusState.unfocused) {
      invalidatePendingFlows();
    }
  }

  Future<SensitiveClipboardGrant?> requestGrant({
    required BuildContext context,
    required ToolboxClipboardContentClass contentClass,
    Duration? ttl,
    bool allowOtpSessionRemember = false,
    bool riskAlreadyConfirmed = false,
    bool Function()? isCurrent,
  }) async {
    if (allowOtpSessionRemember &&
        contentClass != ToolboxClipboardContentClass.otp) {
      throw ArgumentError(
        'Only OTP clipboard risk consent can be remembered for a session.',
      );
    }
    if (!HighRiskSessionPolicy.canUseSensitiveSurface) {
      return null;
    }
    final generation = ++_generation;
    final previousCancellation = _activeFlowCancellation;
    if (previousCancellation != null && !previousCancellation.value) {
      previousCancellation.value = true;
    }
    final flowCancellation = ValueNotifier<bool>(false);
    _activeFlowCancellation = flowCancellation;
    final highRisk = HighRiskSessionPolicy.enabled;
    final effectiveTtl = HighRiskSessionPolicy.clipboardTtl(ttl ?? this.ttl);
    bool current() =>
        !_disposed &&
        generation == _generation &&
        context.mounted &&
        (isCurrent?.call() ?? true);

    try {
      var rememberOtpRiskAfterCommit = false;
      final riskIsRemembered =
          !highRisk && allowOtpSessionRemember && _otpRiskAcceptedForSession;
      if (highRisk || !riskAlreadyConfirmed && !riskIsRemembered) {
        final decision = await _showSensitiveClipboardRiskDialog(
          context,
          ttl: effectiveTtl,
          allowOtpSessionRemember: !highRisk && allowOtpSessionRemember,
          cancellation: flowCancellation,
        );
        if (!context.mounted) {
          return null;
        }
        if (!current() || !decision.confirmed) {
          return null;
        }
        rememberOtpRiskAfterCommit = !highRisk && decision.rememberForSession;
      }

      if (!current()) {
        return null;
      }
      final capabilities = await _client.probeCapabilities();
      if (!context.mounted) {
        return null;
      }
      if (!current()) {
        return null;
      }
      var mode = SensitiveClipboardGrantMode.platformHints;
      if (!capabilities.platformHintsAvailable ||
          effectiveTtl.inSeconds > capabilities.maximumTtlSeconds) {
        if (highRisk) {
          return null;
        }
        final ordinaryConfirmed = await _showOrdinaryClipboardFallbackDialog(
          context,
          ttl: effectiveTtl,
          cancellation: flowCancellation,
        );
        if (!current() || !ordinaryConfirmed) {
          return null;
        }
        mode = SensitiveClipboardGrantMode.ordinary;
      }
      return SensitiveClipboardGrant(
        owner: this,
        generation: generation,
        mode: mode,
        capabilities: capabilities,
        ttl: effectiveTtl,
        rememberOtpRiskAfterCommit: rememberOtpRiskAfterCommit,
      );
    } finally {
      if (identical(_activeFlowCancellation, flowCancellation)) {
        _activeFlowCancellation = null;
      }
      flowCancellation.dispose();
    }
  }

  Future<SensitiveClipboardExitAuthorization?> authorizeHandleOnlyCopy({
    required BuildContext context,
    required ToolboxClipboardContentClass contentClass,
    required Duration ttl,
    bool allowOtpSessionRemember = false,
    bool Function()? isCurrent,
  }) async {
    if (!HighRiskSessionPolicy.canUseSensitiveSurface) {
      return null;
    }
    final highRisk = HighRiskSessionPolicy.enabled;
    final effectiveTtl = HighRiskSessionPolicy.clipboardTtl(ttl);
    final generation = ++_generation;
    final previousCancellation = _activeFlowCancellation;
    if (previousCancellation != null && !previousCancellation.value) {
      previousCancellation.value = true;
    }
    final flowCancellation = ValueNotifier<bool>(false);
    _activeFlowCancellation = flowCancellation;
    bool current() =>
        !_disposed &&
        generation == _generation &&
        context.mounted &&
        (isCurrent?.call() ?? true);
    try {
      final remembered =
          !highRisk && allowOtpSessionRemember && _otpRiskAcceptedForSession;
      if (!remembered) {
        final decision = await _showSensitiveClipboardRiskDialog(
          context,
          ttl: effectiveTtl,
          allowOtpSessionRemember: !highRisk && allowOtpSessionRemember,
          cancellation: flowCancellation,
        );
        if (!current() || !decision.confirmed) {
          return null;
        }
        if (!highRisk && decision.rememberForSession) {
          _otpRiskAcceptedForSession = true;
        }
      }
      return current()
          ? SensitiveClipboardExitAuthorizationIssuer.issue(
              effectiveTtl,
              isCurrent: current,
            )
          : null;
    } finally {
      if (identical(_activeFlowCancellation, flowCancellation)) {
        _activeFlowCancellation = null;
      }
      flowCancellation.dispose();
    }
  }

  Future<bool> commitGrant({
    required BuildContext context,
    required SensitiveClipboardGrant grant,
    required String text,
    bool Function()? isCurrent,
  }) async {
    if (!identical(grant.owner, this) || grant.used) {
      throw StateError('Clipboard grant is invalid or already used.');
    }
    grant.used = true;
    bool current() =>
        !_disposed &&
        grant.generation == _generation &&
        context.mounted &&
        (isCurrent?.call() ?? true);
    if (!current()) {
      return false;
    }

    late final ToolboxClipboardWriteResult result;
    try {
      final requestId = _client.createRequestId();
      result = switch (grant.mode) {
        SensitiveClipboardGrantMode.platformHints =>
          await _client.writeWithPlatformHints(
            text: text,
            ttl: grant.ttl,
            requestId: requestId,
            capabilities: grant.capabilities,
          ),
        SensitiveClipboardGrantMode.ordinary =>
          await _client.writeOrdinaryOwned(
            text: text,
            ttl: grant.ttl,
            requestId: requestId,
            capabilities: grant.capabilities,
          ),
      };
    } on ToolboxSecureClipboardException catch (error) {
      if (!context.mounted) {
        return false;
      }
      _showClipboardResourceFailure(context, error, grant);
      return false;
    } on Object {
      if (!context.mounted) {
        return false;
      }
      _showClipboardStatusFailure(
        context,
        'toolbox.crypto.clipboard.copy_failed',
      );
      return false;
    }

    final ownership = result.ownership;
    if (!context.mounted) {
      if (result.wasWritten && ownership != null) {
        unawaited(_client.clearOwned(ownership));
      }
      return false;
    }
    if (!current()) {
      if (result.wasWritten && ownership != null) {
        unawaited(_client.clearOwned(ownership));
      }
      return false;
    }
    switch (result.status) {
      case ToolboxClipboardWriteStatus.writtenWithPlatformHints:
      case ToolboxClipboardWriteStatus.writtenOrdinary:
        if (ownership == null) {
          _showClipboardStatusFailure(
            context,
            'toolbox.crypto.clipboard.copy_indeterminate',
          );
          return false;
        }
        _ownedClipboard = ownership;
        _committedTtl = grant.ttl;
        if (grant.rememberOtpRiskAfterCommit) {
          _otpRiskAcceptedForSession = true;
        }
        return true;
      case ToolboxClipboardWriteStatus.knownNotWritten:
        _showClipboardStatusFailure(
          context,
          'toolbox.crypto.clipboard.copy_failed',
        );
        return false;
      case ToolboxClipboardWriteStatus.indeterminate:
        _showClipboardStatusFailure(
          context,
          'toolbox.crypto.clipboard.copy_indeterminate',
        );
        return false;
    }
  }

  Future<bool> copyWithConsent({
    required BuildContext context,
    required String text,
    required ToolboxClipboardContentClass contentClass,
    Duration? ttl,
    bool allowOtpSessionRemember = false,
    bool Function()? isCurrent,
  }) async {
    final grant = await requestGrant(
      context: context,
      contentClass: contentClass,
      ttl: ttl,
      allowOtpSessionRemember: allowOtpSessionRemember,
      isCurrent: isCurrent,
    );
    if (grant == null || !context.mounted) {
      return false;
    }
    return commitGrant(
      context: context,
      grant: grant,
      text: text,
      isCurrent: isCurrent,
    );
  }

  Future<bool> copyAfterRiskConfirmation({
    required BuildContext context,
    required String text,
    required ToolboxClipboardContentClass contentClass,
    Duration? ttl,
    bool Function()? isCurrent,
  }) async {
    final grant = await requestGrant(
      context: context,
      contentClass: contentClass,
      ttl: ttl,
      riskAlreadyConfirmed: true,
      isCurrent: isCurrent,
    );
    if (grant == null || !context.mounted) {
      return false;
    }
    return commitGrant(
      context: context,
      grant: grant,
      text: text,
      isCurrent: isCurrent,
    );
  }

  /// Cancels pending dialogs/probes/writes and OTP session consent without
  /// revoking a committed lease. The latter must survive the normal mobile
  /// switch to a destination app until its displayed TTL expires.
  void invalidatePendingFlows() {
    _generation += 1;
    _otpRiskAcceptedForSession = false;
    final cancellation = _activeFlowCancellation;
    if (cancellation != null && !cancellation.value) {
      cancellation.value = true;
    }
  }

  /// Explicit result clearing revokes only this coordinator's last ownership
  /// handle. A later copy from another page or application is preserved.
  void clear() {
    invalidatePendingFlows();
    final ownership = _ownedClipboard;
    _ownedClipboard = null;
    if (ownership != null) {
      unawaited(_client.clearOwned(ownership));
    }
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    WidgetsBinding.instance.removeObserver(this);
    invalidatePendingFlows();
    // Route disposal often happens because the user switched to the paste
    // destination. The bounded global lease remains governed by its TTL.
    _ownedClipboard = null;
  }
}

Future<_SensitiveClipboardRiskDecision> _showSensitiveClipboardRiskDialog(
  BuildContext context, {
  required Duration ttl,
  required bool allowOtpSessionRemember,
  required ValueListenable<bool> cancellation,
}) async {
  return await showDialog<_SensitiveClipboardRiskDecision>(
        context: context,
        barrierDismissible: false,
        builder: (dialogContext) => _ClipboardConfirmationDialog(
          dialogKey: const ValueKey<String>('crypto_clipboard_risk_dialog'),
          cancelKey: const ValueKey<String>('crypto_clipboard_risk_cancel'),
          continueKey: const ValueKey<String>('crypto_clipboard_risk_continue'),
          titleKey: 'toolbox.crypto.clipboard.risk_title',
          bodyKey: 'toolbox.crypto.clipboard.risk_body',
          continueTextKey: 'toolbox.crypto.clipboard.risk_continue',
          bodyParams: <String, Object?>{'seconds': ttl.inSeconds.toString()},
          allowRememberForSession: allowOtpSessionRemember,
          cancellation: cancellation,
        ),
      ) ??
      const _SensitiveClipboardRiskDecision.cancelled();
}

Future<bool> _showOrdinaryClipboardFallbackDialog(
  BuildContext context, {
  required Duration ttl,
  required ValueListenable<bool> cancellation,
}) async {
  final decision = await showDialog<_SensitiveClipboardRiskDecision>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => _ClipboardConfirmationDialog(
      dialogKey: const ValueKey<String>('crypto_clipboard_fallback_dialog'),
      cancelKey: const ValueKey<String>('crypto_clipboard_fallback_cancel'),
      continueKey: const ValueKey<String>('crypto_clipboard_fallback_continue'),
      titleKey: 'toolbox.crypto.clipboard.fallback_title',
      bodyKey: 'toolbox.crypto.clipboard.fallback_body',
      continueTextKey: 'toolbox.crypto.clipboard.fallback_continue',
      bodyParams: <String, Object?>{'seconds': ttl.inSeconds.toString()},
      cancellation: cancellation,
    ),
  );
  return decision?.confirmed == true;
}

class _ClipboardConfirmationDialog extends StatefulWidget {
  const _ClipboardConfirmationDialog({
    required this.dialogKey,
    required this.cancelKey,
    required this.continueKey,
    required this.titleKey,
    required this.bodyKey,
    required this.continueTextKey,
    required this.bodyParams,
    required this.cancellation,
    this.allowRememberForSession = false,
  });

  final Key dialogKey;
  final Key cancelKey;
  final Key continueKey;
  final String titleKey;
  final String bodyKey;
  final String continueTextKey;
  final Map<String, Object?> bodyParams;
  final ValueListenable<bool> cancellation;
  final bool allowRememberForSession;

  @override
  State<_ClipboardConfirmationDialog> createState() =>
      _ClipboardConfirmationDialogState();
}

class _ClipboardConfirmationDialogState
    extends State<_ClipboardConfirmationDialog>
    with WidgetsBindingObserver {
  bool _rememberForSession = false;
  bool _closed = false;
  NavigatorState? _navigator;
  ModalRoute<Object?>? _route;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.cancellation.addListener(_handleCancellation);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final lifecycleState = WidgetsBinding.instance.lifecycleState;
      if (mounted &&
          (widget.cancellation.value ||
              lifecycleState != null &&
                  lifecycleState != AppLifecycleState.resumed)) {
        _close(const _SensitiveClipboardRiskDecision.cancelled(), force: true);
      }
    });
  }

  @override
  void dispose() {
    widget.cancellation.removeListener(_handleCancellation);
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _navigator = Navigator.of(context);
    _route = ModalRoute.of(context);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) {
      _close(const _SensitiveClipboardRiskDecision.cancelled(), force: true);
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (mounted &&
        event.viewId == View.of(context).viewId &&
        event.state == ui.ViewFocusState.unfocused) {
      _close(const _SensitiveClipboardRiskDecision.cancelled(), force: true);
    }
  }

  void _handleCancellation() {
    if (widget.cancellation.value) {
      _close(const _SensitiveClipboardRiskDecision.cancelled(), force: true);
    }
  }

  void _close(_SensitiveClipboardRiskDecision result, {bool force = false}) {
    if (_closed || !mounted) {
      return;
    }
    _closed = true;
    final navigator = _navigator;
    final route = _route;
    if (navigator == null || route == null || !route.isActive) {
      return;
    }
    if (force) {
      navigator.removeRoute(route);
      return;
    }
    navigator.pop(result);
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: false,
      child: AlertDialog(
        key: widget.dialogKey,
        title: Text(cryptoToolText(context, widget.titleKey)),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                cryptoToolText(
                  context,
                  widget.bodyKey,
                  params: widget.bodyParams,
                ),
              ),
              if (widget.allowRememberForSession) ...<Widget>[
                const SizedBox(height: 12),
                CheckboxListTile(
                  key: const ValueKey<String>(
                    'crypto_clipboard_otp_remember_session',
                  ),
                  contentPadding: EdgeInsets.zero,
                  controlAffinity: ListTileControlAffinity.leading,
                  value: _rememberForSession,
                  onChanged: (value) =>
                      setState(() => _rememberForSession = value ?? false),
                  title: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.clipboard.otp_remember_session',
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
        actions: <Widget>[
          SizedBox(
            height: ToolboxUiTokens.editActionSize,
            child: TextButton(
              key: widget.cancelKey,
              onPressed: () =>
                  _close(const _SensitiveClipboardRiskDecision.cancelled()),
              child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
            ),
          ),
          SizedBox(
            height: ToolboxUiTokens.editActionSize,
            child: FilledButton(
              key: widget.continueKey,
              onPressed: () => _close(
                _SensitiveClipboardRiskDecision(
                  confirmed: true,
                  rememberForSession: _rememberForSession,
                ),
              ),
              child: Text(cryptoToolText(context, widget.continueTextKey)),
            ),
          ),
        ],
      ),
    );
  }
}

void _showClipboardResourceFailure(
  BuildContext context,
  ToolboxSecureClipboardException error,
  SensitiveClipboardGrant grant,
) {
  final key = switch (error.code) {
    ToolboxSecureClipboardErrorCode.textTooLarge =>
      'toolbox.crypto.clipboard.too_large',
    ToolboxSecureClipboardErrorCode.malformedUnicode =>
      'toolbox.crypto.clipboard.malformed_text',
    ToolboxSecureClipboardErrorCode.invalidTtl =>
      'toolbox.crypto.clipboard.invalid_ttl',
    ToolboxSecureClipboardErrorCode.emptyText =>
      'toolbox.crypto.clipboard.empty_text',
  };
  _showClipboardStatusFailure(
    context,
    key,
    params: <String, Object?>{
      'limit': (grant.capabilities.maximumUtf8Bytes ~/ 1024).toString(),
    },
  );
}

void _showClipboardStatusFailure(
  BuildContext context,
  String key, {
  Map<String, Object?>? params,
}) {
  ScaffoldMessenger.maybeOf(context)?.showSnackBar(
    SnackBar(content: Text(cryptoToolText(context, key, params: params))),
  );
}

@visibleForTesting
Widget buildSensitiveClipboardHarnessForTesting({
  required ToolboxSecureClipboardClient client,
  ToolboxClipboardContentClass contentClass =
      ToolboxClipboardContentClass.credential,
  bool allowOtpSessionRemember = false,
  Duration ttl = const Duration(seconds: sensitiveClipboardClearSeconds),
  String text = 'clipboard-test-secret',
}) {
  return _SensitiveClipboardHarness(
    client: client,
    contentClass: contentClass,
    allowOtpSessionRemember: allowOtpSessionRemember,
    ttl: ttl,
    text: text,
  );
}

class _SensitiveClipboardHarness extends StatefulWidget {
  const _SensitiveClipboardHarness({
    required this.client,
    required this.contentClass,
    required this.allowOtpSessionRemember,
    required this.ttl,
    required this.text,
  });

  final ToolboxSecureClipboardClient client;
  final ToolboxClipboardContentClass contentClass;
  final bool allowOtpSessionRemember;
  final Duration ttl;
  final String text;

  @override
  State<_SensitiveClipboardHarness> createState() =>
      _SensitiveClipboardHarnessState();
}

class _SensitiveClipboardHarnessState
    extends State<_SensitiveClipboardHarness> {
  late final SensitiveClipboardCoordinator _coordinator =
      SensitiveClipboardCoordinator(ttl: widget.ttl, client: widget.client);
  int _copies = 0;

  @override
  void dispose() {
    _coordinator.dispose();
    unawaited(widget.client.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Column(
        children: <Widget>[
          FilledButton(
            key: const ValueKey<String>('crypto_clipboard_test_copy'),
            onPressed: () async {
              final copied = await _coordinator.copyWithConsent(
                context: context,
                text: widget.text,
                contentClass: widget.contentClass,
                allowOtpSessionRemember: widget.allowOtpSessionRemember,
              );
              if (copied && mounted) {
                setState(() => _copies += 1);
              }
            },
            child: const Text('copy'),
          ),
          Text(
            '$_copies',
            key: const ValueKey<String>('crypto_clipboard_test_count'),
          ),
          if (_copies > 0)
            Text(
              '${_coordinator.lastCopySeconds}',
              key: const ValueKey('crypto_clipboard_test_ttl'),
            ),
        ],
      ),
    );
  }
}
