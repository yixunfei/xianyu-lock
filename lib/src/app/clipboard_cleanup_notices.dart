import 'package:flutter/material.dart';

import '../i18n/app_i18n.dart';
import '../services/toolbox_secure_clipboard.dart';

/// Cleanup can finish after the copying page has gone away or lost focus.
/// Only the need for a warning survives, never the clipboard contents.
final class ClipboardCleanupNotices with WidgetsBindingObserver {
  ClipboardCleanupNotices(
    this._navigator, {
    ToolboxSecureClipboardClient? client,
  }) : _client = client ?? toolboxSecureClipboardClient;

  final GlobalKey<NavigatorState> _navigator;
  final ToolboxSecureClipboardClient _client;
  bool _started = false;

  void start() {
    _started = true;
    WidgetsBinding.instance.addObserver(this);
    _client.cleanupUnconfirmed.addListener(_scheduleNotice);
    _scheduleNotice();
  }

  void dispose() {
    _started = false;
    WidgetsBinding.instance.removeObserver(this);
    _client.cleanupUnconfirmed.removeListener(_scheduleNotice);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _scheduleNotice();
  }

  void _scheduleNotice() {
    if (!_client.cleanupUnconfirmed.value) return;
    final binding = WidgetsBinding.instance;
    binding.addPostFrameCallback((_) {
      if (!_started ||
          !_client.cleanupUnconfirmed.value ||
          binding.lifecycleState != AppLifecycleState.resumed) {
        return;
      }
      final context = _navigator.currentState?.overlay?.context;
      if (context == null || !context.mounted) return;
      final i18n = AppI18n(Localizations.localeOf(context).languageCode);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(i18n.t('toolbox.crypto.clipboard.cleanup_unconfirmed')),
          duration: const Duration(seconds: 8),
          showCloseIcon: true,
        ),
      );
      _client.acknowledgeCleanupWarning();
    });
    binding.ensureVisualUpdate();
  }
}
