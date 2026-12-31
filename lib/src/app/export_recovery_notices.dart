import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';

import '../core/io/selected_file_recovery.dart';
import '../i18n/app_i18n.dart';

/// Shows the exact sibling name after an interrupted save. Recovery never
/// guesses which version to keep or opens a user directory on launch.
final class ExportRecoveryNotices {
  ExportRecoveryNotices(this._navigator);

  final GlobalKey<NavigatorState> _navigator;
  StreamSubscription<SelectedFileRecovery>? _subscription;
  final _waiting = <String, SelectedFileRecovery>{};
  final _count = ValueNotifier(0);
  bool _showing = false;

  void start() {
    if (!Platform.isWindows && !Platform.isLinux && !Platform.isMacOS) return;
    _subscription = SelectedFileRecovery.retained.listen(_enqueue);
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (_subscription == null) return;
      try {
        await for (final record in SelectedFileRecovery.pending()) {
          _enqueue(record);
        }
      } on FileSystemException {
        // An unavailable receipt directory must not block application launch.
      }
    });
  }

  void dispose() {
    unawaited(_subscription?.cancel());
    _subscription = null;
    _waiting.clear();
    _count.dispose();
  }

  void _enqueue(SelectedFileRecovery record) {
    if (_subscription == null) return;
    _waiting[record.backup] = record;
    _count.value = _waiting.length;
    if (!_showing) unawaited(_showPending());
  }

  Future<void> _showPending() async {
    _showing = true;
    try {
      while (_waiting.isNotEmpty) {
        final context = _navigator.currentState?.overlay?.context;
        if (context == null || !context.mounted) return;
        var page = 0;
        final dismissed = await showDialog<SelectedFileRecovery>(
          context: context,
          builder: (context) => ValueListenableBuilder<int>(
            valueListenable: _count,
            builder: (context, count, _) => StatefulBuilder(
              builder: (context, setState) {
                if (page >= _waiting.length) return const SizedBox.shrink();
                final record = _waiting.values.elementAt(page);
                final labels = MaterialLocalizations.of(context);
                final i18n = AppI18n(
                  Localizations.localeOf(context).languageCode,
                );
                final original = record.original.replaceAll(
                  RegExp(r'[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]'),
                  '�',
                );
                return AlertDialog(
                  title: Text(i18n.t('toolbox.crypto.save.recovery_title')),
                  scrollable: true,
                  content: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (count > 1)
                        Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            IconButton(
                              tooltip: labels.previousPageTooltip,
                              onPressed: page == 0
                                  ? null
                                  : () => setState(() => page--),
                              icon: const Icon(Icons.chevron_left),
                            ),
                            Text('${page + 1} / $count'),
                            IconButton(
                              tooltip: labels.nextPageTooltip,
                              onPressed: page + 1 >= count
                                  ? null
                                  : () => setState(() => page++),
                              icon: const Icon(Icons.chevron_right),
                            ),
                          ],
                        ),
                      Text(
                        i18n.t(
                          'toolbox.crypto.save.recovery_hint',
                          params: {'name': original},
                        ),
                      ),
                      const SizedBox(height: 12),
                      Text(record.backup, textDirection: TextDirection.ltr),
                    ],
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.pop(context),
                      child: Text(i18n.t('toolbox.crypto.common.close')),
                    ),
                    TextButton(
                      onPressed: () => Navigator.pop(context, record),
                      child: Text(i18n.t('toolbox.crypto.save.forget_notice')),
                    ),
                  ],
                );
              },
            ),
          ),
        );
        if (dismissed == null || _subscription == null) return;
        await dismissed.forget();
        if (_subscription == null) return;
        _waiting.remove(dismissed.backup);
        _count.value = _waiting.length;
      }
    } finally {
      _showing = false;
    }
  }
}
