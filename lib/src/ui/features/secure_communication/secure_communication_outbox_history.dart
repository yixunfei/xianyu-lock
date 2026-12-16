import '../../../i18n/app_i18n.dart';

import 'dart:async';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/domain/outbox_history.dart';

class SecureCommunicationOutboxHistoryDialog extends StatefulWidget {
  const SecureCommunicationOutboxHistoryDialog({super.key, required this.load});

  final Future<SecureCommunicationOutboxPage> Function(int before) load;

  @override
  State<SecureCommunicationOutboxHistoryDialog> createState() =>
      _HistoryState();
}

class _HistoryState extends State<SecureCommunicationOutboxHistoryDialog> {
  final _cursors = <int>[0];
  SecureCommunicationOutboxPage? _page;
  bool _loading = true;
  bool _failed = false;

  @override
  void initState() {
    super.initState();
    unawaited(_load(List.of(_cursors)));
  }

  Future<void> _load(List<int> cursors) async {
    setState(() {
      _loading = true;
      _failed = false;
      _page = null;
      _cursors
        ..clear()
        ..addAll(cursors);
    });
    try {
      final page = await widget.load(cursors.last);
      if (!mounted) return;
      setState(() {
        _page = page;
      });
    } on Object {
      if (mounted) setState(() => _failed = true);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      AppI18n(
        Localizations.localeOf(context).languageCode,
      ).t('toolbox.crypto.secure_communication.outbox_history.outbox_history'),
    ),
    content: SizedBox(
      width: 560,
      height: (MediaQuery.sizeOf(context).height * 0.55).clamp(120.0, 480.0),
      child: _content(),
    ),
    actions: [
      IconButton(
        tooltip: AppI18n(Localizations.localeOf(context).languageCode)
            .t('toolbox.crypto.common.refresh'),
        onPressed: _loading ? null : () => _load([0]),
        icon: const Icon(Icons.refresh),
      ),
      IconButton(
        tooltip: AppI18n(
          Localizations.localeOf(context).languageCode,
        ).t('toolbox.crypto.secure_communication.outbox_history.newer_records'),
        onPressed: _loading || _cursors.length == 1
            ? null
            : () => _load(_cursors.sublist(0, _cursors.length - 1)),
        icon: const Icon(Icons.arrow_upward),
      ),
      IconButton(
        tooltip: AppI18n(
          Localizations.localeOf(context).languageCode,
        ).t('toolbox.crypto.secure_communication.outbox_history.older_records'),
        onPressed: _loading || _page?.nextBefore == null
            ? null
            : () => _load([..._cursors, _page!.nextBefore!]),
        icon: const Icon(Icons.arrow_downward),
      ),
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: Text(
          AppI18n(Localizations.localeOf(context).languageCode)
              .t('toolbox.crypto.common.close'),
        ),
      ),
    ],
  );

  Widget _content() {
    if (_loading) return const Center(child: CircularProgressIndicator());
    if (_failed) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.outbox_history.history_unavailable',
              ),
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 12),
            TextButton.icon(
              onPressed: () => _load(List.of(_cursors)),
              icon: const Icon(Icons.refresh),
              label: Text(
                AppI18n(Localizations.localeOf(context).languageCode)
                    .t('cipher_vault.settings.secure_keyboard.signal.retry'),
              ),
            ),
          ],
        ),
      );
    }
    if (_page!.entries.isEmpty) {
      return Center(
        child: Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.outbox_history.no_outbox_records',
          ),
        ),
      );
    }
    // Epoch update requests are short-lived control artifacts. They remain in
    // the native outbox for exact command recovery, but must not be replayed
    // from the history UI after the epoch may have advanced.
    final visible = _page!.entries
        .where((entry) => entry.operation != 16)
        .toList();
    if (visible.isEmpty) {
      return Center(
        child: Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.outbox_history.no_outbox_records',
          ),
        ),
      );
    }
    return ListView.separated(
      key: ValueKey(_cursors.last),
      itemCount: visible.length,
      separatorBuilder: (_, _) => const Divider(height: 1),
      itemBuilder: (context, index) => _entry(visible[index]),
    );
  }

  Widget _entry(SecureCommunicationOutboxEntry entry) => ListTile(
    contentPadding: const EdgeInsets.symmetric(horizontal: 4, vertical: 6),
    title: Text('${_kind(entry.kind)}  #${entry.sequence}'),
    subtitle: Text(
      '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.outbox_history.local_record')} ${_timestamp(entry.recordedAt)}\n'
      '${entry.byteLength} B',
    ),
    trailing: const Icon(Icons.arrow_downward, size: 20),
    onTap: () => Navigator.pop(context, entry),
  );

  String _kind(String kind) => switch (kind) {
    'bootstrap' => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.outbox_history.session_bootstrap'),
    'bootstrapAck' => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.outbox_history.bootstrap_acknowledgement',
    ),
    'message' => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.outbox_history.message'),
    'commit' => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.outbox_history.key_rotation'),
    'commitAck' => AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.outbox_history.rotation_acknowledgement',
    ),
    'updateRequest' => AppI18n(
      Localizations.localeOf(context).languageCode,
    ).t('toolbox.crypto.secure_communication.artifact.updateRequest'),
    _ => throw StateError('Invalid outbox kind'),
  };

  String _timestamp(DateTime value) {
    final local = value.toLocal();
    String two(int part) => part.toString().padLeft(2, '0');
    return '${local.year}-${two(local.month)}-${two(local.day)} '
        '${two(local.hour)}:${two(local.minute)}:${two(local.second)}';
  }
}
