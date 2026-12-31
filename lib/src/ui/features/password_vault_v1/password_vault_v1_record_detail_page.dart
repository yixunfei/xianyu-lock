import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../services/password_vault_v1/password_vault_v1_models.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import '../../shared/crypto_tool_widgets.dart';

enum PasswordVaultV1RecordDetailAction { edit, delete }

/// Displays authenticated metadata in Flutter while password reveal and copy
/// remain delegated to platform-native secure surfaces.
final class PasswordVaultV1RecordDetailPage extends StatefulWidget {
  const PasswordVaultV1RecordDetailPage({
    required this.record,
    required this.viewLabel,
    required this.sessionActive,
    required this.onReveal,
    required this.onCopy,
    this.onEdit,
    this.onDelete,
    this.onActivity,
    super.key,
  });

  final PasswordVaultV1RecordMetadata record;
  final String viewLabel;
  final ValueListenable<bool> sessionActive;
  final Future<void> Function() onReveal;
  final Future<void> Function() onCopy;
  final Future<void> Function()? onEdit;
  final Future<bool> Function()? onDelete;
  final VoidCallback? onActivity;

  @override
  State<PasswordVaultV1RecordDetailPage> createState() =>
      _PasswordVaultV1RecordDetailPageState();
}

class _PasswordVaultV1RecordDetailPageState
    extends State<PasswordVaultV1RecordDetailPage> {
  bool _nativeActionBusy = false;
  bool _closeScheduled = false;

  @override
  void initState() {
    super.initState();
    widget.sessionActive.addListener(_handleSessionState);
    _handleSessionState();
  }

  @override
  void didUpdateWidget(PasswordVaultV1RecordDetailPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sessionActive != widget.sessionActive) {
      oldWidget.sessionActive.removeListener(_handleSessionState);
      widget.sessionActive.addListener(_handleSessionState);
      _handleSessionState();
    }
  }

  @override
  void dispose() {
    widget.sessionActive.removeListener(_handleSessionState);
    super.dispose();
  }

  void _handleSessionState() {
    if (widget.sessionActive.value || _closeScheduled) {
      return;
    }
    _closeScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        final route = ModalRoute.of(context);
        if (route != null && route.isActive && !route.isFirst) {
          route.navigator?.removeRoute(route);
        }
      }
    });
    WidgetsBinding.instance.scheduleFrame();
  }

  @override
  Widget build(BuildContext context) {
    final record = widget.record;
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => widget.onActivity?.call(),
      child: Scaffold(
        key: const ValueKey<String>('password_vault_v1_record_detail_page'),
        appBar: AppBar(
          title: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_detail_title',
            ),
          ),
          actions: <Widget>[
            IconButton(
              key: const ValueKey<String>('password_vault_v1_detail_edit_top'),
              tooltip: cryptoToolText(
                context,
                'toolbox.crypto.password_vault.edit_entry',
              ),
              onPressed: _nativeActionBusy ? null : _edit,
              icon: const Icon(Icons.edit_outlined),
            ),
          ],
        ),
        body: SafeArea(
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 820),
              child: ListView(
                padding: const EdgeInsets.fromLTRB(20, 16, 20, 28),
                children: <Widget>[
                  _buildIdentityHeader(context, record),
                  const SizedBox(height: 18),
                  _buildMetadata(context, record),
                  const SizedBox(height: 14),
                  _buildPasswordActions(context),
                  const SizedBox(height: 20),
                  _buildManagementActions(context),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildIdentityHeader(
    BuildContext context,
    PasswordVaultV1RecordMetadata record,
  ) {
    final theme = Theme.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CircleAvatar(
          radius: 25,
          backgroundColor: theme.colorScheme.primaryContainer,
          foregroundColor: theme.colorScheme.onPrimaryContainer,
          child: const Icon(Icons.vpn_key_outlined),
        ),
        const SizedBox(width: 14),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                record.displayLabel,
                key: const ValueKey<String>(
                  'password_vault_v1_detail_identity',
                ),
                style: theme.textTheme.headlineSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              if (record.hasUsername) ...<Widget>[
                const SizedBox(height: 4),
                Text(
                  record.username,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodyLarge?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildMetadata(
    BuildContext context,
    PasswordVaultV1RecordMetadata record,
  ) {
    final fields = <Widget>[
      if (record.hasUsername)
        _DetailField(
          fieldKey: 'password_vault_v1_detail_username',
          icon: Icons.person_outline_rounded,
          label: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_record_username',
          ),
          value: record.username,
          selectable: false,
        ),
      if (record.hasUrl)
        _DetailField(
          fieldKey: 'password_vault_v1_detail_url',
          icon: Icons.link_rounded,
          label: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_record_url',
          ),
          value: record.url,
          selectable: false,
        ),
      if (record.hasHint)
        _DetailField(
          fieldKey: 'password_vault_v1_detail_hint',
          icon: Icons.lightbulb_outline_rounded,
          label: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_record_hint',
          ),
          value: record.hint,
          selectable: false,
        ),
      if (record.hasNotes)
        _DetailField(
          fieldKey: 'password_vault_v1_detail_notes',
          icon: Icons.notes_rounded,
          label: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_record_notes',
          ),
          value: record.notes,
          selectable: false,
        ),
    ];
    return ToolboxSurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          ...fields,
          if (fields.isNotEmpty) const Divider(height: 28),
          _DetailField(
            fieldKey: 'password_vault_v1_detail_created',
            icon: Icons.event_available_outlined,
            label: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_created_at',
            ),
            value: _formatTimestamp(context, record.createdAt),
          ),
          _DetailField(
            fieldKey: 'password_vault_v1_detail_updated',
            icon: Icons.update_rounded,
            label: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_updated_at',
            ),
            value: _formatTimestamp(context, record.updatedAt),
          ),
          _DetailField(
            fieldKey: 'password_vault_v1_detail_view',
            icon: Icons.visibility_outlined,
            label: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_detail_view',
            ),
            value: widget.viewLabel,
            last: true,
          ),
        ],
      ),
    );
  }

  Widget _buildPasswordActions(BuildContext context) {
    final theme = Theme.of(context);
    return ToolboxSurfaceCard(
      color: theme.colorScheme.surfaceContainerLow,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.password_rounded, color: theme.colorScheme.primary),
              const SizedBox(width: 10),
              Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.password_label',
                ),
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_detail_security_note',
            ),
            style: theme.textTheme.bodySmall,
          ),
          const SizedBox(height: 14),
          Wrap(
            spacing: 10,
            runSpacing: 10,
            children: <Widget>[
              FilledButton.icon(
                key: const ValueKey<String>('password_vault_v1_detail_reveal'),
                onPressed: _nativeActionBusy
                    ? null
                    : () => _runNativeAction(widget.onReveal),
                icon: const Icon(Icons.visibility_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.v1_reveal_native',
                  ),
                ),
              ),
              OutlinedButton.icon(
                key: const ValueKey<String>('password_vault_v1_detail_copy'),
                onPressed: _nativeActionBusy
                    ? null
                    : () => _runNativeAction(widget.onCopy),
                icon: const Icon(Icons.content_copy_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.copy_password',
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildManagementActions(BuildContext context) {
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      alignment: WrapAlignment.end,
      children: <Widget>[
        OutlinedButton.icon(
          key: const ValueKey<String>('password_vault_v1_detail_edit'),
          onPressed: _nativeActionBusy ? null : _edit,
          icon: const Icon(Icons.edit_outlined),
          label: Text(
            cryptoToolText(context, 'toolbox.crypto.password_vault.edit_entry'),
          ),
        ),
        TextButton.icon(
          key: const ValueKey<String>('password_vault_v1_detail_delete'),
          style: TextButton.styleFrom(
            foregroundColor: Theme.of(context).colorScheme.error,
          ),
          onPressed: _nativeActionBusy ? null : _delete,
          icon: const Icon(Icons.delete_outline_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.delete_entry',
            ),
          ),
        ),
      ],
    );
  }

  String _formatTimestamp(BuildContext context, DateTime timestamp) {
    final local = timestamp.toLocal();
    final localizations = MaterialLocalizations.of(context);
    final date = localizations.formatFullDate(local);
    final time = localizations.formatTimeOfDay(
      TimeOfDay.fromDateTime(local),
      alwaysUse24HourFormat: MediaQuery.alwaysUse24HourFormatOf(context),
    );
    return '$date $time';
  }

  Future<void> _runNativeAction(Future<void> Function() action) async {
    if (_nativeActionBusy || !widget.sessionActive.value) {
      return;
    }
    setState(() => _nativeActionBusy = true);
    try {
      await action();
    } finally {
      if (mounted) {
        setState(() => _nativeActionBusy = false);
      }
    }
  }

  Future<void> _edit() async {
    if (!widget.sessionActive.value) return;
    if (widget.onEdit == null) {
      Navigator.of(context).pop(PasswordVaultV1RecordDetailAction.edit);
      return;
    }
    await widget.onEdit!();
  }

  Future<void> _delete() async {
    if (!widget.sessionActive.value) return;
    if (widget.onDelete == null) {
      Navigator.of(context).pop(PasswordVaultV1RecordDetailAction.delete);
      return;
    }
    if (await widget.onDelete!() &&
        mounted &&
        widget.sessionActive.value &&
        ModalRoute.of(context)?.isCurrent == true) {
      Navigator.of(context).pop();
    }
  }
}

final class _DetailField extends StatelessWidget {
  const _DetailField({
    required this.fieldKey,
    required this.icon,
    required this.label,
    required this.value,
    this.last = false,
    this.selectable = true,
  });

  final String fieldKey;
  final IconData icon;
  final String label;
  final String value;
  final bool last;
  final bool selectable;

  @override
  Widget build(BuildContext context) {
    return Padding(
      key: ValueKey<String>(fieldKey),
      padding: EdgeInsets.only(bottom: last ? 0 : 16),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 20, color: Theme.of(context).colorScheme.primary),
          const SizedBox(width: 11),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(label, style: Theme.of(context).textTheme.labelMedium),
                const SizedBox(height: 4),
                selectable ? SelectableText(value) : Text(value),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
