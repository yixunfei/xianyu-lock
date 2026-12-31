import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../services/password_vault_v1/password_vault_v1_import.dart';
import '../../shared/crypto_tool_widgets.dart';

enum _ImportField { title, username, url, hint, notes, password }

Future<PasswordVaultV1ImportMapping?> showPasswordVaultV1ImportDialog(
  BuildContext context, {
  required String fileName,
  required PasswordVaultV1ImportPlan plan,
  required PasswordVaultV1ImportPreview initialPreview,
  ValueListenable<bool>? sessionActive,
}) {
  return showDialog<PasswordVaultV1ImportMapping>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _PasswordVaultV1ImportDialog(
      fileName: fileName,
      plan: plan,
      initialPreview: initialPreview,
      sessionActive: sessionActive,
    ),
  );
}

final class _PasswordVaultV1ImportDialog extends StatefulWidget {
  const _PasswordVaultV1ImportDialog({
    required this.fileName,
    required this.plan,
    required this.initialPreview,
    this.sessionActive,
  });

  final String fileName;
  final PasswordVaultV1ImportPlan plan;
  final PasswordVaultV1ImportPreview initialPreview;
  final ValueListenable<bool>? sessionActive;

  @override
  State<_PasswordVaultV1ImportDialog> createState() =>
      _PasswordVaultV1ImportDialogState();
}

final class _PasswordVaultV1ImportDialogState
    extends State<_PasswordVaultV1ImportDialog> {
  late PasswordVaultV1ImportPreview _preview = widget.initialPreview;
  late PasswordVaultV1ImportMapping _mapping = widget.initialPreview.mapping;
  Object? _previewError;
  bool _previewing = false;
  bool _closeScheduled = false;

  @override
  void initState() {
    super.initState();
    widget.sessionActive?.addListener(_handleSessionState);
    _handleSessionState();
  }

  @override
  void dispose() {
    widget.sessionActive?.removeListener(_handleSessionState);
    super.dispose();
  }

  void _handleSessionState() {
    if (widget.sessionActive?.value != false || _closeScheduled) return;
    if (mounted) {
      setState(() => _previewing = false);
    } else {
      _previewing = false;
    }
    _closeScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) Navigator.of(context).maybePop();
    });
  }

  @override
  Widget build(BuildContext context) {
    return PopScope<void>(
      canPop: !_previewing,
      child: AlertDialog(
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_plain_import_title',
          ),
        ),
        content: SizedBox(
          width: 760,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(
                  widget.fileName,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                const SizedBox(height: 6),
                Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.v1_plain_import_body',
                  ),
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                const SizedBox(height: 16),
                if (_previewing) const LinearProgressIndicator(),
                AbsorbPointer(
                  absorbing: _previewing,
                  child: _buildMapping(context),
                ),
                const SizedBox(height: 16),
                _buildSummary(context),
                if (_preview.rows.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 12),
                  _buildPreview(context),
                ],
                if (_previewError != null) ...<Widget>[
                  const SizedBox(height: 12),
                  Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_plain_import_mapping_invalid',
                    ),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(context).pop(),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
            ),
          ),
          FilledButton.icon(
            onPressed:
                !_previewing &&
                    _previewError == null &&
                    _mapping.hasPassword &&
                    _preview.usableRows > 0
                ? () => Navigator.of(context).pop(_mapping)
                : null,
            icon: const Icon(Icons.lock_rounded),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_plain_import_action',
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMapping(BuildContext context) {
    final fields = <(String, int, ValueChanged<int>)>[
      (
        'toolbox.crypto.password_vault.v1_plain_import_title_column',
        _mapping.titleColumn,
        (value) => _assignColumn(_ImportField.title, value),
      ),
      (
        'toolbox.crypto.password_vault.v1_plain_import_username_column',
        _mapping.usernameColumn,
        (value) => _assignColumn(_ImportField.username, value),
      ),
      (
        'toolbox.crypto.password_vault.v1_plain_import_url_column',
        _mapping.urlColumn,
        (value) => _assignColumn(_ImportField.url, value),
      ),
      (
        'toolbox.crypto.password_vault.v1_plain_import_hint_column',
        _mapping.hintColumn,
        (value) => _assignColumn(_ImportField.hint, value),
      ),
      (
        'toolbox.crypto.password_vault.v1_plain_import_notes_column',
        _mapping.notesColumn,
        (value) => _assignColumn(_ImportField.notes, value),
      ),
      (
        'toolbox.crypto.password_vault.v1_plain_import_password_column',
        _mapping.passwordColumn,
        (value) => _assignColumn(_ImportField.password, value),
      ),
    ];
    return LayoutBuilder(
      builder: (context, constraints) {
        final width = constraints.maxWidth < 620
            ? constraints.maxWidth
            : (constraints.maxWidth - 12) / 2;
        return Wrap(
          spacing: 12,
          runSpacing: 12,
          children: fields
              .map(
                (field) => SizedBox(
                  width: width,
                  child: _columnDropdown(
                    context: context,
                    labelKey: field.$1,
                    value: field.$2,
                    onChanged: field.$3,
                    required: field.$1.endsWith('password_column'),
                  ),
                ),
              )
              .toList(growable: false),
        );
      },
    );
  }

  Widget _columnDropdown({
    required BuildContext context,
    required String labelKey,
    required int value,
    required ValueChanged<int> onChanged,
    required bool required,
  }) {
    return DropdownButtonFormField<int>(
      initialValue: value,
      key: ValueKey<(String, int)>((labelKey, value)),
      isExpanded: true,
      decoration: InputDecoration(labelText: cryptoToolText(context, labelKey)),
      items: <DropdownMenuItem<int>>[
        DropdownMenuItem<int>(
          value: -1,
          child: Text(
            cryptoToolText(
              context,
              required
                  ? 'toolbox.crypto.password_vault.v1_plain_import_select_column'
                  : 'toolbox.crypto.password_vault.v1_plain_import_not_mapped',
            ),
          ),
        ),
        ...List<DropdownMenuItem<int>>.generate(
          _preview.headers.length,
          (index) => DropdownMenuItem<int>(
            value: index,
            child: Text(
              _preview.headers[index].isEmpty
                  ? '#${index + 1}'
                  : _preview.headers[index],
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ),
      ],
      onChanged: (selected) {
        if (selected != null) {
          onChanged(selected);
        }
      },
    );
  }

  Widget _buildSummary(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        Chip(
          avatar: const Icon(Icons.table_rows_rounded, size: 18),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_plain_import_total',
              params: <String, Object?>{'count': _preview.totalRows},
            ),
          ),
        ),
        Chip(
          avatar: const Icon(Icons.check_circle_outline_rounded, size: 18),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_plain_import_usable',
              params: <String, Object?>{'count': _preview.usableRows},
            ),
          ),
        ),
        if (_preview.invalidRows > 0)
          Chip(
            avatar: const Icon(Icons.warning_amber_rounded, size: 18),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_plain_import_invalid',
                params: <String, Object?>{'count': _preview.invalidRows},
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildPreview(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_plain_import_preview',
          ),
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        ..._preview.rows
            .take(5)
            .map(
              (row) => Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    border: Border.all(color: Theme.of(context).dividerColor),
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: ListTile(
                    dense: true,
                    leading: const Icon(Icons.vpn_key_outlined),
                    title: Text(
                      row.title.isEmpty ? row.url : row.title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    subtitle: Text(
                      <String>[
                        row.username,
                        row.url,
                      ].where((value) => value.isNotEmpty).join(' · '),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ),
              ),
            ),
      ],
    );
  }

  Future<void> _assignColumn(_ImportField field, int column) async {
    if (_previewing) return;
    setState(() => _previewing = true);
    final cleared = column < 0 ? _mapping : _clearColumn(_mapping, column);
    final next = switch (field) {
      _ImportField.title => cleared.copyWith(titleColumn: column),
      _ImportField.username => cleared.copyWith(usernameColumn: column),
      _ImportField.url => cleared.copyWith(urlColumn: column),
      _ImportField.hint => cleared.copyWith(hintColumn: column),
      _ImportField.notes => cleared.copyWith(notesColumn: column),
      _ImportField.password => cleared.copyWith(passwordColumn: column),
    };
    try {
      // The native all-negative sentinel means auto-detect on the first
      // preview only. An explicit empty edit must stay empty.
      final empty = [
        next.titleColumn,
        next.usernameColumn,
        next.urlColumn,
        next.hintColumn,
        next.notesColumn,
        next.passwordColumn,
      ].every((column) => column < 0);
      final preview = empty
          ? PasswordVaultV1ImportPreview(
              delimiter: _preview.delimiter,
              source: _preview.source,
              headers: _preview.headers,
              mapping: next,
              totalRows: _preview.totalRows,
              usableRows: 0,
              invalidRows: 0,
              rows: const [],
            )
          : await widget.plan.previewAsync(next);
      if (!mounted) return;
      setState(() {
        _mapping = preview.mapping;
        _preview = preview;
        _previewError = null;
      });
    } on Object catch (error) {
      if (!mounted) return;
      setState(() {
        _mapping = next;
        _previewError = error;
      });
    } finally {
      if (mounted) setState(() => _previewing = false);
    }
  }

  PasswordVaultV1ImportMapping _clearColumn(
    PasswordVaultV1ImportMapping mapping,
    int column,
  ) {
    if (column < 0) {
      return mapping;
    }
    return PasswordVaultV1ImportMapping(
      titleColumn: mapping.titleColumn == column ? -1 : mapping.titleColumn,
      usernameColumn: mapping.usernameColumn == column
          ? -1
          : mapping.usernameColumn,
      urlColumn: mapping.urlColumn == column ? -1 : mapping.urlColumn,
      hintColumn: mapping.hintColumn == column ? -1 : mapping.hintColumn,
      notesColumn: mapping.notesColumn == column ? -1 : mapping.notesColumn,
      passwordColumn: mapping.passwordColumn == column
          ? -1
          : mapping.passwordColumn,
    );
  }
}
