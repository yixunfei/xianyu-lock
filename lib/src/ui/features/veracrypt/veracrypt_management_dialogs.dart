import 'veracrypt_page_dependencies.dart';

Future<String?> showVeraCryptManagementNameDialog({
  required BuildContext context,
  required String titleKey,
  required String actionKey,
  String initialValue = '',
}) {
  return showDialog<String>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _VeraCryptManagementNameDialog(
      titleKey: titleKey,
      actionKey: actionKey,
      initialValue: initialValue,
    ),
  );
}

Future<ToolboxVeraCryptNameConflictPolicy?>
showVeraCryptManagementConflictDialog(BuildContext context) {
  return showDialog<ToolboxVeraCryptNameConflictPolicy>(
    context: context,
    builder: (_) => const _VeraCryptManagementConflictDialog(),
  );
}

Future<ToolboxVeraCryptDirectoryIndexNode?> showVeraCryptManagementMoveDialog({
  required BuildContext context,
  required List<ToolboxVeraCryptDirectoryIndexNode> directories,
}) {
  return showDialog<ToolboxVeraCryptDirectoryIndexNode>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _VeraCryptManagementMoveDialog(directories: directories),
  );
}

Future<bool> showVeraCryptManagementDeleteDialog({
  required BuildContext context,
  required String name,
  required bool directory,
  required bool recursive,
}) async {
  return await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _VeraCryptManagementDeleteDialog(
          name: name,
          directory: directory,
          recursive: recursive,
        ),
      ) ??
      false;
}

Future<bool> showVeraCryptPendingMutationAcknowledgementDialog({
  required BuildContext context,
  required int operationCount,
}) async {
  return await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _VeraCryptPendingMutationAcknowledgementDialog(
          operationCount: operationCount,
        ),
      ) ??
      false;
}

final class _VeraCryptManagementNameDialog extends StatefulWidget {
  const _VeraCryptManagementNameDialog({
    required this.titleKey,
    required this.actionKey,
    required this.initialValue,
  });

  final String titleKey;
  final String actionKey;
  final String initialValue;

  @override
  State<_VeraCryptManagementNameDialog> createState() =>
      _VeraCryptManagementNameDialogState();
}

final class _VeraCryptManagementNameDialogState
    extends State<_VeraCryptManagementNameDialog> {
  late final TextEditingController _controller = TextEditingController(
    text: widget.initialValue,
  );

  bool get _valid => _isPlausibleFatName(_controller.text);

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(cryptoToolText(context, widget.titleKey)),
      content: TextField(
        key: const ValueKey<String>('veracrypt_management_name_input'),
        controller: _controller,
        autofocus: true,
        maxLength: 255,
        onChanged: (_) => setState(() {}),
        onSubmitted: (_) => _submit(),
        decoration: InputDecoration(
          labelText: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.management.name_label',
          ),
          errorText: _controller.text.isEmpty || _valid
              ? null
              : cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.management.invalid_name',
                ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(cryptoToolText(context, 'toolbox.crypto.common.cancel')),
        ),
        FilledButton(
          key: const ValueKey<String>('veracrypt_management_name_confirm'),
          onPressed: _valid ? _submit : null,
          child: Text(cryptoToolText(context, widget.actionKey)),
        ),
      ],
    );
  }

  void _submit() {
    if (_valid) {
      Navigator.of(context).pop(_controller.text);
    }
  }
}

final class _VeraCryptManagementConflictDialog extends StatelessWidget {
  const _VeraCryptManagementConflictDialog();

  @override
  Widget build(BuildContext context) {
    return SimpleDialog(
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.management.conflict_title',
        ),
      ),
      children: <Widget>[
        _option(
          context,
          ToolboxVeraCryptNameConflictPolicy.replace,
          'toolbox.crypto.veracrypt.management.conflict_replace',
        ),
        _option(
          context,
          ToolboxVeraCryptNameConflictPolicy.skip,
          'toolbox.crypto.veracrypt.management.conflict_skip',
        ),
        _option(
          context,
          ToolboxVeraCryptNameConflictPolicy.keepBoth,
          'toolbox.crypto.veracrypt.management.conflict_keep_both',
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 4),
          child: TextButton(
            onPressed: () => Navigator.of(context).pop(),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.common.cancel'),
            ),
          ),
        ),
      ],
    );
  }

  Widget _option(
    BuildContext context,
    ToolboxVeraCryptNameConflictPolicy policy,
    String key,
  ) {
    return SimpleDialogOption(
      onPressed: () => Navigator.of(context).pop(policy),
      child: Text(cryptoToolText(context, key)),
    );
  }
}

final class _VeraCryptManagementMoveDialog extends StatefulWidget {
  const _VeraCryptManagementMoveDialog({required this.directories});

  final List<ToolboxVeraCryptDirectoryIndexNode> directories;

  @override
  State<_VeraCryptManagementMoveDialog> createState() =>
      _VeraCryptManagementMoveDialogState();
}

final class _VeraCryptManagementMoveDialogState
    extends State<_VeraCryptManagementMoveDialog> {
  final TextEditingController _filter = TextEditingController();
  ToolboxVeraCryptDirectoryIndexNode? _selected;

  @override
  void dispose() {
    _filter.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final query = _filter.text.trim().toUpperCase();
    final visible = widget.directories
        .where((node) {
          if (query.isEmpty) {
            return true;
          }
          return _directoryLabel(context, node).toUpperCase().contains(query);
        })
        .toList(growable: false);
    return AlertDialog(
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.management.move_title',
        ),
      ),
      content: SizedBox(
        width: 520,
        height: 420,
        child: Column(
          children: <Widget>[
            TextField(
              key: const ValueKey<String>('veracrypt_management_move_filter'),
              controller: _filter,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                prefixIcon: const Icon(Icons.search_rounded),
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.management.move_filter',
                ),
              ),
            ),
            const SizedBox(height: 8),
            Expanded(
              child: visible.isEmpty
                  ? Center(
                      child: Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.veracrypt.management.move_empty',
                        ),
                      ),
                    )
                  : RadioGroup<int>(
                      groupValue: _selected?.directoryCluster,
                      onChanged: (cluster) => setState(() {
                        _selected = visible.firstWhere(
                          (node) => node.directoryCluster == cluster,
                        );
                      }),
                      child: ListView.builder(
                        itemCount: visible.length,
                        itemBuilder: (context, index) {
                          final node = visible[index];
                          return RadioListTile<int>(
                            value: node.directoryCluster,
                            title: Text(_directoryLabel(context, node)),
                          );
                        },
                      ),
                    ),
            ),
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(cryptoToolText(context, 'toolbox.crypto.common.cancel')),
        ),
        FilledButton(
          onPressed: _selected == null
              ? null
              : () => Navigator.of(context).pop(_selected),
          child: Text(
            cryptoToolText(context, 'toolbox.crypto.veracrypt.management.move'),
          ),
        ),
      ],
    );
  }
}

final class _VeraCryptManagementDeleteDialog extends StatefulWidget {
  const _VeraCryptManagementDeleteDialog({
    required this.name,
    required this.directory,
    required this.recursive,
  });

  final String name;
  final bool directory;
  final bool recursive;

  @override
  State<_VeraCryptManagementDeleteDialog> createState() =>
      _VeraCryptManagementDeleteDialogState();
}

final class _VeraCryptManagementDeleteDialogState
    extends State<_VeraCryptManagementDeleteDialog> {
  bool _recursiveConfirmed = false;

  bool get _canDelete => !widget.recursive || _recursiveConfirmed;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return AlertDialog(
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.management.delete_title',
        ),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(
              context,
              widget.directory
                  ? 'toolbox.crypto.veracrypt.management.delete_directory_note'
                  : 'toolbox.crypto.veracrypt.management.delete_file_note',
              params: <String, Object?>{'name': widget.name},
            ),
          ),
          if (widget.recursive) ...<Widget>[
            const SizedBox(height: 12),
            CheckboxListTile(
              key: const ValueKey<String>(
                'veracrypt_management_recursive_confirm',
              ),
              contentPadding: EdgeInsets.zero,
              value: _recursiveConfirmed,
              onChanged: (value) =>
                  setState(() => _recursiveConfirmed = value ?? false),
              title: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.management.delete_recursive_confirm',
                ),
                style: TextStyle(color: colors.error),
              ),
            ),
          ],
          const SizedBox(height: 8),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.management.logical_delete_note',
            ),
            style: TextStyle(color: colors.onSurfaceVariant),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(cryptoToolText(context, 'toolbox.crypto.common.cancel')),
        ),
        FilledButton(
          style: FilledButton.styleFrom(
            backgroundColor: colors.error,
            foregroundColor: colors.onError,
          ),
          onPressed: _canDelete ? () => Navigator.of(context).pop(true) : null,
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.management.delete',
            ),
          ),
        ),
      ],
    );
  }
}

final class _VeraCryptPendingMutationAcknowledgementDialog
    extends StatefulWidget {
  const _VeraCryptPendingMutationAcknowledgementDialog({
    required this.operationCount,
  });

  final int operationCount;

  @override
  State<_VeraCryptPendingMutationAcknowledgementDialog> createState() =>
      _VeraCryptPendingMutationAcknowledgementDialogState();
}

final class _VeraCryptPendingMutationAcknowledgementDialogState
    extends State<_VeraCryptPendingMutationAcknowledgementDialog> {
  bool _confirmed = false;

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.management.pending_title',
        ),
      ),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.management.pending_ack_note',
              params: <String, Object?>{'count': widget.operationCount},
            ),
          ),
          CheckboxListTile(
            key: const ValueKey<String>(
              'veracrypt_management_pending_ack_confirm',
            ),
            contentPadding: EdgeInsets.zero,
            value: _confirmed,
            onChanged: (value) => setState(() => _confirmed = value ?? false),
            title: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.management.pending_ack_checkbox',
              ),
            ),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(false),
          child: Text(cryptoToolText(context, 'toolbox.crypto.common.cancel')),
        ),
        FilledButton(
          onPressed: _confirmed ? () => Navigator.of(context).pop(true) : null,
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.management.pending_ack_action',
            ),
          ),
        ),
      ],
    );
  }
}

String _directoryLabel(
  BuildContext context,
  ToolboxVeraCryptDirectoryIndexNode node,
) {
  if (node.isRoot) {
    return cryptoToolText(
      context,
      'toolbox.crypto.veracrypt.fs.breadcrumb_root',
    );
  }
  return '/${node.pathSegments.join('/')}';
}

bool _isPlausibleFatName(String value) {
  return value.isNotEmpty &&
      value == value.trim() &&
      value != '.' &&
      value != '..' &&
      value.length <= 255 &&
      !value.contains(RegExp(r'[\x00-\x1f<>:"/\\|?*]'));
}
