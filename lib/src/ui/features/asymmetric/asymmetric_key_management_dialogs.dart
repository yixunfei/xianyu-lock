import 'asymmetric_page_dependencies.dart';

final class AsymmetricKeyConflictResolution {
  const AsymmetricKeyConflictResolution({required this.displayName});

  final String displayName;
}

Future<String?> showAsymmetricManagedKeyPicker({
  required BuildContext context,
  required List<ToolboxAsymmetricKeyRecord> records,
  required String? selectedFingerprint,
}) {
  return showDialog<String>(
    context: context,
    builder: (dialogContext) => _AsymmetricManagedKeyPickerDialog(
      records: records,
      selectedFingerprint: selectedFingerprint,
    ),
  );
}

Future<AsymmetricKeyConflictResolution?>
showAsymmetricKeyConflictResolutionDialog({
  required BuildContext context,
  required List<ToolboxAsymmetricKeyRecord> records,
  required String conflictingName,
}) {
  return showDialog<AsymmetricKeyConflictResolution>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => _AsymmetricKeyConflictDialog(
      records: records,
      conflictingName: conflictingName,
    ),
  );
}

final class AsymmetricManagedKeySummary extends StatelessWidget {
  const AsymmetricManagedKeySummary({
    required this.record,
    required this.onSwitch,
    super.key,
  });

  final ToolboxAsymmetricKeyRecord record;
  final VoidCallback? onSwitch;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final kindKey = record.hasPrivateKey
        ? 'toolbox.crypto.asymmetric.managed_has_private'
        : 'toolbox.crypto.asymmetric.managed_public_only';
    return CryptoToolPreviewFrame(
      key: const ValueKey<String>('asymmetric_managed_key_summary'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                record.hasPrivateKey ? Icons.key_rounded : Icons.public_rounded,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.asymmetric.managed_selected_label',
                      ),
                      style: theme.textTheme.labelMedium,
                    ),
                    const SizedBox(height: 2),
                    Text(
                      record.displayName,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            '${record.algorithmDescription} · '
            '${cryptoToolText(context, kindKey)}',
            style: theme.textTheme.bodySmall,
          ),
          const SizedBox(height: 4),
          SelectableText(
            record.fingerprint,
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
              fontFamily: 'monospace',
            ),
          ),
          const SizedBox(height: 10),
          Align(
            alignment: Alignment.centerRight,
            child: OutlinedButton.icon(
              key: const ValueKey<String>(
                'asymmetric_managed_key_switch_button',
              ),
              onPressed: onSwitch,
              icon: const Icon(Icons.swap_horiz_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.managed_switch_button',
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

final class _AsymmetricManagedKeyPickerDialog extends StatefulWidget {
  const _AsymmetricManagedKeyPickerDialog({
    required this.records,
    required this.selectedFingerprint,
  });

  final List<ToolboxAsymmetricKeyRecord> records;
  final String? selectedFingerprint;

  @override
  State<_AsymmetricManagedKeyPickerDialog> createState() =>
      _AsymmetricManagedKeyPickerDialogState();
}

final class _AsymmetricManagedKeyPickerDialogState
    extends State<_AsymmetricManagedKeyPickerDialog> {
  final TextEditingController _searchController = TextEditingController();
  String _query = '';

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final visible = widget.records.where(_matchesQuery).toList(growable: false);
    final height = (MediaQuery.sizeOf(context).height - 220).clamp(
      180.0,
      520.0,
    );
    return AlertDialog(
      key: const ValueKey<String>('asymmetric_managed_key_picker_dialog'),
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.managed_select_title',
        ),
      ),
      content: SizedBox(
        width: 560,
        height: height,
        child: Column(
          children: <Widget>[
            TextField(
              key: const ValueKey<String>(
                'asymmetric_managed_key_search_field',
              ),
              controller: _searchController,
              autofocus: true,
              decoration: InputDecoration(
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.managed_search_label',
                ),
                prefixIcon: const Icon(Icons.search_rounded),
              ),
              onChanged: (value) => setState(() => _query = value),
            ),
            const SizedBox(height: 12),
            Expanded(
              child: visible.isEmpty
                  ? Center(
                      child: Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.asymmetric.managed_search_empty',
                        ),
                      ),
                    )
                  : ListView.separated(
                      itemCount: visible.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (itemContext, index) {
                        final record = visible[index];
                        return _buildRecordTile(itemContext, record);
                      },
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
      ],
    );
  }

  Widget _buildRecordTile(
    BuildContext context,
    ToolboxAsymmetricKeyRecord record,
  ) {
    final selected = record.fingerprint == widget.selectedFingerprint;
    final kindKey = record.hasPrivateKey
        ? 'toolbox.crypto.asymmetric.managed_has_private'
        : 'toolbox.crypto.asymmetric.managed_public_only';
    return ListTile(
      key: ValueKey<String>('asymmetric_managed_key_${record.fingerprint}'),
      selected: selected,
      leading: Icon(
        record.hasPrivateKey ? Icons.key_rounded : Icons.public_rounded,
      ),
      title: Text(
        record.displayName,
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
      ),
      subtitle: Text(
        '${record.algorithmDescription} · '
        '${cryptoToolText(context, kindKey)}\n'
        '${record.fingerprint.substring(0, 16)}',
      ),
      isThreeLine: true,
      trailing: selected ? const Icon(Icons.check_rounded) : null,
      onTap: () => Navigator.of(context).pop(record.fingerprint),
    );
  }

  bool _matchesQuery(ToolboxAsymmetricKeyRecord record) {
    final query = _query.trim().toLowerCase();
    if (query.isEmpty) {
      return true;
    }
    return '${record.displayName} ${record.algorithmDescription} '
            '${record.fingerprint}'
        .toLowerCase()
        .contains(query);
  }
}

final class _AsymmetricKeyConflictDialog extends StatefulWidget {
  const _AsymmetricKeyConflictDialog({
    required this.records,
    required this.conflictingName,
  });

  final List<ToolboxAsymmetricKeyRecord> records;
  final String conflictingName;

  @override
  State<_AsymmetricKeyConflictDialog> createState() =>
      _AsymmetricKeyConflictDialogState();
}

final class _AsymmetricKeyConflictDialogState
    extends State<_AsymmetricKeyConflictDialog> {
  final GlobalKey<FormState> _formKey = GlobalKey<FormState>();
  late final TextEditingController _nameController = TextEditingController(
    text: ToolboxAsymmetricKeyNamePolicy.suggest(
      widget.records,
      widget.conflictingName,
    ),
  );
  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const ValueKey<String>('asymmetric_key_name_conflict_dialog'),
      scrollable: true,
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.name_conflict_title',
        ),
      ),
      content: SizedBox(
        width: 480,
        child: Form(
          key: _formKey,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.name_conflict_message',
                  params: <String, Object?>{'name': widget.conflictingName},
                ),
              ),
              const SizedBox(height: 16),
              TextFormField(
                key: const ValueKey<String>(
                  'asymmetric_key_conflict_name_field',
                ),
                controller: _nameController,
                autofocus: true,
                maxLength: ToolboxAsymmetricKeyNamePolicy.maximumRunes,
                decoration: InputDecoration(
                  labelText: cryptoToolText(
                    context,
                    'toolbox.crypto.asymmetric.new_key_name_label',
                  ),
                ),
                validator: _validateName,
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(cryptoToolText(context, 'toolbox.crypto.common.cancel')),
        ),
        FilledButton(
          key: const ValueKey<String>(
            'asymmetric_key_conflict_continue_button',
          ),
          onPressed: _submit,
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.asymmetric.name_conflict_continue',
            ),
          ),
        ),
      ],
    );
  }

  String? _validateName(String? value) {
    final candidate = value ?? '';
    if (!ToolboxAsymmetricKeyNamePolicy.isValid(candidate)) {
      return cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.key_name_invalid',
      );
    }
    if (ToolboxAsymmetricKeyNamePolicy.conflicts(widget.records, candidate)) {
      return cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.key_name_still_conflicts',
      );
    }
    return null;
  }

  void _submit() {
    if (_formKey.currentState?.validate() != true) {
      return;
    }
    Navigator.of(context).pop(
      AsymmetricKeyConflictResolution(
        displayName: ToolboxAsymmetricKeyNamePolicy.normalize(
          _nameController.text,
        ),
      ),
    );
  }
}
