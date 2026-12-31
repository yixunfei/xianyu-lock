import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../core/crypto/strict_utf8_validation.dart';
import '../../../services/password_vault_v1/password_vault_v1_models.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'password_vault_v1_dialog_models.dart';
import 'password_vault_v1_record_input_limits.dart';

Future<PasswordVaultV1RecordDraft?> showPasswordVaultV1RecordDialog(
  BuildContext context, {
  PasswordVaultV1RecordMetadata? record,
  ValueListenable<bool>? sessionActive,
  bool allowSaveAndContinue = false,
  VoidCallback? onActivity,
  Future<bool> Function(PasswordVaultV1RecordDraft)? onSave,
}) => showDialog<PasswordVaultV1RecordDraft>(
  context: context,
  barrierDismissible: false,
  builder: (_) => _PasswordVaultV1RecordDialog(
    onActivity: onActivity,
    onSave: onSave,
    record: record,
    sessionActive: sessionActive,
    allowSaveAndContinue: allowSaveAndContinue,
  ),
);

class _PasswordVaultV1RecordDialog extends StatefulWidget {
  const _PasswordVaultV1RecordDialog({
    this.onActivity,
    this.onSave,
    required this.record,
    required this.sessionActive,
    required this.allowSaveAndContinue,
  });

  final VoidCallback? onActivity;
  final Future<bool> Function(PasswordVaultV1RecordDraft)? onSave;
  final PasswordVaultV1RecordMetadata? record;
  final ValueListenable<bool>? sessionActive;
  final bool allowSaveAndContinue;

  @override
  State<_PasswordVaultV1RecordDialog> createState() =>
      _PasswordVaultV1RecordDialogState();
}

class _PasswordVaultV1RecordDialogState
    extends State<_PasswordVaultV1RecordDialog> {
  final GlobalKey<FormState> _formKey = GlobalKey<FormState>();
  final TextEditingController _titleController = TextEditingController();
  final TextEditingController _usernameController = TextEditingController();
  final TextEditingController _urlController = TextEditingController();
  final TextEditingController _hintController = TextEditingController();
  final TextEditingController _notesController = TextEditingController();
  bool _replaceTitle = false;
  bool _replaceUsername = false;
  bool _replaceUrl = false;
  bool _replaceHint = false;
  bool _replaceNotes = false;
  bool _replaceSecret = false;
  bool _generateSecret = false;
  int _generatedSecretLength = 24;
  bool _closeScheduled = false;
  bool _saving = false;

  bool get _editing => widget.record != null;

  @override
  void initState() {
    super.initState();
    widget.onActivity?.call();
    final record = widget.record;
    widget.sessionActive?.addListener(_handleSessionState);
    _handleSessionState();
    if (record == null) {
      return;
    }
    _titleController.text = record.title;
    _usernameController.text = record.username;
    _urlController.text = record.url;
    _hintController.text = record.hint;
    _notesController.text = record.notes;
  }

  @override
  void dispose() {
    widget.sessionActive?.removeListener(_handleSessionState);
    _notesController.dispose();
    _hintController.dispose();
    _urlController.dispose();
    _usernameController.dispose();
    _titleController.dispose();
    super.dispose();
  }

  void _handleSessionState() {
    final sessionActive = widget.sessionActive;
    if (sessionActive == null || sessionActive.value || _closeScheduled) {
      return;
    }
    // Locking is an explicit security event and must override the temporary
    // save guard used to reject user back navigation.
    if (mounted) {
      setState(() => _saving = false);
    } else {
      _saving = false;
    }
    _closeScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        final navigator = Navigator.of(context);
        final route = ModalRoute.of(context);
        // A credential prompt may be above this route. Remove that prompt
        // first, then remove the editor on the next frame; never pop the
        // owning vault page as part of locking sensitive UI.
        if (route?.isCurrent != true) {
          navigator.maybePop();
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (mounted && ModalRoute.of(context)?.isCurrent == true) {
              navigator.maybePop();
            }
          });
        } else {
          navigator.maybePop();
        }
      }
    });
    WidgetsBinding.instance.scheduleFrame();
  }

  @override
  Widget build(BuildContext context) {
    return PopScope<void>(
      canPop: !_saving,
      child: Listener(
        onPointerDown: (_) => widget.onActivity?.call(),
        child: AlertDialog(
          key: const ValueKey<String>('password_vault_v1_record_dialog'),
          title: Text(
            cryptoToolText(
              context,
              _editing
                  ? 'toolbox.crypto.password_vault.editor_edit_title'
                  : 'toolbox.crypto.password_vault.editor_new_title',
            ),
          ),
          content: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 620),
            child: AbsorbPointer(
              absorbing: _saving,
              child: Form(
                key: _formKey,
                onChanged: widget.onActivity,
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      _metadataFields(),
                      const SizedBox(height: 12),
                      Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.password_vault.v1_detail_security_note',
                        ),
                      ),
                      const SizedBox(height: 8),
                      _secretOptions(),
                    ],
                  ),
                ),
              ),
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: _saving ? null : () => Navigator.of(context).pop(),
              child: Text(
                cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
              ),
            ),
            if (!_editing && widget.allowSaveAndContinue)
              OutlinedButton.icon(
                key: const ValueKey<String>(
                  'password_vault_v1_record_save_continue',
                ),
                onPressed: _saving
                    ? null
                    : () => _submit(saveAndContinue: true),
                icon: const Icon(Icons.add_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.v1_save_and_continue',
                  ),
                ),
              ),
            FilledButton(
              key: const ValueKey<String>('password_vault_v1_record_save'),
              onPressed: _saving ? null : _submit,
              child: Text(
                cryptoToolText(context, 'toolbox.crypto.password_vault.save'),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _metadataFields() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: <Widget>[
      _metadataField(
        field: 'title',
        labelKey: 'toolbox.crypto.password_vault.v1_record_title',
        controller: _titleController,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.titleUtf8Bytes,
        isRequired: true,
        onReplaceChanged: (value) => _replaceTitle = value,
        originalValue: widget.record?.title,
      ),
      const SizedBox(height: 12),
      _metadataField(
        field: 'username',
        labelKey: 'toolbox.crypto.password_vault.v1_record_username',
        controller: _usernameController,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.usernameUtf8Bytes,
        onReplaceChanged: (value) => _replaceUsername = value,
        originalValue: widget.record?.username,
      ),
      const SizedBox(height: 12),
      _metadataField(
        field: 'url',
        labelKey: 'toolbox.crypto.password_vault.v1_record_url',
        controller: _urlController,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.urlUtf8Bytes,
        keyboardType: TextInputType.url,
        onReplaceChanged: (value) => _replaceUrl = value,
        originalValue: widget.record?.url,
      ),
      const SizedBox(height: 12),
      _metadataField(
        field: 'hint',
        labelKey: 'toolbox.crypto.password_vault.v1_record_hint',
        controller: _hintController,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.hintUtf8Bytes,
        onReplaceChanged: (value) => _replaceHint = value,
        originalValue: widget.record?.hint,
      ),
      const SizedBox(height: 12),
      _metadataField(
        field: 'notes',
        labelKey: 'toolbox.crypto.password_vault.v1_record_notes',
        controller: _notesController,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.notesUtf8Bytes,
        maxLines: 4,
        onReplaceChanged: (value) => _replaceNotes = value,
        originalValue: widget.record?.notes,
      ),
    ],
  );

  Widget _metadataField({
    required String field,
    required String labelKey,
    required TextEditingController controller,
    required int maximumUtf8Bytes,
    required ValueChanged<bool> onReplaceChanged,
    required String? originalValue,
    bool isRequired = false,
    int maxLines = 1,
    TextInputType? keyboardType,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        TextFormField(
          key: ValueKey<String>('password_vault_v1_record_$field'),
          controller: controller,
          maxLines: maxLines,
          keyboardType: keyboardType,
          textInputAction: maxLines > 1
              ? TextInputAction.newline
              : TextInputAction.next,
          decoration: InputDecoration(
            labelText: cryptoToolText(context, labelKey),
          ),
          onChanged: (_) {
            onReplaceChanged(!_editing || controller.text != originalValue);
          },
          validator: (value) => _editing && value == originalValue
              ? null
              : _validateMetadataField(
                  labelKey: labelKey,
                  value: value ?? '',
                  maximumUtf8Bytes: maximumUtf8Bytes,
                  isRequired: isRequired,
                ),
        ),
      ],
    );
  }

  Widget _secretOptions() {
    final replacing = !_editing || _replaceSecret;
    return Column(
      children: <Widget>[
        if (_editing)
          SwitchListTile(
            key: const ValueKey<String>('password_vault_v1_replace_secret'),
            contentPadding: EdgeInsets.zero,
            value: _replaceSecret,
            onChanged: (value) => setState(() => _replaceSecret = value),
            title: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_replace_secret',
              ),
            ),
          ),
        if (replacing)
          SwitchListTile(
            key: const ValueKey<String>('password_vault_v1_generate_secret'),
            contentPadding: EdgeInsets.zero,
            value: _generateSecret,
            onChanged: (value) => setState(() => _generateSecret = value),
            title: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_generate_secret',
              ),
            ),
          ),
        if (replacing && _generateSecret)
          DropdownButtonFormField<int>(
            key: const ValueKey<String>(
              'password_vault_v1_generated_secret_length',
            ),
            initialValue: _generatedSecretLength,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_generated_secret_length',
              ),
            ),
            items: const <int>[16, 20, 24, 32, 48, 64]
                .map(
                  (length) => DropdownMenuItem<int>(
                    value: length,
                    child: Text('$length'),
                  ),
                )
                .toList(growable: false),
            onChanged: (value) {
              if (value != null) {
                setState(() => _generatedSecretLength = value);
              }
            },
          ),
      ],
    );
  }

  Future<void> _submit({bool saveAndContinue = false}) async {
    if (_formKey.currentState?.validate() != true) {
      return;
    }
    if (_saving) return;
    final draft = PasswordVaultV1RecordDraft(
      title: _fieldDraft(_replaceTitle, _titleController),
      username: _fieldDraft(_replaceUsername, _usernameController),
      url: _fieldDraft(_replaceUrl, _urlController),
      hint: _fieldDraft(_replaceHint, _hintController),
      notes: _fieldDraft(_replaceNotes, _notesController),
      replaceSecret: !_editing || _replaceSecret,
      generateSecret: _generateSecret,
      generatedSecretLength: _generatedSecretLength,
      saveAndContinue: saveAndContinue,
    );
    setState(() => _saving = true);
    try {
      final saved = await widget.onSave?.call(draft) ?? true;
      if (mounted && saved && (widget.sessionActive?.value ?? true)) {
        Navigator.of(context).pop(draft);
      }
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  PasswordVaultV1RecordFieldDraft _fieldDraft(
    bool replace,
    TextEditingController controller,
  ) {
    return (!_editing || replace)
        ? PasswordVaultV1RecordFieldDraft(replace: true, value: controller.text)
        : const PasswordVaultV1RecordFieldDraft.unchanged();
  }

  String? _validateMetadataField({
    required String labelKey,
    required String value,
    required int maximumUtf8Bytes,
    required bool isRequired,
  }) {
    if (isRequired && value.isEmpty) {
      return cryptoToolText(
        context,
        'toolbox.crypto.password_vault.v1_record_title_required',
      );
    }
    try {
      StrictUtf8Validation.encodedLength(value, maximumBytes: maximumUtf8Bytes);
      return null;
    } on StrictUtf8ResourceLimitException {
      return cryptoToolText(
        context,
        'toolbox.crypto.password.error_resource_text_too_large',
        params: <String, Object?>{
          'field': cryptoToolText(context, labelKey),
          'max': maximumUtf8Bytes,
        },
      );
    } on MalformedUtf16Exception {
      return cryptoToolText(context, 'toolbox.crypto.clipboard.malformed_text');
    }
  }
}
