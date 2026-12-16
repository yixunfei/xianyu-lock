import 'package:flutter/material.dart';

import '../../shared/crypto_tool_widgets.dart';
import 'password_vault_v1_metadata_validation.dart';

final class PasswordVaultV1ImportMetadataDraft {
  const PasswordVaultV1ImportMetadataDraft({
    required this.displayName,
    required this.passwordHint,
  });

  final String displayName;
  final String passwordHint;
}

Future<PasswordVaultV1ImportMetadataDraft?>
showPasswordVaultV1ImportMetadataDialog(BuildContext context) =>
    showDialog<PasswordVaultV1ImportMetadataDraft>(
      context: context,
      barrierDismissible: false,
      builder: (_) => const _PasswordVaultV1ImportMetadataDialog(),
    );

final class _PasswordVaultV1ImportMetadataDialog extends StatefulWidget {
  const _PasswordVaultV1ImportMetadataDialog();

  @override
  State<_PasswordVaultV1ImportMetadataDialog> createState() =>
      _PasswordVaultV1ImportMetadataDialogState();
}

final class _PasswordVaultV1ImportMetadataDialogState
    extends State<_PasswordVaultV1ImportMetadataDialog> {
  final _formKey = GlobalKey<FormState>();
  final _nameController = TextEditingController();
  final _hintController = TextEditingController();

  @override
  void dispose() {
    _nameController.dispose();
    _hintController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    key: const ValueKey<String>('password_vault_v1_import_metadata_dialog'),
    title: Text(
      cryptoToolText(context, 'toolbox.crypto.password_vault.import_vault'),
    ),
    content: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 520),
      child: SingleChildScrollView(
        child: Form(
          key: _formKey,
          autovalidateMode: AutovalidateMode.onUserInteraction,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              TextFormField(
                key: const ValueKey<String>('password_vault_v1_import_name'),
                controller: _nameController,
                autofocus: true,
                maxLength: passwordVaultV1DisplayNameMaxLength,
                decoration: InputDecoration(
                  labelText: cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.vault_name_label',
                  ),
                ),
                validator: (value) =>
                    validatePasswordVaultV1DisplayName(context, value),
              ),
              TextFormField(
                key: const ValueKey<String>('password_vault_v1_import_hint'),
                controller: _hintController,
                maxLength: 512,
                minLines: 1,
                maxLines: 3,
                decoration: InputDecoration(
                  labelText: cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.password_hint_label',
                  ),
                  helperText: cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.password_hint_helper',
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    ),
    actions: <Widget>[
      TextButton(
        onPressed: () => Navigator.of(context).pop(),
        child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
      ),
      FilledButton(
        key: const ValueKey<String>('password_vault_v1_import_metadata_save'),
        onPressed: _submit,
        child: Text(
          cryptoToolText(context, 'toolbox.crypto.password_vault.import_vault'),
        ),
      ),
    ],
  );

  void _submit() {
    if (_formKey.currentState?.validate() != true) {
      return;
    }
    Navigator.of(context).pop(
      PasswordVaultV1ImportMetadataDraft(
        displayName: _nameController.text.trim(),
        passwordHint: _hintController.text.trim(),
      ),
    );
  }
}
