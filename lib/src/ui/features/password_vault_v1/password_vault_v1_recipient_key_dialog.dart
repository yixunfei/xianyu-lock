import 'package:flutter/material.dart';

import '../../../features/crypto_tools/infrastructure/asymmetric_key_repository.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/managed_asymmetric_key_selector.dart';

Future<ToolboxManagedAsymmetricKeySelection?>
showPasswordVaultV1RecipientKeyDialog(
  BuildContext context, {
  required ToolboxManagedKeyPurpose purpose,
  required String titleKey,
  required String bodyKey,
  required String actionKey,
  ToolboxAsymmetricKeyRepository? repository,
  VoidCallback? onManageKeys,
}) => showDialog<ToolboxManagedAsymmetricKeySelection>(
  context: context,
  barrierDismissible: false,
  builder: (_) => _PasswordVaultV1RecipientKeyDialog(
    purpose: purpose,
    titleKey: titleKey,
    bodyKey: bodyKey,
    actionKey: actionKey,
    repository: repository,
    onManageKeys: onManageKeys,
  ),
);

final class _PasswordVaultV1RecipientKeyDialog extends StatefulWidget {
  const _PasswordVaultV1RecipientKeyDialog({
    required this.purpose,
    required this.titleKey,
    required this.bodyKey,
    required this.actionKey,
    required this.repository,
    required this.onManageKeys,
  });

  final ToolboxManagedKeyPurpose purpose;
  final String titleKey;
  final String bodyKey;
  final String actionKey;
  final ToolboxAsymmetricKeyRepository? repository;
  final VoidCallback? onManageKeys;

  @override
  State<_PasswordVaultV1RecipientKeyDialog> createState() =>
      _PasswordVaultV1RecipientKeyDialogState();
}

final class _PasswordVaultV1RecipientKeyDialogState
    extends State<_PasswordVaultV1RecipientKeyDialog> {
  ToolboxManagedAsymmetricKeySelection? _selection;

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const ValueKey<String>('password_vault_v1_recipient_key_dialog'),
      title: Text(cryptoToolText(context, widget.titleKey)),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 580),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(cryptoToolText(context, widget.bodyKey)),
              const SizedBox(height: 16),
              ToolboxManagedAsymmetricKeySelector(
                purpose: widget.purpose,
                repository: widget.repository,
                showAlgorithmFilter: true,
                compactAlgorithmFilter: true,
                onManageKeys: widget.onManageKeys,
                onChanged: (selection) {
                  if (mounted) {
                    setState(() => _selection = selection);
                  }
                },
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
        ),
        FilledButton(
          key: const ValueKey<String>(
            'password_vault_v1_recipient_key_confirm',
          ),
          onPressed: _selection == null
              ? null
              : () => Navigator.of(context).pop(_selection),
          child: Text(cryptoToolText(context, widget.actionKey)),
        ),
      ],
    );
  }
}
