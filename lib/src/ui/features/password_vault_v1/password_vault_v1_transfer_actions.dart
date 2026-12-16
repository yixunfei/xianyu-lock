import 'package:flutter/material.dart';

import '../../shared/crypto_tool_widgets.dart';

final class PasswordVaultV1ImportButton extends StatelessWidget {
  const PasswordVaultV1ImportButton({
    required this.busy,
    required this.onPressed,
    super.key,
  });

  final bool busy;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) => OutlinedButton.icon(
    key: const ValueKey<String>('password_vault_v1_import'),
    onPressed: busy ? null : onPressed,
    icon: const Icon(Icons.file_download_outlined),
    label: Text(
      cryptoToolText(context, 'toolbox.crypto.password_vault.import_vault'),
    ),
  );
}

final class PasswordVaultV1ExportButton extends StatelessWidget {
  const PasswordVaultV1ExportButton({
    required this.busy,
    required this.onPressed,
    super.key,
  });

  final bool busy;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) => OutlinedButton.icon(
    key: const ValueKey<String>('password_vault_v1_export'),
    onPressed: busy ? null : onPressed,
    icon: const Icon(Icons.file_upload_outlined),
    label: Text(
      cryptoToolText(context, 'toolbox.crypto.password_vault.export_vault'),
    ),
  );
}

final class PasswordVaultV1ShareButton extends StatelessWidget {
  const PasswordVaultV1ShareButton({
    required this.busy,
    required this.onPressed,
    super.key,
  });

  final bool busy;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) => OutlinedButton.icon(
    key: const ValueKey<String>('password_vault_v1_share'),
    onPressed: busy ? null : onPressed,
    icon: const Icon(Icons.share_outlined),
    label: Text(
      cryptoToolText(context, 'toolbox.crypto.password_vault.v1_share_vault'),
    ),
  );
}
