import 'package:flutter/material.dart';

import '../../pages/toolbox/toolbox_ui_components.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'password_vault_v1_rollback_coordinator.dart';

final class PasswordVaultV1TrustBanner extends StatelessWidget {
  const PasswordVaultV1TrustBanner({
    required this.trust,
    this.onReanchor,
    super.key,
  });

  final PasswordVaultV1RollbackTrust trust;
  final VoidCallback? onReanchor;

  @override
  Widget build(BuildContext context) {
    final messageKey = switch (trust) {
      PasswordVaultV1RollbackTrust.degraded =>
        'toolbox.crypto.password_vault.rollback_unavailable_title',
      PasswordVaultV1RollbackTrust.readOnly =>
        'toolbox.crypto.password_vault.rollback_untrusted_read_only',
      PasswordVaultV1RollbackTrust.trusted ||
      PasswordVaultV1RollbackTrust.denied => null,
    };
    if (messageKey == null) {
      return const SizedBox.shrink();
    }
    final colors = Theme.of(context).colorScheme;
    return ToolboxSurfaceCard(
      borderColor: colors.error.withValues(alpha: 0.45),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.warning_amber_rounded, color: colors.error),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(cryptoToolText(context, messageKey)),
                if (trust == PasswordVaultV1RollbackTrust.readOnly &&
                    onReanchor != null) ...<Widget>[
                  const SizedBox(height: 8),
                  FilledButton.tonal(
                    onPressed: onReanchor,
                    child: Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.password_vault.rollback_reanchor_action',
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}
