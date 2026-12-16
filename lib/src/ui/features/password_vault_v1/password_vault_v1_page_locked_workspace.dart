import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageLockedWorkspace<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  Widget passwordVaultV1BuildLockedWorkspace(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        PasswordVaultV1TrustBanner(
          trust: passwordVaultV1RollbackTrust,
          onReanchor: passwordVaultV1Busy
              ? null
              : passwordVaultV1ReanchorCurrent,
        ),
        if (passwordVaultV1RollbackTrust ==
                PasswordVaultV1RollbackTrust.degraded ||
            passwordVaultV1RollbackTrust ==
                PasswordVaultV1RollbackTrust.readOnly)
          const SizedBox(height: 12),
        passwordVaultV1SectionCard(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.local_vaults_title',
          icon: Icons.inventory_2_outlined,
          child: passwordVaultV1StorageItems.isEmpty
              ? Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.no_vaults',
                  ),
                )
              : Column(
                  children: passwordVaultV1StorageItems
                      .map(
                        (item) => passwordVaultV1BuildVaultTile(context, item),
                      )
                      .toList(growable: false),
                ),
        ),
        const SizedBox(height: 12),
        FilledButton.icon(
          key: const ValueKey<String>('password_vault_v1_create'),
          onPressed: passwordVaultV1Busy ? null : passwordVaultV1CreateVault,
          icon: const Icon(Icons.add_moderator_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.create_vault',
            ),
          ),
        ),
        const SizedBox(height: 8),
        PasswordVaultV1ImportButton(
          busy: passwordVaultV1Busy,
          onPressed: passwordVaultV1ImportEncryptedVault,
        ),
      ],
    );
  }

  Widget passwordVaultV1BuildVaultTile(
    BuildContext context,
    PasswordVaultV1CatalogStorageItem item,
  ) {
    final available =
        item.status == PasswordVaultV1LocalStorageStatus.available;
    final entry = item.entry;
    return PasswordVaultV1LockedVaultTile(
      key: ValueKey<String>('password_vault_v1_${entry.vaultId}'),
      leadingIcon: available
          ? Icons.shield_outlined
          : Icons.settings_backup_restore,
      title: entry.displayName,
      subtitle: passwordVaultV1StorageStatusLabel(context, item.status),
      actions: passwordVaultV1BuildVaultTileActions(context, item),
      onTap: passwordVaultV1VaultTilePrimaryAction(item),
    );
  }

  List<Widget> passwordVaultV1BuildVaultTileActions(
    BuildContext context,
    PasswordVaultV1CatalogStorageItem item,
  ) {
    final entry = item.entry;
    final available =
        item.status == PasswordVaultV1LocalStorageStatus.available;
    return <Widget>[
      if (entry.passwordHint.isNotEmpty)
        IconButton(
          tooltip: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.password_hint_label',
          ),
          icon: const Icon(Icons.info_outline),
          onPressed: () => showDialog<void>(
            context: context,
            builder: (context) => AlertDialog(
              title: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.password_hint_label',
                ),
              ),
              content: Text(entry.passwordHint),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(
                    MaterialLocalizations.of(context).closeButtonLabel,
                  ),
                ),
              ],
            ),
          ),
        ),
      if (available && passwordVaultV1HasBiometricBinding(entry))
        IconButton(
          key: ValueKey<String>(
            'password_vault_v1_biometric_unlock_${entry.vaultId}',
          ),
          tooltip: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.biometric_reason',
          ),
          onPressed: passwordVaultV1Busy
              ? null
              : () => passwordVaultV1UnlockVaultWithBiometrics(entry),
          icon: const Icon(Icons.fingerprint_rounded),
        ),
      IconButton.filledTonal(
        tooltip: passwordVaultV1StorageStatusLabel(context, item.status),
        onPressed: passwordVaultV1VaultTilePrimaryAction(item),
        icon: Icon(
          available
              ? Icons.lock_open_rounded
              : Icons.settings_backup_restore_rounded,
        ),
      ),
      passwordVaultV1BuildVaultTileMenu(context, item),
    ];
  }

  VoidCallback? passwordVaultV1VaultTilePrimaryAction(
    PasswordVaultV1CatalogStorageItem item,
  ) {
    if (passwordVaultV1Busy) {
      return null;
    }
    return item.status == PasswordVaultV1LocalStorageStatus.available
        ? () => passwordVaultV1UnlockVault(item.entry)
        : () => passwordVaultV1ManageRecovery(item.entry);
  }

  Widget passwordVaultV1BuildVaultTileMenu(
    BuildContext context,
    PasswordVaultV1CatalogStorageItem item,
  ) {
    final available =
        item.status == PasswordVaultV1LocalStorageStatus.available;
    return PopupMenuButton<String>(
      enabled: !passwordVaultV1Busy,
      onSelected: (action) => passwordVaultV1OnLockedVaultAction(action, item),
      itemBuilder: (context) => <PopupMenuEntry<String>>[
        PopupMenuItem<String>(
          value: 'metadata',
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_edit_metadata',
            ),
          ),
        ),
        if (item.hasRecoveryCandidates || !available)
          PopupMenuItem<String>(
            value: 'recovery',
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_manage_recovery',
              ),
            ),
          ),
        if (available)
          PopupMenuItem<String>(
            value: 'discard',
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_discard_managed_local',
              ),
            ),
          ),
      ],
    );
  }

  void passwordVaultV1OnLockedVaultAction(
    String action,
    PasswordVaultV1CatalogStorageItem item,
  ) {
    switch (action) {
      case 'metadata':
        unawaited(passwordVaultV1EditVaultMetadata(item.entry));
      case 'recovery':
        unawaited(passwordVaultV1ManageRecovery(item.entry));
      case 'discard':
        unawaited(passwordVaultV1DiscardManagedLockedVault(item));
    }
  }
}

class PasswordVaultV1LockedVaultTile extends StatelessWidget {
  const PasswordVaultV1LockedVaultTile({
    required this.leadingIcon,
    required this.title,
    required this.subtitle,
    required this.actions,
    required this.onTap,
    super.key,
  });

  final IconData leadingIcon;
  final String title;
  final String subtitle;
  final List<Widget> actions;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final details = ListTile(
          contentPadding: EdgeInsets.zero,
          leading: Icon(leadingIcon),
          title: Text(title),
          subtitle: Text(subtitle),
          onTap: onTap,
        );
        if (constraints.maxWidth < 480) {
          return Padding(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                details,
                Align(
                  alignment: AlignmentDirectional.centerEnd,
                  child: Wrap(spacing: 4, runSpacing: 4, children: actions),
                ),
              ],
            ),
          );
        }
        return Row(
          children: <Widget>[
            Expanded(child: details),
            Row(mainAxisSize: MainAxisSize.min, children: actions),
          ],
        );
      },
    );
  }
}
