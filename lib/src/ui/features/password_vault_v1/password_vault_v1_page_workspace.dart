import '../../shared/crypto_local_search.dart';
import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_record_list.dart';
import 'password_vault_v1_data_entry_session_panel.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageWorkspace<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  Widget passwordVaultV1BuildWorkspace(BuildContext context) {
    final visibleRecords = queryPasswordVaultV1Records(
      records: passwordVaultV1Records,
      query: passwordVaultV1RecordQuery,
      sort: passwordVaultV1RecordSort,
    );
    return PasswordVaultV1ResponsiveWorkspaceLayout(
      recordsFirst: !passwordVaultV1DataEntrySessionActive,
      summary: passwordVaultV1BuildWorkspaceSummary(context),
      records: passwordVaultV1BuildWorkspaceRecords(context, visibleRecords),
    );
  }

  Widget passwordVaultV1BuildWorkspaceSummary(BuildContext context) {
    final entry = passwordVaultV1ActiveEntry!;
    return passwordVaultV1SectionCard(
      context: context,
      title: entry.displayName,
      icon: Icons.lock_open_rounded,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: passwordVaultV1BuildWorkspaceChips(context),
          ),
          const SizedBox(height: 12),
          passwordVaultV1BuildDataEntrySessionPanel(context),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: passwordVaultV1BuildWorkspaceActions(context, entry),
          ),
          if (passwordVaultV1ActiveView == PasswordVaultV1View.primary &&
              !passwordVaultV1ActiveBiometricBindingEnrolled)
            _bindingRecoveryHint(
              context,
              passwordVaultV1BiometricBindings[entry.vaultId],
              passwordVaultV1SecuritySettings.secretAccessMode,
            ),
        ],
      ),
    );
  }

  Widget passwordVaultV1BuildDataEntrySessionPanel(BuildContext context) {
    final active = passwordVaultV1DataEntrySessionActive;
    return PasswordVaultV1DataEntrySessionPanel(
      active: active,
      remaining: passwordVaultV1DataEntrySessionController.remaining,
      enabled:
          !passwordVaultV1Busy &&
          (active ||
              passwordVaultV1RollbackTrust ==
                  PasswordVaultV1RollbackTrust.trusted),
      onStart: passwordVaultV1StartDataEntrySession,
      onEnd: () => passwordVaultV1EndDataEntrySession(announce: true),
    );
  }

  List<Widget> passwordVaultV1BuildWorkspaceChips(BuildContext context) =>
      <Widget>[
        Chip(label: Text(passwordVaultV1ViewLabel(context))),
        Chip(
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_record_count',
              params: <String, Object?>{'count': passwordVaultV1Records.length},
            ),
          ),
        ),
        Chip(
          avatar: const Icon(Icons.memory_rounded, size: 18),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.workspace_kdf',
              params: <String, Object?>{
                'memory': passwordVaultV1ActiveKdf.memoryKib ~/ 1024,
                'iterations': passwordVaultV1ActiveKdf.iterations,
                'parallelism': passwordVaultV1ActiveKdf.parallelism,
              },
            ),
          ),
        ),
        Chip(
          avatar: const Icon(Icons.enhanced_encryption_rounded, size: 18),
          label: Text(passwordVaultV1CryptoSuiteLabel(context)),
        ),
      ];

  String passwordVaultV1CryptoSuiteLabel(BuildContext context) =>
      passwordVaultV1ActiveCryptoSuite.stages
          .map(
            (stage) => cryptoToolText(context, switch (stage) {
              CryptoNativeAeadAlgorithm.aes256Gcm =>
                'toolbox.crypto.algorithm.aes_gcm',
              CryptoNativeAeadAlgorithm.xchacha20Poly1305 =>
                'toolbox.crypto.algorithm.xchacha20_poly1305',
              CryptoNativeAeadAlgorithm.camellia256Gcm =>
                'toolbox.crypto.algorithm.camellia_gcm',
              CryptoNativeAeadAlgorithm.twofish256Gcm =>
                'toolbox.crypto.algorithm.twofish_gcm',
              CryptoNativeAeadAlgorithm.serpent256Gcm =>
                'toolbox.crypto.algorithm.serpent_gcm',
              CryptoNativeAeadAlgorithm.kuznyechikGcm =>
                'toolbox.crypto.algorithm.kuznyechik_gcm',
              CryptoNativeAeadAlgorithm.sm4Gcm =>
                'toolbox.crypto.algorithm.sm4_gcm',
            }),
          )
          .join(' → ');

  List<Widget> passwordVaultV1BuildWorkspaceActions(
    BuildContext context,
    PasswordVaultV1LocalEntry entry,
  ) => <Widget>[
    OutlinedButton.icon(
      onPressed: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
          ? null
          : () => passwordVaultV1EditVaultMetadata(entry),
      icon: const Icon(Icons.drive_file_rename_outline_rounded),
      label: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_edit_metadata',
        ),
      ),
    ),
    PasswordVaultV1ExportButton(
      busy: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive,
      onPressed: passwordVaultV1ExportActiveEncryptedVault,
    ),
    PasswordVaultV1ShareButton(
      busy: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive,
      onPressed: passwordVaultV1ShareActiveEncryptedVault,
    ),
    OutlinedButton.icon(
      key: const ValueKey<String>('password_vault_v1_plain_import'),
      onPressed: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
          ? null
          : passwordVaultV1ImportPlainRecords,
      icon: const Icon(Icons.table_view_rounded),
      label: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_plain_import_button',
        ),
      ),
    ),
    OutlinedButton.icon(
      key: const ValueKey<String>('password_vault_v1_security_settings'),
      onPressed:
          passwordVaultV1Busy ||
              passwordVaultV1DataEntrySessionActive ||
              passwordVaultV1ActiveView != PasswordVaultV1View.primary
          ? null
          : passwordVaultV1ShowSecuritySettings,
      icon: const Icon(Icons.security_rounded),
      label: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_security_settings',
        ),
      ),
    ),
    OutlinedButton.icon(
      onPressed: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
          ? null
          : passwordVaultV1ActiveView != PasswordVaultV1View.primary
          ? null
          : passwordVaultV1ChangeCredential,
      icon: const Icon(Icons.password_rounded),
      label: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_change_credential',
        ),
      ),
    ),
    if (passwordVaultV1BiometricStrongBindingAvailable)
      OutlinedButton.icon(
        key: const ValueKey<String>('password_vault_v1_manage_biometric'),
        onPressed:
            passwordVaultV1Busy ||
                passwordVaultV1DataEntrySessionActive ||
                passwordVaultV1RollbackTrust !=
                    PasswordVaultV1RollbackTrust.trusted
            ? null
            : passwordVaultV1ManageActiveBiometricBinding,
        icon: const Icon(Icons.fingerprint_rounded),
        label: Text(
          cryptoToolText(
            context,
            passwordVaultV1ActiveBiometricBindingEnrolled
                ? 'toolbox.crypto.password_vault.biometric_disable_title'
                : 'toolbox.crypto.password_vault.biometric_gate_label',
          ),
        ),
      ),
    if (passwordVaultV1ActiveView == PasswordVaultV1View.primary)
      OutlinedButton.icon(
        onPressed: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
            ? null
            : passwordVaultV1DeleteActiveVault,
        icon: const Icon(Icons.delete_forever_outlined),
        label: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_delete_vault',
          ),
        ),
      ),
  ];

  Widget passwordVaultV1BuildWorkspaceRecords(
    BuildContext context,
    List<PasswordVaultV1RecordMetadata> visibleRecords,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        passwordVaultV1BuildRecordQueryBar(context),
        const SizedBox(height: 12),
        passwordVaultV1BuildRecordResults(context, visibleRecords),
      ],
    );
  }

  Widget passwordVaultV1BuildRecordResults(
    BuildContext context,
    List<PasswordVaultV1RecordMetadata> visibleRecords,
  ) {
    if (passwordVaultV1Records.isEmpty || visibleRecords.isEmpty) {
      return passwordVaultV1SectionCard(
        context: context,
        titleKey: 'toolbox.crypto.password_vault.entries_title',
        icon: passwordVaultV1Records.isEmpty
            ? Icons.vpn_key_outlined
            : Icons.search_off_rounded,
        child: Text(
          cryptoToolText(
            context,
            passwordVaultV1Records.isEmpty
                ? 'toolbox.crypto.password_vault.v1_no_records'
                : 'toolbox.crypto.password_vault.v1_no_matching_records',
          ),
        ),
      );
    }
    return PasswordVaultV1RecordList(
      records: visibleRecords,
      buildCard: passwordVaultV1BuildRecordCard,
    );
  }

  Widget passwordVaultV1BuildRecordQueryBar(BuildContext context) {
    return ToolboxSurfaceCard(
      child: LayoutBuilder(
        builder: (context, constraints) {
          final search = CryptoLocalSearch(
            value: passwordVaultV1RecordQuery,
            fieldKey: const ValueKey<String>('password_vault_v1_record_search'),
            labelKey: 'toolbox.crypto.password_vault.v1_search_records',
            onChanged: (value) {
              passwordVaultV1RegisterVaultActivity();
              passwordVaultV1UpdateState(
                () => passwordVaultV1RecordQuery = value,
              );
            },
          );
          final sort = DropdownButtonFormField<PasswordVaultV1RecordSort>(
            key: const ValueKey<String>('password_vault_v1_record_sort'),
            initialValue: passwordVaultV1RecordSort,
            isExpanded: true,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_sort_records',
              ),
            ),
            items: PasswordVaultV1RecordSort.values
                .map(
                  (option) => DropdownMenuItem<PasswordVaultV1RecordSort>(
                    value: option,
                    child: Text(
                      passwordVaultV1RecordSortLabel(context, option),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                )
                .toList(growable: false),
            onChanged: (value) {
              if (value != null) {
                passwordVaultV1UpdateState(
                  () => passwordVaultV1RecordSort = value,
                );
              }
            },
          );
          if (constraints.maxWidth < 600) {
            return Column(
              children: <Widget>[search, const SizedBox(height: 12), sort],
            );
          }
          return Row(
            children: <Widget>[
              Expanded(flex: 2, child: search),
              const SizedBox(width: 12),
              Expanded(child: sort),
            ],
          );
        },
      ),
    );
  }

  String passwordVaultV1RecordSortLabel(
    BuildContext context,
    PasswordVaultV1RecordSort option,
  ) => cryptoToolText(context, switch (option) {
    PasswordVaultV1RecordSort.labelAscending =>
      'toolbox.crypto.password_vault.v1_sort_record',
    PasswordVaultV1RecordSort.updatedDescending =>
      'toolbox.crypto.password_vault.v1_sort_updated',
    PasswordVaultV1RecordSort.createdDescending =>
      'toolbox.crypto.password_vault.v1_sort_created',
  });

  Widget passwordVaultV1BuildRecordCard(
    BuildContext context,
    PasswordVaultV1RecordMetadata record,
  ) {
    final theme = Theme.of(context);
    return Semantics(
      button: true,
      label: record.displayLabel,
      child: InkWell(
        key: ValueKey<String>(
          'password_vault_v1_record_${record.revision}_${record.displayLabel}',
        ),
        borderRadius: BorderRadius.circular(20),
        onTap: passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
            ? null
            : () => passwordVaultV1OpenRecordDetails(record),
        child: ToolboxSurfaceCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              passwordVaultV1BuildRecordCardHeader(context, record, theme),
              if (record.hasUsername || record.hasUrl) ...<Widget>[
                const SizedBox(height: 8),
                passwordVaultV1BuildRecordIdentity(context, record, theme),
              ],
              if (record.hasNotes) ...<Widget>[
                const SizedBox(height: 8),
                Text(
                  record.notes,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              passwordVaultV1BuildRecordButtons(context, record),
            ],
          ),
        ),
      ),
    );
  }

  Widget passwordVaultV1BuildRecordCardHeader(
    BuildContext context,
    PasswordVaultV1RecordMetadata record,
    ThemeData theme,
  ) {
    return Row(
      children: <Widget>[
        Expanded(
          child: Text(
            record.displayLabel,
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
        ),
        IconButton(
          key: const ValueKey<String>('password_vault_v1_open_record_detail'),
          tooltip: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_detail_title',
          ),
          onPressed:
              passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
              ? null
              : () => passwordVaultV1OpenRecordDetails(record),
          icon: const Icon(Icons.chevron_right_rounded),
        ),
        PopupMenuButton<String>(
          enabled:
              !passwordVaultV1Busy && !passwordVaultV1DataEntrySessionActive,
          onSelected: (action) => passwordVaultV1OnRecordAction(action, record),
          itemBuilder: (context) => passwordVaultV1RecordMenuItems(context),
        ),
      ],
    );
  }

  Widget passwordVaultV1BuildRecordIdentity(
    BuildContext context,
    PasswordVaultV1RecordMetadata record,
    ThemeData theme,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (record.hasUsername)
          _PasswordVaultV1RecordSummaryLine(
            icon: Icons.person_outline_rounded,
            value: record.username,
            style: theme.textTheme.bodyMedium,
          ),
        if (record.hasUsername && record.hasUrl) const SizedBox(height: 4),
        if (record.hasUrl)
          _PasswordVaultV1RecordSummaryLine(
            icon: Icons.link_rounded,
            value: record.url,
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
      ],
    );
  }

  Widget passwordVaultV1BuildRecordButtons(
    BuildContext context,
    PasswordVaultV1RecordMetadata record,
  ) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        FilledButton.tonalIcon(
          onPressed:
              passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
              ? null
              : () => passwordVaultV1RevealRecord(record),
          icon: const Icon(Icons.visibility_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_reveal_native',
            ),
          ),
        ),
        OutlinedButton.icon(
          onPressed:
              passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
              ? null
              : () => passwordVaultV1CopyRecord(record),
          icon: const Icon(Icons.content_copy_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.copy_password',
            ),
          ),
        ),
      ],
    );
  }

  List<PopupMenuEntry<String>> passwordVaultV1RecordMenuItems(
    BuildContext context,
  ) => <PopupMenuEntry<String>>[
    PopupMenuItem<String>(
      value: 'edit',
      child: Text(
        cryptoToolText(context, 'toolbox.crypto.password_vault.edit_entry'),
      ),
    ),
    PopupMenuItem<String>(
      value: 'delete',
      child: Text(
        cryptoToolText(context, 'toolbox.crypto.password_vault.delete_entry'),
      ),
    ),
  ];
}

final class _PasswordVaultV1RecordSummaryLine extends StatelessWidget {
  const _PasswordVaultV1RecordSummaryLine({
    required this.icon,
    required this.value,
    required this.style,
  });

  final IconData icon;
  final String value;
  final TextStyle? style;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: <Widget>[
        Icon(icon, size: 17, color: Theme.of(context).colorScheme.primary),
        const SizedBox(width: 7),
        Expanded(
          child: Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: style,
          ),
        ),
      ],
    );
  }
}

class PasswordVaultV1ResponsiveWorkspaceLayout extends StatelessWidget {
  const PasswordVaultV1ResponsiveWorkspaceLayout({
    required this.summary,
    required this.records,
    this.recordsFirst = false,
    super.key,
  });

  final Widget summary;
  final Widget records;
  final bool recordsFirst;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 768) {
          return Column(
            key: const ValueKey<String>('password_vault_v1_workspace_single'),
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: recordsFirst
                ? [records, const SizedBox(height: 12), summary]
                : [summary, const SizedBox(height: 12), records],
          );
        }
        return Row(
          key: const ValueKey<String>('password_vault_v1_workspace_split'),
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Expanded(flex: 4, child: summary),
            const SizedBox(width: 16),
            Expanded(flex: 6, child: records),
          ],
        );
      },
    );
  }
}

Widget _bindingRecoveryHint(
  BuildContext context,
  PasswordVaultBiometricBindingStatus? status,
  PasswordVaultV1SecretAccessMode mode,
) {
  if (status != PasswordVaultBiometricBindingStatus.stale &&
      status != PasswordVaultBiometricBindingStatus.unavailable &&
      mode != PasswordVaultV1SecretAccessMode.biometricOnly) {
    return const SizedBox.shrink();
  }
  return Padding(
    padding: const EdgeInsets.only(top: 12),
    child: Text(
      cryptoToolText(context, 'toolbox.crypto.password_vault.biometric_rebind'),
    ),
  );
}
