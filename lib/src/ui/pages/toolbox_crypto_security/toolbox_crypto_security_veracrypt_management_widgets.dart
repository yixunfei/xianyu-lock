import '../../features/veracrypt/veracrypt_page_dependencies.dart';
import '../../features/veracrypt/veracrypt_page_base.dart';
import '../../features/veracrypt/veracrypt_management_admission.dart';

enum VeraCryptManagementSelectionKind { none, file, directory }

@immutable
final class VeraCryptManagementViewModel {
  const VeraCryptManagementViewModel({
    required this.canWriteContainer,
    this.containerReady = true,
    this.busy = false,
    this.selectionKind = VeraCryptManagementSelectionKind.none,
    this.selectionName,
    this.selectionReadOnly = false,
    this.admissionFailure,
    this.status,
    this.pendingMutationCount = 0,
  }) : assert(
         selectionKind == VeraCryptManagementSelectionKind.none ||
             selectionName != null,
         'A selected file or directory must have a display name.',
       );

  final bool canWriteContainer;
  final bool containerReady;
  final bool busy;
  final VeraCryptManagementSelectionKind selectionKind;
  final String? selectionName;
  final bool selectionReadOnly;
  final VeraCryptManagementAdmissionFailure? admissionFailure;
  final String? status;
  final int pendingMutationCount;

  bool get hasSelection =>
      selectionKind != VeraCryptManagementSelectionKind.none;

  bool get canManageContainer =>
      canWriteContainer && containerReady && !busy && pendingMutationCount == 0;

  bool get canManageSelection =>
      canManageContainer && hasSelection && !selectionReadOnly;
}

@immutable
final class VeraCryptManagementCallbacks {
  const VeraCryptManagementCallbacks({
    required this.onImportFiles,
    required this.onImportFolder,
    required this.onCreateFolder,
    required this.onRename,
    required this.onMove,
    required this.onReplace,
    required this.onDelete,
    this.onAcknowledgePending,
  });

  final VoidCallback onImportFiles;
  final VoidCallback onImportFolder;
  final VoidCallback onCreateFolder;
  final VoidCallback onRename;
  final VoidCallback onMove;
  final VoidCallback onReplace;
  final VoidCallback onDelete;
  final VoidCallback? onAcknowledgePending;
}

mixin VeraCryptManagementPanelBuilder<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  Widget veraCryptBuildManagementPanel() {
    final selected = veraCryptFsSelectedEntry;
    return VeraCryptManagementPanel(
      viewModel: VeraCryptManagementViewModel(
        canWriteContainer: veraCryptCanWriteSelectedContainer,
        containerReady:
            veraCryptFsDirectoryIndex != null &&
            veraCryptFsClusterStack.isNotEmpty,
        busy: veraCryptManagementBusy,
        selectionKind: selected == null
            ? VeraCryptManagementSelectionKind.none
            : selected.isDirectory
            ? VeraCryptManagementSelectionKind.directory
            : VeraCryptManagementSelectionKind.file,
        selectionName: selected?.displayName,
        selectionReadOnly: selected?.isReadOnly ?? false,
        admissionFailure: veraCryptManagementAdmissionFailure,
        status: veraCryptManagementStatus,
        pendingMutationCount: veraCryptPendingMutationCount,
      ),
      callbacks: VeraCryptManagementCallbacks(
        onImportFiles: veraCryptImportFiles,
        onImportFolder: veraCryptImportFolder,
        onCreateFolder: veraCryptCreateFolder,
        onRename: veraCryptRenameSelectedEntry,
        onMove: veraCryptMoveSelectedEntry,
        onReplace: veraCryptReplaceSelectedFile,
        onDelete: veraCryptDeleteSelectedEntry,
        onAcknowledgePending: veraCryptAcknowledgePendingMutations,
      ),
    );
  }
}

final class VeraCryptManagementPanel extends StatelessWidget {
  const VeraCryptManagementPanel({
    super.key,
    required this.viewModel,
    required this.callbacks,
  });

  final VeraCryptManagementViewModel viewModel;
  final VeraCryptManagementCallbacks callbacks;

  @override
  Widget build(BuildContext context) {
    return CryptoToolSettingsPanel(
      key: const ValueKey<String>('crypto_veracrypt_management_panel'),
      title: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.section_subtitle',
      ),
      children: <Widget>[
        if (!viewModel.canWriteContainer) _buildReadOnlyNotice(context),
        if (!viewModel.canWriteContainer) const SizedBox(height: 12),
        _buildSelectionSummary(context),
        if (viewModel.status != null) ...<Widget>[
          const SizedBox(height: 12),
          _buildStatus(context),
        ],
        if (viewModel.pendingMutationCount > 0) ...<Widget>[
          const SizedBox(height: 12),
          _buildPendingMutationNotice(context),
        ],
        const SizedBox(height: 12),
        _buildActionWrap(context),
      ],
    );
  }

  Widget _buildStatus(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      key: const ValueKey<String>('crypto_veracrypt_management_status'),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: colors.surfaceContainerHighest.withValues(alpha: 0.46),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Text(viewModel.status!),
    );
  }

  Widget _buildPendingMutationNotice(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      key: const ValueKey<String>('crypto_veracrypt_management_pending_notice'),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: colors.errorContainer.withValues(alpha: 0.58),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colors.error.withValues(alpha: 0.34)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.management.pending_notice',
              params: <String, Object?>{
                'count': viewModel.pendingMutationCount,
              },
            ),
          ),
          const SizedBox(height: 8),
          OutlinedButton.icon(
            key: const ValueKey<String>(
              'crypto_veracrypt_management_pending_ack_button',
            ),
            onPressed: viewModel.busy ? null : callbacks.onAcknowledgePending,
            icon: const Icon(Icons.fact_check_outlined),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.management.pending_ack_action',
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildReadOnlyNotice(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      key: const ValueKey<String>(
        'crypto_veracrypt_management_read_only_notice',
      ),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: colors.secondaryContainer.withValues(alpha: 0.52),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colors.secondary.withValues(alpha: 0.32)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.lock_outline_rounded, color: colors.secondary),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                viewModel.admissionFailure?.l10nKey ??
                    'toolbox.crypto.veracrypt.management.read_only',
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSelectionSummary(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final selectionKind = viewModel.selectionKind;
    final icon = switch (selectionKind) {
      VeraCryptManagementSelectionKind.file => Icons.insert_drive_file_outlined,
      VeraCryptManagementSelectionKind.directory => Icons.folder_outlined,
      VeraCryptManagementSelectionKind.none => Icons.touch_app_outlined,
    };
    final label = switch (selectionKind) {
      VeraCryptManagementSelectionKind.file => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.selected_file',
        params: <String, Object?>{'name': viewModel.selectionName},
      ),
      VeraCryptManagementSelectionKind.directory => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.selected_directory',
        params: <String, Object?>{'name': viewModel.selectionName},
      ),
      VeraCryptManagementSelectionKind.none => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.no_selection',
      ),
    };
    return Container(
      key: const ValueKey<String>(
        'crypto_veracrypt_management_selection_summary',
      ),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: colors.surfaceContainerHighest.withValues(alpha: 0.48),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, color: colors.primary),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(label, style: theme.textTheme.bodyMedium),
                if (viewModel.selectionReadOnly) ...<Widget>[
                  const SizedBox(height: 4),
                  Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.veracrypt.management.selection_read_only',
                    ),
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: colors.error,
                    ),
                  ),
                ],
                if (selectionKind ==
                    VeraCryptManagementSelectionKind.directory) ...<Widget>[
                  const SizedBox(height: 4),
                  Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.veracrypt.management.directory_delete_warning',
                    ),
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: colors.error,
                    ),
                  ),
                ],
              ],
            ),
          ),
          if (viewModel.busy) ...<Widget>[
            const SizedBox(width: 8),
            const SizedBox.square(
              key: ValueKey<String>(
                'crypto_veracrypt_management_busy_indicator',
              ),
              dimension: 18,
              child: CircularProgressIndicator(strokeWidth: 2),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildActionWrap(BuildContext context) {
    final canManageContainer = viewModel.canManageContainer;
    final canManageSelection = viewModel.canManageSelection;
    final isFile =
        viewModel.selectionKind == VeraCryptManagementSelectionKind.file;
    final actions = <_VeraCryptManagementAction>[
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_import_files_button',
        labelKey: 'toolbox.crypto.veracrypt.management.import_files',
        icon: Icons.file_upload_outlined,
        onPressed: canManageContainer ? callbacks.onImportFiles : null,
      ),
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_import_folder_button',
        labelKey: 'toolbox.crypto.veracrypt.management.import_folder',
        icon: Icons.drive_folder_upload_outlined,
        onPressed: canManageContainer ? callbacks.onImportFolder : null,
      ),
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_create_folder_button',
        labelKey: 'toolbox.crypto.veracrypt.management.create_folder',
        icon: Icons.create_new_folder_outlined,
        onPressed: canManageContainer ? callbacks.onCreateFolder : null,
      ),
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_rename_button',
        labelKey: 'toolbox.crypto.veracrypt.management.rename',
        icon: Icons.drive_file_rename_outline,
        onPressed: canManageSelection ? callbacks.onRename : null,
      ),
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_move_button',
        labelKey: 'toolbox.crypto.veracrypt.management.move',
        icon: Icons.drive_file_move_outline,
        onPressed: canManageSelection ? callbacks.onMove : null,
      ),
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_replace_button',
        labelKey: 'toolbox.crypto.veracrypt.management.replace',
        icon: Icons.find_replace_rounded,
        onPressed: canManageSelection && isFile ? callbacks.onReplace : null,
      ),
      _VeraCryptManagementAction(
        keyName: 'crypto_veracrypt_management_delete_button',
        labelKey: 'toolbox.crypto.veracrypt.management.delete',
        icon: Icons.delete_forever_outlined,
        onPressed: canManageSelection ? callbacks.onDelete : null,
        dangerous: true,
      ),
    ];
    return LayoutBuilder(
      builder: (context, constraints) {
        final maxButtonWidth = constraints.maxWidth.isFinite
            ? constraints.maxWidth
            : 360.0;
        return Wrap(
          spacing: 8,
          runSpacing: 8,
          children: actions
              .map(
                (action) => ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: maxButtonWidth),
                  child: action.build(context),
                ),
              )
              .toList(growable: false),
        );
      },
    );
  }
}

final class _VeraCryptManagementAction {
  const _VeraCryptManagementAction({
    required this.keyName,
    required this.labelKey,
    required this.icon,
    required this.onPressed,
    this.dangerous = false,
  });

  final String keyName;
  final String labelKey;
  final IconData icon;
  final VoidCallback? onPressed;
  final bool dangerous;

  Widget build(BuildContext context) {
    final dangerColor = Theme.of(context).colorScheme.error;
    return OutlinedButton.icon(
      key: ValueKey<String>(keyName),
      onPressed: onPressed,
      style: dangerous
          ? OutlinedButton.styleFrom(
              foregroundColor: dangerColor,
              side: BorderSide(color: dangerColor.withValues(alpha: 0.64)),
            )
          : null,
      icon: Icon(icon),
      label: Text(cryptoToolText(context, labelKey)),
    );
  }
}
