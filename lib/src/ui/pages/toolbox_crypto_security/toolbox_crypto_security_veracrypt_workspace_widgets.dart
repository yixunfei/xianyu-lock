import '../../features/veracrypt/veracrypt_page_base.dart';
import '../../features/veracrypt/veracrypt_page_dependencies.dart';

final class VeraCryptWorkspacePanel extends StatelessWidget {
  const VeraCryptWorkspacePanel({
    super.key,
    required this.accent,
    required this.state,
  });

  final Color accent;
  final VeraCryptPageStateBase<VeraCryptPageConfig> state;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final manifest = state.veraCryptWorkspaceManifest;
    final selected = state.veraCryptFsSelectedEntry;
    final containerWriteUnavailable =
        state.veraCryptSelectedFilePath != null &&
        !state.veraCryptCanWriteSelectedContainer;
    final writeUnavailableReason = cryptoToolText(
      context,
      'toolbox.crypto.veracrypt.workspace.read_only_entry',
    );
    if (!state.veraCryptCanWriteSelectedContainer) {
      return CryptoToolSettingsPanel(
        title: cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.workspace.section',
        ),
        subtitle: writeUnavailableReason,
        children: <Widget>[
          _buildContainerWriteBoundaryNotice(theme, writeUnavailableReason),
        ],
      );
    }
    final canStage =
        state.veraCryptCanWriteSelectedContainer &&
        selected != null &&
        !selected.isDirectory &&
        !selected.isReadOnly &&
        state.veraCryptFsSession != null &&
        !state.veraCryptFsSession!.isClosed &&
        !state.veraCryptFsBusy &&
        !state.veraCryptFsExportBusy &&
        !state.veraCryptWorkspaceBusy;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.workspace.section',
      ),
      subtitle: cryptoToolText(
        context,
        containerWriteUnavailable
            ? 'toolbox.crypto.veracrypt.workspace.read_only_entry'
            : 'toolbox.crypto.veracrypt.workspace.section_subtitle',
      ),
      children: <Widget>[
        if (containerWriteUnavailable) ...<Widget>[
          _buildContainerWriteBoundaryNotice(theme, writeUnavailableReason),
          const SizedBox(height: 12),
        ],
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: colorScheme.tertiaryContainer.withValues(alpha: 0.36),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
              color: colorScheme.tertiary.withValues(alpha: 0.24),
            ),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(Icons.edit_note_rounded, color: colorScheme.tertiary),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.veracrypt.workspace.plaintext_warning',
                  ),
                  style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        FilledButton.icon(
          key: const ValueKey<String>(
            'crypto_veracrypt_workspace_stage_button',
          ),
          onPressed: canStage ? state.veraCryptStageSelectedForEditing : null,
          icon: state.veraCryptWorkspaceBusy
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.content_copy_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.workspace.stage_button',
            ),
          ),
        ),
        if (manifest != null) ...<Widget>[
          const SizedBox(height: 14),
          _buildManifestSummary(context, theme, manifest),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              OutlinedButton.icon(
                onPressed:
                    !state.veraCryptWorkspaceMatchesSelection() ||
                        state.veraCryptFsBusy ||
                        state.veraCryptWorkspaceBusy
                    ? null
                    : state.veraCryptDetectWorkspaceChanges,
                icon: const Icon(Icons.sync_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.veracrypt.workspace.check_button',
                  ),
                ),
              ),
              if (manifest.providerEnabled)
                OutlinedButton.icon(
                  onPressed:
                      (!state.veraCryptWorkspaceMatchesSelection() ||
                          state.veraCryptFsBusy ||
                          state.veraCryptWorkspaceBusy ||
                          !state.veraCryptCanWriteSelectedContainer)
                      ? null
                      : state.veraCryptOpenWorkspaceEditor,
                  icon: const Icon(Icons.open_in_new_rounded),
                  label: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.veracrypt.workspace.open_editor_button',
                    ),
                  ),
                ),
              OutlinedButton.icon(
                key: const ValueKey<String>(
                  'crypto_veracrypt_workspace_reveal_button',
                ),
                onPressed:
                    !state.veraCryptWorkspaceMatchesSelection() ||
                        state.veraCryptFsBusy ||
                        state.veraCryptWorkspaceBusy
                    ? null
                    : state.veraCryptRevealWorkspaceLocation,
                icon: const Icon(Icons.folder_open_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.veracrypt.workspace.reveal_location_button',
                  ),
                ),
              ),
              FilledButton.icon(
                onPressed:
                    (!state.veraCryptCanCommitWorkspace ||
                        state.veraCryptFsBusy ||
                        state.veraCryptWorkspaceBusy ||
                        !state.veraCryptCanWriteSelectedContainer)
                    ? null
                    : state.veraCryptCommitWorkspace,
                icon: Icon(
                  manifest.hasPendingCommit && manifest.isExpired
                      ? Icons.fact_check_outlined
                      : Icons.save_rounded,
                ),
                label: Text(
                  cryptoToolText(
                    context,
                    manifest.hasPendingCommit && manifest.isExpired
                        ? 'toolbox.crypto.veracrypt.workspace.verify_expired'
                        : 'toolbox.crypto.veracrypt.workspace.commit_button',
                  ),
                ),
              ),
              TextButton.icon(
                onPressed: state.veraCryptWorkspaceBusy
                    ? null
                    : state.veraCryptAbandonWorkspace,
                icon: const Icon(Icons.delete_outline_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.veracrypt.workspace.abandon_button',
                  ),
                ),
              ),
            ],
          ),
        ],
        if (state.veraCryptWorkspaceStatus != null) ...<Widget>[
          const SizedBox(height: 10),
          Text(
            state.veraCryptWorkspaceStatus!,
            style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
          ),
        ],
      ],
    );
  }

  Widget _buildContainerWriteBoundaryNotice(ThemeData theme, String reason) {
    final colorScheme = theme.colorScheme;
    return Container(
      key: const ValueKey<String>(
        'crypto_veracrypt_container_read_only_notice',
      ),
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: colorScheme.secondaryContainer.withValues(alpha: 0.52),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: colorScheme.secondary.withValues(alpha: 0.32),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.lock_outline_rounded, color: colorScheme.secondary),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              reason,
              style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildManifestSummary(
    BuildContext context,
    ThemeData theme,
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) {
    final status = manifest.status.name;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            ToolboxInfoPill(
              text: cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.workspace.status_$status',
              ),
              accent: accent,
              backgroundColor: accent.withValues(alpha: 0.08),
            ),
            ToolboxInfoPill(
              text: manifest.providerEnabled
                  ? cryptoToolText(
                      context,
                      'toolbox.crypto.veracrypt.workspace.provider_enabled',
                    )
                  : cryptoToolText(
                      context,
                      'toolbox.crypto.veracrypt.workspace.app_private_only',
                    ),
              accent: accent,
              backgroundColor: accent.withValues(alpha: 0.08),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.workspace.file_name',
            params: <String, Object?>{'name': manifest.displayName},
          ),
          style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
        ),
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.workspace.baseline',
            params: <String, Object?>{
              'size': state.veraCryptFormatBytes(manifest.baselineSize),
            },
          ),
          style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
        ),
      ],
    );
  }
}
