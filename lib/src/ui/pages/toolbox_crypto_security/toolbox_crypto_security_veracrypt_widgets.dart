import '../../shared/crypto_local_search.dart';
import '../../features/veracrypt/veracrypt_page_base.dart';
import '../../features/veracrypt/veracrypt_page_dependencies.dart';

Widget buildVeraCryptMetricRow({
  required String label,
  required String value,
}) => _VeraCryptMetricRow(label: label, value: value);

class _VeraCryptMetricRow extends StatelessWidget {
  const _VeraCryptMetricRow({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: 112,
            child: Text(
              label,
              style: theme.textTheme.labelMedium?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: CipherVaultSensitiveText(
              value,
              style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

class VeraCryptHeaderUnlockResultPanel extends StatelessWidget {
  const VeraCryptHeaderUnlockResultPanel({
    super.key,
    required this.result,
    required this.accent,
  });

  final ToolboxVeraCryptHeaderUnlockResult result;
  final Color accent;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final color = result.success
        ? const Color(0xFF2F7A4B)
        : theme.colorScheme.error;
    final decoded = result.decodedHeader;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.header_unlock_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.header_unlock_section_subtitle',
      ),
      children: <Widget>[
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            ToolboxInfoPill(
              text: cryptoToolText(context, result.status.labelKey),
              accent: color,
              backgroundColor: color.withValues(alpha: 0.08),
            ),
            if (decoded != null) ...<Widget>[
              ToolboxInfoPill(
                text: cryptoToolText(context, decoded.kdf.labelKey),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.header_unlock_aes_xts',
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
            ],
          ],
        ),
        if (decoded != null) ...<Widget>[
          const SizedBox(height: 14),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_kdf',
            ),
            value: cryptoToolText(context, decoded.kdf.labelKey),
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_iterations',
            ),
            value: '${decoded.iterations}',
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_version',
            ),
            value: '${decoded.headerVersion}',
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_required_version',
            ),
            value: _formatVeraCryptHexVersion(decoded.requiredProgramVersion),
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_volume_size',
            ),
            value: _formatVeraCryptBytes(decoded.volumeSize),
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_encrypted_area',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_area_value',
              params: <String, Object?>{
                'start': decoded.encryptedAreaStart,
                'length': _formatVeraCryptBytes(decoded.encryptedAreaLength),
              },
            ),
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_sector_size',
            ),
            value: '${decoded.sectorSize} B',
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.header_unlock_hidden_volume',
            ),
            value: decoded.hiddenVolume
                ? cryptoToolText(
                    context,
                    'toolbox.crypto.veracrypt.header_unlock_hidden_yes',
                  )
                : cryptoToolText(
                    context,
                    'toolbox.crypto.veracrypt.note.hidden_header_area_present',
                  ),
          ),
        ],
        const SizedBox(height: 12),
        ...result.notes.map(
          (key) => Padding(
            padding: const EdgeInsets.only(bottom: 7),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(
                  result.success
                      ? Icons.verified_user_rounded
                      : Icons.info_outline_rounded,
                  color: result.success
                      ? const Color(0xFF2F7A4B)
                      : theme.colorScheme.onSurfaceVariant,
                  size: 18,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    cryptoToolText(context, key),
                    style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class VeraCryptDataProbeResultPanel extends StatelessWidget {
  const VeraCryptDataProbeResultPanel({
    super.key,
    required this.result,
    required this.accent,
  });

  final ToolboxVeraCryptDataProbeResult result;
  final Color accent;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final statusColor = result.success
        ? const Color(0xFF2F7A4B)
        : theme.colorScheme.error;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.data_probe_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.data_probe_section_subtitle',
      ),
      children: <Widget>[
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            ToolboxInfoPill(
              text: cryptoToolText(context, result.status.labelKey),
              accent: statusColor,
              backgroundColor: statusColor.withValues(alpha: 0.08),
            ),
            ToolboxInfoPill(
              text: cryptoToolText(
                context,
                result.likelyFat32BootSector
                    ? 'toolbox.crypto.veracrypt.data_probe_fat32_yes'
                    : 'toolbox.crypto.veracrypt.data_probe_fat32_no',
              ),
              accent: result.likelyFat32BootSector
                  ? const Color(0xFF2F7A4B)
                  : accent,
              backgroundColor:
                  (result.likelyFat32BootSector
                          ? const Color(0xFF2F7A4B)
                          : accent)
                      .withValues(alpha: 0.08),
            ),
          ],
        ),
        if (result.success) ...<Widget>[
          const SizedBox(height: 14),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_offset',
            ),
            value: '${result.dataOffset ?? 0}',
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_bytes',
            ),
            value: _formatVeraCryptBytes(result.bytesRead),
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_units',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_units_value',
              params: <String, Object?>{
                'start': result.dataUnitStart,
                'count': result.dataUnitCount,
              },
            ),
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_sha256',
            ),
            value: result.decryptedSha256,
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_hex_preview',
            ),
            value: result.plaintextHexPreview,
          ),
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.data_probe_fat32',
            ),
            value: cryptoToolText(
              context,
              result.likelyFat32BootSector
                  ? 'toolbox.crypto.veracrypt.data_probe_fat32_yes'
                  : 'toolbox.crypto.veracrypt.data_probe_fat32_no',
            ),
          ),
        ],
        const SizedBox(height: 12),
        ...result.notes.map(
          (key) => Padding(
            padding: const EdgeInsets.only(bottom: 7),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(
                  result.success
                      ? Icons.verified_rounded
                      : Icons.info_outline_rounded,
                  color: result.success
                      ? const Color(0xFF2F7A4B)
                      : theme.colorScheme.onSurfaceVariant,
                  size: 18,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    cryptoToolText(context, key),
                    style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class VeraCryptBoundaryPanel extends StatelessWidget {
  const VeraCryptBoundaryPanel({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.cardRadius,
      color: theme.colorScheme.surfaceContainerLow,
      borderColor: theme.colorScheme.outlineVariant,
      shadowOpacity: 0,
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.mobile_friendly_rounded, color: theme.colorScheme.primary),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.mobile_boundary',
              ),
              style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

String _formatVeraCryptBytes(int bytes) {
  if (bytes < 1024) {
    return '$bytes B';
  }
  final units = <String>['KB', 'MB', 'GB', 'TB'];
  var value = bytes / 1024;
  var unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return '${value.toStringAsFixed(value >= 10 ? 1 : 2)} ${units[unitIndex]}';
}

String _formatVeraCryptHexVersion(int version) {
  return '0x${version.toRadixString(16).padLeft(4, '0')}';
}

/// FAT32 browse panel for the VeraCrypt tool. Container writes still go through
/// the separate workspace panel so external editors never receive credentials.
///
/// Receives the owning page state so it can read the FS session fields and
/// invoke the FS action methods. It is display-only: all parsing and key
/// handling lives in the service layer.
class VeraCryptFsBrowsePanel extends StatelessWidget {
  const VeraCryptFsBrowsePanel({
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
    final sessionActive =
        state.veraCryptFsSession != null && !state.veraCryptFsSession!.isClosed;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.veracrypt.fs.section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.section_subtitle',
      ),
      children: <Widget>[
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            ToolboxInfoPill(
              text: cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.fs.browse_boundary',
              ),
              accent: accent,
              backgroundColor: accent.withValues(alpha: 0.08),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.icon(
                key: const ValueKey<String>('crypto_veracrypt_fs_open_button'),
                onPressed: _mountEnabled ? _onMountPressed : null,
                icon: state.veraCryptFsBusy && !sessionActive
                    ? const SizedBox.square(
                        dimension: 18,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.folder_open_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    sessionActive
                        ? 'toolbox.crypto.veracrypt.fs.close_button'
                        : 'toolbox.crypto.veracrypt.fs.open_button',
                  ),
                ),
              ),
            ),
          ],
        ),
        if (state.veraCryptFsStatus != null) ...<Widget>[
          const SizedBox(height: 10),
          _fsStatusBox(context, colorScheme, theme),
        ],
        if (sessionActive) ...<Widget>[
          const SizedBox(height: 14),
          _buildBreadcrumb(context, theme),
          const SizedBox(height: 10),
          _buildEntryList(context, theme),
          const SizedBox(height: 10),
          _buildDirectoryTree(context, theme),
        ],
      ],
    );
  }

  void _onMountPressed() {
    final sessionActive =
        state.veraCryptFsSession != null && !state.veraCryptFsSession!.isClosed;
    if (sessionActive) {
      state.veraCryptCloseFilesystem();
    } else {
      state.veraCryptOpenFilesystem();
    }
  }

  bool get _mountEnabled {
    if (state.veraCryptFsBusy) {
      return false;
    }
    final sessionActive =
        state.veraCryptFsSession != null && !state.veraCryptFsSession!.isClosed;
    if (sessionActive) {
      return true;
    }
    // Opening requires a chosen container whose primary or backup header unlocked.
    return state.veraCryptSelectedFilePath != null &&
        state.veraCryptUnlockResult?.success == true;
  }

  Widget _fsStatusBox(
    BuildContext context,
    ColorScheme colorScheme,
    ThemeData theme,
  ) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colorScheme.outlineVariant),
      ),
      child: Text(
        state.veraCryptFsStatus!,
        style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
      ),
    );
  }

  Widget _buildBreadcrumb(BuildContext context, ThemeData theme) {
    return Container(
      key: const ValueKey<String>('crypto_veracrypt_fs_breadcrumb'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Wrap(
        spacing: 4,
        runSpacing: 4,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: <Widget>[
          for (
            var i = 0;
            i < state.veraCryptFsPathSegments.length;
            i++
          ) ...<Widget>[
            if (i > 0)
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 2),
                child: Icon(
                  Icons.chevron_right_rounded,
                  size: 18,
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
            InkWell(
              onTap: state.veraCryptFsBusy
                  ? null
                  : () => state.veraCryptNavigateToSegment(i),
              borderRadius: BorderRadius.circular(8),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
                child: Text(
                  state.veraCryptFsPathSegments[i],
                  style: theme.textTheme.labelMedium?.copyWith(
                    color: i == state.veraCryptFsPathSegments.length - 1
                        ? accent
                        : theme.colorScheme.onSurfaceVariant,
                    fontWeight: i == state.veraCryptFsPathSegments.length - 1
                        ? FontWeight.w700
                        : FontWeight.w500,
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildEntryList(BuildContext context, ThemeData theme) {
    final entries = state.veraCryptFsCurrentEntries;
    if (state.veraCryptFsBusy && entries.isEmpty) {
      return const Padding(
        padding: EdgeInsets.symmetric(vertical: 16),
        child: Center(
          child: SizedBox.square(
            dimension: 22,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
        ),
      );
    }
    if (entries.isEmpty) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.fs.empty_directory',
          ),
          style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
        ),
      );
    }
    return _VeraCryptDirectoryFilter(
      key: ObjectKey(entries),
      busy: state.veraCryptFsBusy,
      source: entries,
      builder: (entries) => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Padding(
            padding: EdgeInsets.only(bottom: state.veraCryptFsBusy ? 8 : 0),
            child: SizedBox(
              height: state.veraCryptFsBusy ? 3 : 0,
              child: state.veraCryptFsBusy
                  ? const LinearProgressIndicator(
                      key: ValueKey<String>(
                        'crypto_veracrypt_fs_local_progress',
                      ),
                    )
                  : null,
            ),
          ),
          if (entries.isEmpty)
            Text(cryptoToolText(context, 'toolbox.crypto.outputs.no_match'))
          else
            Container(
              key: const ValueKey<String>('crypto_veracrypt_fs_dir_list'),
              decoration: BoxDecoration(
                color: theme.colorScheme.surfaceContainerLowest,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: theme.colorScheme.outlineVariant),
              ),
              constraints: const BoxConstraints(maxHeight: 320),
              child: ListView.separated(
                shrinkWrap: true,
                itemCount: entries.length,
                separatorBuilder: (_, _) => Divider(
                  height: 1,
                  color: theme.colorScheme.outlineVariant.withValues(
                    alpha: 0.5,
                  ),
                ),
                itemBuilder: (context, index) {
                  final entry = entries[index];
                  final selected = identical(
                    state.veraCryptFsSelectedEntry,
                    entry,
                  );
                  return _VeraCryptFsEntryTile(
                    accent: accent,
                    state: state,
                    entry: entry,
                    selected: selected,
                  );
                },
              ),
            ),
          if (state.veraCryptFsSelectedEntry case final entry?)
            if (!entry.isDirectory &&
                entries.any((item) => identical(item, entry))) ...[
              const SizedBox(height: 14),
              _buildFilePreview(context, theme),
            ],
        ],
      ),
    );
  }

  Widget _buildDirectoryTree(BuildContext context, ThemeData theme) {
    final index = state.veraCryptFsDirectoryIndex;
    if (index == null) {
      return const SizedBox.shrink();
    }
    final nodes = index.directories;
    return Container(
      key: const ValueKey<String>('crypto_veracrypt_fs_directory_tree'),
      constraints: const BoxConstraints(maxHeight: 180),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLowest,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: ListView.builder(
        shrinkWrap: true,
        itemCount: nodes.length,
        itemBuilder: (context, index) {
          final node = nodes[index];
          final selected =
              state.veraCryptFsClusterStack.isNotEmpty &&
              state.veraCryptFsClusterStack.last == node.directoryCluster;
          final label = node.isRoot
              ? cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.fs.breadcrumb_root',
                )
              : node.pathSegments.last;
          return InkWell(
            onTap: state.veraCryptFsBusy
                ? null
                : () => state.veraCryptNavigateToDirectoryNode(node),
            child: Container(
              color: selected
                  ? accent.withValues(alpha: 0.08)
                  : Colors.transparent,
              padding: EdgeInsets.fromLTRB(
                10 + node.pathSegments.length * 18.0,
                7,
                10,
                7,
              ),
              child: Row(
                children: <Widget>[
                  Icon(
                    node.isRoot
                        ? Icons.account_tree_outlined
                        : Icons.folder_outlined,
                    size: 18,
                    color: selected
                        ? accent
                        : theme.colorScheme.onSurfaceVariant,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.bodySmall?.copyWith(
                        fontWeight: selected ? FontWeight.w700 : null,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildFilePreview(BuildContext context, ThemeData theme) {
    final entry = state.veraCryptFsSelectedEntry!;
    final sha = state.veraCryptFsSelectedFileSha ?? '';
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.preview_section',
      ),
      subtitle: entry.displayName,
      children: <Widget>[
        if (state.veraCryptFsBusy) ...<Widget>[
          const LinearProgressIndicator(),
          const SizedBox(height: 12),
        ],
        _VeraCryptMetricRow(
          label: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.fs.entry_size',
          ),
          value: _formatVeraCryptBytes(entry.size),
        ),
        _VeraCryptMetricRow(
          label: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.fs.entry_cluster',
          ),
          value: '${entry.firstCluster}',
        ),
        if (sha.isNotEmpty)
          _VeraCryptMetricRow(
            label: cryptoToolText(
              context,
              state.veraCryptFsSelectedTruncated
                  ? 'toolbox.crypto.veracrypt.fs.partial_hash'
                  : 'toolbox.crypto.veracrypt.fs.sha256',
            ),
            value: sha,
          ),
        if (state.veraCryptFsSelectedTruncated)
          _buildTruncatedWarning(context, theme),
        const SizedBox(height: 10),
        _buildFileActions(context),
      ],
    );
  }

  Widget _buildTruncatedWarning(BuildContext context, ThemeData theme) {
    return Padding(
      padding: const EdgeInsets.only(top: 6, bottom: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            Icons.warning_amber_rounded,
            size: 18,
            color: theme.colorScheme.error,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.fs.note.file_truncated',
              ),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.error,
                height: 1.35,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildFileActions(BuildContext context) {
    final containerWriteUnavailable =
        state.veraCryptSelectedFilePath != null &&
        !state.veraCryptCanWriteSelectedContainer;
    final stageButton = OutlinedButton.icon(
      key: const ValueKey<String>(
        'crypto_veracrypt_workspace_stage_preview_button',
      ),
      onPressed:
          (!state.veraCryptFsSelectedFileReady ||
              state.veraCryptWorkspaceBusy ||
              !state.veraCryptCanWriteSelectedContainer)
          ? null
          : state.veraCryptOpenSelectedExternally,
      icon: const Icon(Icons.open_in_new_rounded),
      label: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.workspace.stage_button',
        ),
      ),
    );
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        FilledButton.icon(
          key: const ValueKey<String>('crypto_veracrypt_fs_export_button'),
          onPressed:
              (!state.veraCryptFsSelectedFileReady ||
                  state.veraCryptFsExportBusy)
              ? null
              : state.veraCryptExportSelected,
          icon: state.veraCryptFsExportBusy
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.download_rounded),
          label: Text(
            cryptoToolText(
              context,
              state.veraCryptFsExportBusy
                  ? 'toolbox.crypto.veracrypt.fs.exporting'
                  : state.veraCryptFsSelectedTruncated
                  ? 'toolbox.crypto.veracrypt.fs.partial_button'
                  : 'toolbox.crypto.veracrypt.fs.export_button',
            ),
          ),
        ),
        if (containerWriteUnavailable)
          Tooltip(
            message: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.workspace.read_only_entry',
            ),
            child: stageButton,
          )
        else
          stageButton,
      ],
    );
  }
}

final class _VeraCryptFsEntryTile extends StatelessWidget {
  const _VeraCryptFsEntryTile({
    required this.accent,
    required this.state,
    required this.entry,
    required this.selected,
  });

  final Color accent;
  final VeraCryptPageStateBase<VeraCryptPageConfig> state;
  final ToolboxVeraCryptFat32Entry entry;
  final bool selected;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return InkWell(
      onTap: state.veraCryptFsBusy ? null : _activate,
      child: Container(
        color: selected ? accent.withValues(alpha: 0.08) : Colors.transparent,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Row(
          children: <Widget>[
            if (selected && state.veraCryptFsBusy)
              const SizedBox.square(
                dimension: 20,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            else
              Icon(
                entry.isDirectory
                    ? Icons.folder_rounded
                    : Icons.insert_drive_file_outlined,
                size: 20,
                color: entry.isDirectory
                    ? accent
                    : theme.colorScheme.onSurfaceVariant,
              ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    entry.displayName,
                    style: theme.textTheme.bodyMedium?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    '${cryptoToolText(context, 'toolbox.crypto.veracrypt.fs.entry_cluster')}: ${entry.firstCluster}',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
            if (!entry.isDirectory)
              Text(
                _formatVeraCryptBytes(entry.size),
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              )
            else
              IconButton(
                key: ValueKey<String>(
                  'veracrypt_select_directory_${entry.firstCluster}',
                ),
                onPressed: state.veraCryptFsBusy
                    ? null
                    : () => state.veraCryptSelectEntry(entry),
                tooltip: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.management.select_directory',
                ),
                icon: Icon(
                  selected ? Icons.check_circle_rounded : Icons.edit_outlined,
                ),
              ),
          ],
        ),
      ),
    );
  }

  void _activate() {
    if (entry.isDirectory) {
      state.veraCryptEnterDirectory(entry);
    } else {
      state.veraCryptSelectEntry(entry);
    }
  }
}

class _VeraCryptDirectoryFilter extends StatefulWidget {
  const _VeraCryptDirectoryFilter({
    super.key,
    required this.source,
    required this.busy,
    required this.builder,
  });
  final List<ToolboxVeraCryptFat32Entry> source;
  final bool busy;
  final Widget Function(List<ToolboxVeraCryptFat32Entry>) builder;
  @override
  State<_VeraCryptDirectoryFilter> createState() =>
      _VeraCryptDirectoryFilterState();
}

class _VeraCryptDirectoryFilterState extends State<_VeraCryptDirectoryFilter> {
  String _query = '';
  bool? _ascending;

  @override
  Widget build(BuildContext context) {
    final query = _query.trim().toLowerCase();
    final entries = widget.source
        .where(
          (entry) =>
              query.isEmpty || entry.displayName.toLowerCase().contains(query),
        )
        .toList();
    if (_ascending case final ascending?) {
      entries.sort((a, b) {
        if (a.isDirectory != b.isDirectory) return a.isDirectory ? -1 : 1;
        final order = a.displayName.compareTo(b.displayName);
        return ascending ? order : -order;
      });
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: CryptoLocalSearch(
                value: _query,
                fieldKey: const ValueKey('crypto_veracrypt_fs_search'),
                enabled: !widget.busy,
                onChanged: (text) => setState(() => _query = text),
              ),
            ),
            IconButton(
              tooltip: cryptoToolText(context, 'toolbox.crypto.outputs.sort'),
              icon: Icon(switch (_ascending) {
                null => Icons.sort_by_alpha,
                true => Icons.arrow_upward,
                false => Icons.arrow_downward,
              }),
              onPressed: widget.busy
                  ? null
                  : () => setState(() => _ascending = !(_ascending ?? false)),
            ),
          ],
        ),
        const SizedBox(height: 10),
        widget.builder(entries),
      ],
    );
  }
}
