import 'package:flutter/material.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'steganography_stage_options.dart';

class SteganographyStagePanel extends StatelessWidget {
  const SteganographyStagePanel({
    required this.workspace,
    required this.mode,
    required this.fileMode,
    required this.mediaKind,
    required this.hashAlgorithm,
    required this.encryption,
    required this.strength,
    required this.busy,
    required this.isRevealMode,
    required this.workspaceLabel,
    required this.modeLabel,
    required this.mediaLabel,
    required this.algorithmSafetyNotice,
    required this.customCascadeControls,
    required this.onShowGuide,
    required this.onWorkspaceChanged,
    required this.onModeChanged,
    required this.onFileModeChanged,
    required this.onMediaKindChanged,
    required this.onHashAlgorithmChanged,
    required this.onEncryptionChanged,
    required this.onStrengthChanged,
    super.key,
  });

  final SteganographyWorkspace workspace;
  final SteganographyMode mode;
  final SteganographyFileMode fileMode;
  final ToolboxSteganographyMediaKind mediaKind;
  final ToolboxCryptoHashAlgorithm hashAlgorithm;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final bool busy;
  final bool isRevealMode;
  final String workspaceLabel;
  final String modeLabel;
  final String mediaLabel;
  final Widget algorithmSafetyNotice;
  final Widget customCascadeControls;
  final VoidCallback onShowGuide;
  final ValueChanged<SteganographyWorkspace> onWorkspaceChanged;
  final ValueChanged<SteganographyMode> onModeChanged;
  final ValueChanged<SteganographyFileMode> onFileModeChanged;
  final ValueChanged<ToolboxSteganographyMediaKind> onMediaKindChanged;
  final ValueChanged<ToolboxCryptoHashAlgorithm> onHashAlgorithmChanged;
  final ValueChanged<ToolboxCryptoAlgorithm> onEncryptionChanged;
  final ValueChanged<ToolboxCryptoStrength> onStrengthChanged;

  @override
  Widget build(BuildContext context) {
    return CryptoToolSettingsPanel(
      key: const ValueKey<String>('life_stego_stage_panel'),
      title: cryptoToolText(
        context,
        'cipher_vault.ui.crypto_stage.1c23c0810f0a',
      ),
      titleTrailing: IconButton.filledTonal(
        tooltip: cryptoToolText(context, 'toolbox.crypto.stego.guide_tooltip'),
        onPressed: onShowGuide,
        icon: const Icon(Icons.help_outline_rounded),
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.current_a_key_file_can_be.08fe5bc36b',
        params: <String, Object?>{
          'workspaceLabel': workspaceLabel,
          'modeLabel': modeLabel,
          'mediaLabel': mediaLabel,
        },
      ),
      children: <Widget>[
        _buildWorkspaceField(context),
        const SizedBox(height: 12),
        if (workspace == SteganographyWorkspace.hash)
          _buildHashField(context)
        else
          _buildCarrierSettings(context),
      ],
    );
  }

  Widget _buildWorkspaceField(BuildContext context) {
    return KeyedSubtree(
      key: const ValueKey<String>('life_stego_workspace_field'),
      child: CryptoToolSegmentedField<SteganographyWorkspace>(
        label: cryptoToolText(context, 'cipher_vault.ui.function.3610cd5968f2'),
        value: workspace,
        options: steganographyWorkspaceOptions,
        onChanged: busy ? (_) {} : onWorkspaceChanged,
      ),
    );
  }

  Widget _buildHashField(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoHashAlgorithm>(
      label: cryptoToolText(
        context,
        'cipher_vault.ui.hash_algorithm.86a4a467de16',
      ),
      value: hashAlgorithm,
      options: steganographyHashAlgorithmOptions,
      onChanged: busy ? (_) {} : onHashAlgorithmChanged,
    );
  }

  Widget _buildCarrierSettings(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        _buildModeControls(context),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxSteganographyMediaKind>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.media_type.a93164fdf789',
          ),
          value: mediaKind,
          options: steganographyMediaKindOptions,
          onChanged: busy ? (_) {} : onMediaKindChanged,
        ),
        if (!isRevealMode) ...<Widget>[
          const SizedBox(height: 12),
          _buildWriteScopeNotice(context),
          const SizedBox(height: 12),
          _buildWriteSettings(context),
        ],
      ],
    );
  }

  Widget _buildModeControls(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: workspace == SteganographyWorkspace.steganography
          ? <Widget>[
              _buildStegoModeChip(
                mode: SteganographyMode.embed,
                icon: Icons.lock_rounded,
                label: cryptoToolText(
                  context,
                  'cipher_vault.ui.embed.4540f8f9375d',
                ),
              ),
              _buildStegoModeChip(
                mode: SteganographyMode.reveal,
                icon: Icons.lock_open_rounded,
                label: cryptoToolText(
                  context,
                  'cipher_vault.ui.reveal.4317a923361e',
                ),
              ),
            ]
          : <Widget>[
              _buildFileModeChip(
                mode: SteganographyFileMode.encrypt,
                icon: Icons.lock_rounded,
                label: cryptoToolText(
                  context,
                  'cipher_vault.ui.encrypt.1fc135dfc95f',
                ),
              ),
              _buildFileModeChip(
                mode: SteganographyFileMode.decrypt,
                icon: Icons.lock_open_rounded,
                label: cryptoToolText(
                  context,
                  'cipher_vault.ui.decrypt.30d8321efe61',
                ),
              ),
            ],
    );
  }

  Widget _buildStegoModeChip({
    required SteganographyMode mode,
    required IconData icon,
    required String label,
  }) {
    return ChoiceChip(
      key: ValueKey<String>('life_stego_mode_${mode.name}'),
      selected: this.mode == mode,
      avatar: Icon(icon, size: 18),
      label: Text(label),
      onSelected: busy
          ? null
          : (_) {
              if (this.mode != mode) {
                onModeChanged(mode);
              }
            },
    );
  }

  Widget _buildFileModeChip({
    required SteganographyFileMode mode,
    required IconData icon,
    required String label,
  }) {
    return ChoiceChip(
      key: ValueKey<String>('life_crypto_file_mode_${mode.name}'),
      selected: fileMode == mode,
      avatar: Icon(icon, size: 18),
      label: Text(label),
      onSelected: busy
          ? null
          : (_) {
              if (fileMode != mode) {
                onFileModeChanged(mode);
              }
            },
    );
  }

  Widget _buildWriteScopeNotice(BuildContext context) {
    final theme = Theme.of(context);
    return CryptoToolPreviewFrame(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            Icons.report_problem_rounded,
            size: 20,
            color: theme.colorScheme.primary,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.stego.write_scope_notice',
              ),
              style: theme.textTheme.bodySmall,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildWriteSettings(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxCryptoAlgorithm>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.encryption.8a35d6135b6c',
          ),
          value: encryption,
          options: steganographyEncryptionOptions,
          onChanged: busy ? (_) {} : onEncryptionChanged,
        ),
        if (encryption == ToolboxCryptoAlgorithm.customCascade) ...<Widget>[
          const SizedBox(height: 12),
          customCascadeControls,
        ],
        const SizedBox(height: 12),
        algorithmSafetyNotice,
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxCryptoStrength>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.strength.6ceaff5bfe8e',
          ),
          value: strength,
          options: steganographyStrengthOptions,
          onChanged: busy ? (_) {} : onStrengthChanged,
        ),
      ],
    );
  }
}
