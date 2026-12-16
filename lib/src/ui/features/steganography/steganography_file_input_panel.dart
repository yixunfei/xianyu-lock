import 'package:flutter/material.dart';

import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/native_credential_input_field.dart';
import 'steganography_input_panel.dart';
import 'steganography_stage_options.dart';

/// Presentation-only controls for the file steganography workspace.
///
/// The parent page retains media/file bytes, picker capabilities, operation
/// epochs, workers, deletion state and output cleanup. This widget receives
/// only display summaries, booleans, controllers and callbacks.
class SteganographyFileInputPanel extends StatelessWidget {
  const SteganographyFileInputPanel({
    required this.mode,
    required this.mediaKind,
    required this.busy,
    required this.sourceSummary,
    required this.mediaUrlController,
    required this.fileSummary,
    required this.coverFileSummary,
    required this.dualLayerEnabled,
    required this.useKeyFiles,
    required this.hasKeyFiles,
    required this.canExportKeyFile,
    required this.keyFileSummary,
    required this.expectedFingerprintName,
    required this.recommendsHighSecurityKeyFile,
    required this.decodeLockText,
    required this.canRun,
    required this.canSave,
    required this.canPreview,
    required this.revealedCarrierActions,
    required this.hiddenCredentialController,
    required this.coverCredentialController,
    required this.onPickCarrier,
    required this.onLoadNetworkMedia,
    required this.onClearCarrier,
    required this.onPickFile,
    required this.onClearFile,
    required this.onPickCoverFile,
    required this.onClearCoverFile,
    required this.onUseKeyFilesChanged,
    required this.onPickKeyFile,
    required this.onGenerateKeyFile,
    required this.onExportKeyFile,
    required this.onClearKeyFiles,
    required this.onPickFingerprintFile,
    required this.onRun,
    required this.onSave,
    required this.onPreview,
    required this.onCaptureHiddenCredential,
    required this.onCaptureCoverCredential,
    super.key,
  });

  final SteganographyFileMode mode;
  final ToolboxSteganographyMediaKind mediaKind;
  final bool busy;
  final String sourceSummary;
  final TextEditingController mediaUrlController;
  final String fileSummary;
  final String coverFileSummary;
  final bool dualLayerEnabled;
  final bool useKeyFiles;
  final bool hasKeyFiles;
  final bool canExportKeyFile;
  final String keyFileSummary;
  final String? expectedFingerprintName;
  final bool recommendsHighSecurityKeyFile;
  final String? decodeLockText;
  final bool canRun;
  final bool canSave;
  final bool canPreview;
  final Widget? revealedCarrierActions;
  final NativeCredentialInputController hiddenCredentialController;
  final NativeCredentialInputController coverCredentialController;
  final VoidCallback onPickCarrier;
  final VoidCallback onLoadNetworkMedia;
  final VoidCallback onClearCarrier;
  final VoidCallback onPickFile;
  final VoidCallback onClearFile;
  final VoidCallback onPickCoverFile;
  final VoidCallback onClearCoverFile;
  final ValueChanged<bool> onUseKeyFilesChanged;
  final VoidCallback onPickKeyFile;
  final VoidCallback onGenerateKeyFile;
  final VoidCallback onExportKeyFile;
  final VoidCallback onClearKeyFiles;
  final VoidCallback onPickFingerprintFile;
  final VoidCallback onRun;
  final VoidCallback onSave;
  final VoidCallback onPreview;
  final Future<void> Function() onCaptureHiddenCredential;
  final Future<void> Function() onCaptureCoverCredential;

  bool get _isEncrypting => mode == SteganographyFileMode.encrypt;

  @override
  Widget build(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        _isEncrypting
            ? 'cipher_vault.ui.file_into_media.b8fde19df9ee'
            : 'cipher_vault.ui.restore_file_from_media.4c481022de02',
      ),
      subtitle: cryptoToolText(
        context,
        _isEncrypting
            ? 'cipher_vault.ui.pick_a_carrier_and_a_file_encrypted.a6717f9525c5'
            : 'cipher_vault.ui.pick_generated_stego_media_and_revea.65f0fe1ac220',
      ),
      children: <Widget>[
        _buildCarrierSelector(context),
        if (mediaKind == ToolboxSteganographyMediaKind.image) ...<Widget>[
          const SizedBox(height: 10),
          _buildNetworkSource(context),
        ],
        if (_isEncrypting) ...<Widget>[
          const SizedBox(height: 12),
          _buildFileSelector(context),
          if (dualLayerEnabled) ...<Widget>[
            const SizedBox(height: 12),
            _buildCoverFileSelector(context),
          ],
        ],
        const SizedBox(height: 12),
        _buildCredentialFields(context),
        const SizedBox(height: 10),
        SteganographyKeyFileRow(
          busy: busy,
          useKeyFiles: useKeyFiles,
          hasKeyFiles: hasKeyFiles,
          canExportKeyFile: canExportKeyFile,
          summary: keyFileSummary,
          onUseKeyFilesChanged: onUseKeyFilesChanged,
          onPickKeyFile: onPickKeyFile,
          onGenerateKeyFile: onGenerateKeyFile,
          onExportKeyFile: onExportKeyFile,
          onClearKeyFiles: onClearKeyFiles,
        ),
        if (!_isEncrypting) ...<Widget>[
          const SizedBox(height: 10),
          SteganographyFingerprintImportRow(
            busy: busy,
            expectedFingerprintName: expectedFingerprintName,
            onPickFingerprintFile: onPickFingerprintFile,
          ),
        ],
        if (recommendsHighSecurityKeyFile) ...<Widget>[
          const SizedBox(height: 10),
          _buildInlineNotice(
            context,
            icon: Icons.key_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.stego.advisory.extreme_keyfile_recommended',
            ),
          ),
        ],
        if (!_isEncrypting && decodeLockText != null) ...<Widget>[
          const SizedBox(height: 12),
          _buildInlineNotice(
            context,
            icon: Icons.lock_clock_rounded,
            text: decodeLockText!,
          ),
        ],
        const SizedBox(height: 12),
        _buildPrimaryActions(context),
        if (!_isEncrypting && revealedCarrierActions != null) ...<Widget>[
          const SizedBox(height: 10),
          revealedCarrierActions!,
        ],
        if (_isEncrypting) ...<Widget>[
          const SizedBox(height: 10),
          _buildPreviewAction(context),
        ],
      ],
    );
  }

  Widget _buildNetworkSource(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('life_crypto_network_image_url_field'),
          controller: mediaUrlController,
          enabled: !busy,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.stego.network_image_url_label',
            ),
            hintText: cryptoToolText(
              context,
              'toolbox.crypto.stego.network_image_url_hint',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.stego.network_image_helper',
            ),
            prefixIcon: const Icon(Icons.link_rounded),
          ),
          onSubmitted: (_) {
            if (!busy) {
              onLoadNetworkMedia();
            }
          },
        ),
        const SizedBox(height: 8),
        OutlinedButton.icon(
          key: const ValueKey<String>('life_crypto_load_network_image_button'),
          onPressed: busy ? null : onLoadNetworkMedia,
          icon: const Icon(Icons.cloud_download_rounded),
          label: Text(
            cryptoToolText(context, 'toolbox.crypto.stego.load_network_image'),
          ),
        ),
      ],
    );
  }

  Widget _buildCarrierSelector(BuildContext context) {
    return _FileSelectionBlock(
      pickKey: const ValueKey<String>('life_crypto_pick_carrier_button'),
      pickLabel: cryptoToolText(
        context,
        'cipher_vault.ui.pick_carrier.6e113c7a6d6e',
      ),
      clearTooltip: cryptoToolText(context, 'cipher_vault.ui.clear.ea17218b'),
      clearIcon: Icons.clear_rounded,
      tonalPickButton: true,
      icon: steganographyMediaIcon(mediaKind),
      summary: sourceSummary,
      busy: busy,
      onPick: onPickCarrier,
      onClear: onClearCarrier,
    );
  }

  Widget _buildFileSelector(BuildContext context) {
    return _FileSelectionBlock(
      pickKey: const ValueKey<String>('life_crypto_pick_file_button'),
      pickLabel: cryptoToolText(
        context,
        'cipher_vault.ui.pick_file.32fb96644740',
      ),
      clearTooltip: cryptoToolText(
        context,
        'cipher_vault.ui.clear_file.b10cbf37539f',
      ),
      clearIcon: Icons.close_rounded,
      tonalPickButton: false,
      icon: Icons.description_rounded,
      summary: fileSummary,
      busy: busy,
      onPick: onPickFile,
      onClear: onClearFile,
    );
  }

  Widget _buildCoverFileSelector(BuildContext context) {
    return _FileSelectionBlock(
      pickKey: const ValueKey<String>('life_crypto_pick_cover_file_button'),
      pickLabel: cryptoToolText(
        context,
        'cipher_vault.ui.pick_cover_file.2a4125dfc302',
      ),
      clearTooltip: cryptoToolText(
        context,
        'cipher_vault.ui.clear_cover_file.51459c53e3aa',
      ),
      clearIcon: Icons.close_rounded,
      tonalPickButton: false,
      icon: Icons.layers_rounded,
      summary: coverFileSummary,
      busy: busy,
      onPick: onPickCoverFile,
      onClear: onClearCoverFile,
    );
  }

  Widget _buildCredentialFields(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        NativeCredentialInputField(
          controlId: 'life_crypto_file_native_credential_prompt',
          controller: hiddenCredentialController,
          title: cryptoToolText(
            context,
            !_isEncrypting
                ? 'toolbox.crypto.stego.encryption_passphrase_label'
                : dualLayerEnabled
                ? 'cipher_vault.ui.hidden_passphrase.e7d401009cf7'
                : 'cipher_vault.ui.passphrase.92b3035c1d12',
          ),
          helperText: cryptoToolText(
            context,
            'toolbox.crypto.secure_input.helper',
          ),
          inputLabel: cryptoToolText(
            context,
            'toolbox.crypto.secure_input.input',
          ),
          replaceLabel: cryptoToolText(
            context,
            'toolbox.crypto.secure_input.replace',
          ),
          configuredLabel: cryptoToolText(
            context,
            'toolbox.crypto.secure_input.configured',
          ),
          clearTooltip: cryptoToolText(
            context,
            'toolbox.crypto.secure_input.clear',
          ),
          enabled: !busy,
          onCapture: onCaptureHiddenCredential,
        ),
        if (_isEncrypting && dualLayerEnabled) ...<Widget>[
          const SizedBox(height: 12),
          NativeCredentialInputField(
            controlId: 'life_crypto_file_native_cover_credential_prompt',
            controller: coverCredentialController,
            title: cryptoToolText(
              context,
              'cipher_vault.ui.cover_passphrase.42c7b5942bac',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.secure_input.helper',
            ),
            inputLabel: cryptoToolText(
              context,
              'toolbox.crypto.secure_input.input',
            ),
            replaceLabel: cryptoToolText(
              context,
              'toolbox.crypto.secure_input.replace',
            ),
            configuredLabel: cryptoToolText(
              context,
              'toolbox.crypto.secure_input.configured',
            ),
            clearTooltip: cryptoToolText(
              context,
              'toolbox.crypto.secure_input.clear',
            ),
            enabled: !busy,
            onCapture: onCaptureCoverCredential,
          ),
        ],
      ],
    );
  }

  Widget _buildPrimaryActions(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.icon(
            key: const ValueKey<String>('life_crypto_file_run_button'),
            onPressed: canRun ? onRun : null,
            icon: busy
                ? const SizedBox.square(
                    dimension: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : Icon(
                    _isEncrypting
                        ? Icons.lock_rounded
                        : Icons.lock_open_rounded,
                  ),
            label: Text(
              cryptoToolText(
                context,
                busy
                    ? 'cipher_vault.ui.working.c85bfe260dff'
                    : _isEncrypting
                    ? 'cipher_vault.ui.embed_file.0f9a763c4665'
                    : 'cipher_vault.ui.reveal_file.30110309c176',
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: FilledButton.icon(
            key: const ValueKey<String>('life_crypto_file_save_button'),
            onPressed: canSave ? onSave : null,
            style: steganographyGreenActionButtonStyle(context),
            icon: const Icon(Icons.save_alt_rounded),
            label: Text(
              cryptoToolText(context, 'cipher_vault.ui.export.0aea636010e0'),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildPreviewAction(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: OutlinedButton.icon(
        key: const ValueKey<String>('life_crypto_file_preview_button'),
        onPressed: canPreview ? onPreview : null,
        icon: const Icon(Icons.fact_check_rounded),
        label: Text(
          cryptoToolText(context, 'cipher_vault.ui.preview_write.01a4546d7dc0'),
        ),
      ),
    );
  }

  Widget _buildInlineNotice(
    BuildContext context, {
    required IconData icon,
    required String text,
  }) {
    final theme = Theme.of(context);
    return CryptoToolPreviewFrame(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 20, color: theme.colorScheme.primary),
          const SizedBox(width: 10),
          Expanded(child: Text(text, style: theme.textTheme.bodySmall)),
        ],
      ),
    );
  }
}

class _FileSelectionBlock extends StatelessWidget {
  const _FileSelectionBlock({
    required this.pickKey,
    required this.pickLabel,
    required this.clearTooltip,
    required this.clearIcon,
    required this.tonalPickButton,
    required this.icon,
    required this.summary,
    required this.busy,
    required this.onPick,
    required this.onClear,
  });

  final Key pickKey;
  final String pickLabel;
  final String clearTooltip;
  final IconData clearIcon;
  final bool tonalPickButton;
  final IconData icon;
  final String summary;
  final bool busy;
  final VoidCallback onPick;
  final VoidCallback onClear;

  @override
  Widget build(BuildContext context) {
    final pickButton = tonalPickButton
        ? FilledButton.tonalIcon(
            key: pickKey,
            onPressed: busy ? null : onPick,
            style: steganographyGreenActionButtonStyle(context),
            icon: Icon(icon),
            label: Text(pickLabel),
          )
        : FilledButton.icon(
            key: pickKey,
            onPressed: busy ? null : onPick,
            style: steganographyGreenActionButtonStyle(context),
            icon: Icon(icon),
            label: Text(pickLabel),
          );
    return Column(
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(child: pickButton),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              tooltip: clearTooltip,
              onPressed: busy ? null : onClear,
              icon: Icon(clearIcon),
            ),
          ],
        ),
        const SizedBox(height: 10),
        CryptoToolPreviewFrame(
          child: Row(
            children: <Widget>[
              Icon(icon),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  summary,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}
