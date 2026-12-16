import '../../shared/content_paste_boundary.dart';

import 'package:flutter/material.dart';

import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/native_credential_input_field.dart';
import 'steganography_stage_options.dart';

/// Presentation-only input controls for the text steganography workspace.
///
/// Picker lifecycles, provider materialization, operation epochs and sensitive
/// byte ownership remain with the parent page. This widget only receives
/// display summaries, controllers owned by that page, and UI callbacks.
class SteganographyInputPanel extends StatelessWidget {
  const SteganographyInputPanel({
    required this.mode,
    required this.mediaKind,
    required this.busy,
    required this.sourceSummary,
    required this.mediaUrlController,
    required this.dualLayerEnabled,
    required this.secretController,
    required this.coverSecretController,
    required this.useKeyFiles,
    required this.hasKeyFiles,
    required this.canExportKeyFile,
    required this.keyFileSummary,
    required this.expectedFingerprintName,
    required this.recommendsHighSecurityKeyFile,
    required this.hiddenCredentialController,
    required this.coverCredentialController,
    required this.onPickMedia,
    required this.onLoadNetworkMedia,
    required this.onClear,
    required this.onUseKeyFilesChanged,
    required this.onPickKeyFile,
    required this.onGenerateKeyFile,
    required this.onExportKeyFile,
    required this.onClearKeyFiles,
    required this.onPickFingerprintFile,
    required this.onCaptureHiddenCredential,
    required this.onCaptureCoverCredential,
    super.key,
  });

  final SteganographyMode mode;
  final ToolboxSteganographyMediaKind mediaKind;
  final bool busy;
  final String sourceSummary;
  final TextEditingController mediaUrlController;
  final bool dualLayerEnabled;
  final TextEditingController secretController;
  final TextEditingController coverSecretController;
  final bool useKeyFiles;
  final bool hasKeyFiles;
  final bool canExportKeyFile;
  final String keyFileSummary;
  final String? expectedFingerprintName;
  final bool recommendsHighSecurityKeyFile;
  final NativeCredentialInputController hiddenCredentialController;
  final NativeCredentialInputController coverCredentialController;
  final VoidCallback onPickMedia;
  final VoidCallback onLoadNetworkMedia;
  final VoidCallback onClear;
  final ValueChanged<bool> onUseKeyFilesChanged;
  final VoidCallback onPickKeyFile;
  final VoidCallback onGenerateKeyFile;
  final VoidCallback onExportKeyFile;
  final VoidCallback onClearKeyFiles;
  final VoidCallback onPickFingerprintFile;
  final Future<void> Function() onCaptureHiddenCredential;
  final Future<void> Function() onCaptureCoverCredential;

  bool get _isEmbedding => mode == SteganographyMode.embed;

  @override
  Widget build(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: _isEmbedding
          ? cryptoToolText(
              context,
              'cipher_vault.ui.carrier_and_text.8ff488c78d48',
            )
          : cryptoToolText(
              context,
              'cipher_vault.ui.media_to_reveal.482a64631786',
            ),
      subtitle: _isEmbedding
          ? cryptoToolText(
              context,
              'cipher_vault.ui.pick_a_media_file_and_enter_the_text.30c0565a208a',
            )
          : cryptoToolText(
              context,
              'cipher_vault.ui.pick_a_generated_stego_media_file_an.4e6ecca4b30f',
            ),
      children: <Widget>[
        _buildCarrierSelector(context),
        if (mediaKind == ToolboxSteganographyMediaKind.image) ...<Widget>[
          const SizedBox(height: 10),
          _buildNetworkSource(context),
        ],
        if (_isEmbedding) ...<Widget>[
          const SizedBox(height: 12),
          _buildSecretFields(context),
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
        if (!_isEmbedding) ...<Widget>[
          const SizedBox(height: 10),
          SteganographyFingerprintImportRow(
            busy: busy,
            expectedFingerprintName: expectedFingerprintName,
            onPickFingerprintFile: onPickFingerprintFile,
          ),
        ],
        if (recommendsHighSecurityKeyFile) ...<Widget>[
          const SizedBox(height: 10),
          _buildKeyFileAdvisory(context),
        ],
      ],
    );
  }

  Widget _buildNetworkSource(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('life_stego_network_image_url_field'),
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
          key: const ValueKey<String>('life_stego_load_network_image_button'),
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
    return Column(
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.tonalIcon(
                key: const ValueKey<String>('life_stego_pick_button'),
                onPressed: busy ? null : onPickMedia,
                style: steganographyGreenActionButtonStyle(context),
                icon: Icon(steganographyMediaIcon(mediaKind)),
                label: Text(
                  cryptoToolText(
                    context,
                    'cipher_vault.ui.pick_media.8c87c919dd52',
                  ),
                ),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              key: const ValueKey<String>('life_stego_clear_button'),
              tooltip: cryptoToolText(
                context,
                'cipher_vault.ui.clear.ea17218b',
              ),
              onPressed: busy ? null : onClear,
              icon: const Icon(Icons.clear_rounded),
            ),
          ],
        ),
        const SizedBox(height: 10),
        CryptoToolPreviewFrame(
          child: Row(
            children: <Widget>[
              Icon(steganographyMediaIcon(mediaKind)),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  sourceSummary,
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

  Widget _buildSecretFields(BuildContext context) {
    return Column(
      children: <Widget>[
        SensitiveSteganographyField(
          fieldKey: const ValueKey<String>('life_stego_secret_field'),
          controller: secretController,
          maxLines: 5,
          labelText: dualLayerEnabled
              ? cryptoToolText(
                  context,
                  'cipher_vault.ui.hidden_layer_text.67996b8e305d',
                )
              : cryptoToolText(
                  context,
                  'cipher_vault.ui.secret_text.5afebe4c8226',
                ),
        ),
        if (dualLayerEnabled) ...<Widget>[
          const SizedBox(height: 12),
          SensitiveSteganographyField(
            fieldKey: const ValueKey<String>('life_stego_cover_secret_field'),
            controller: coverSecretController,
            maxLines: 4,
            labelText: cryptoToolText(
              context,
              'cipher_vault.ui.cover_layer_text.54090799a895',
            ),
            helperText: cryptoToolText(
              context,
              'cipher_vault.ui.only_this_content_is_shown_when_reve.df0a084f484a',
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildCredentialFields(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        NativeCredentialInputField(
          controlId: 'life_stego_native_credential_prompt',
          controller: hiddenCredentialController,
          title: _passphraseFieldLabel(context),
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
        if (_isEmbedding && dualLayerEnabled) ...<Widget>[
          const SizedBox(height: 12),
          NativeCredentialInputField(
            controlId: 'life_stego_native_cover_credential_prompt',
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

  String _passphraseFieldLabel(BuildContext context) {
    if (!_isEmbedding) {
      return cryptoToolText(
        context,
        'toolbox.crypto.stego.encryption_passphrase_label',
      );
    }
    if (dualLayerEnabled) {
      return cryptoToolText(
        context,
        'cipher_vault.ui.hidden_passphrase.e7d401009cf7',
      );
    }
    return cryptoToolText(context, 'cipher_vault.ui.passphrase.92b3035c1d12');
  }

  Widget _buildKeyFileAdvisory(BuildContext context) {
    final theme = Theme.of(context);
    return CryptoToolPreviewFrame(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.key_rounded, size: 20, color: theme.colorScheme.primary),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.stego.advisory.extreme_keyfile_recommended',
              ),
              style: theme.textTheme.bodySmall,
            ),
          ),
        ],
      ),
    );
  }
}

class SteganographyKeyFileRow extends StatelessWidget {
  const SteganographyKeyFileRow({
    required this.busy,
    required this.useKeyFiles,
    required this.hasKeyFiles,
    required this.canExportKeyFile,
    required this.summary,
    required this.onUseKeyFilesChanged,
    required this.onPickKeyFile,
    required this.onGenerateKeyFile,
    required this.onExportKeyFile,
    required this.onClearKeyFiles,
    super.key,
  });

  final bool busy;
  final bool useKeyFiles;
  final bool hasKeyFiles;
  final bool canExportKeyFile;
  final String summary;
  final ValueChanged<bool> onUseKeyFilesChanged;
  final VoidCallback onPickKeyFile;
  final VoidCallback onGenerateKeyFile;
  final VoidCallback onExportKeyFile;
  final VoidCallback onClearKeyFiles;

  @override
  Widget build(BuildContext context) {
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildHeader(context),
          if (useKeyFiles) ...<Widget>[
            const Divider(height: 18),
            _buildActions(context),
            const SizedBox(height: 8),
            Text(
              summary,
              maxLines: 3,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildHeader(BuildContext context) {
    return Row(
      children: <Widget>[
        const Icon(Icons.key_rounded, size: 20),
        const SizedBox(width: 10),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                cryptoToolText(
                  context,
                  'cipher_vault.ui.use_key_files.32a60283b1c6',
                ),
                style: Theme.of(context).textTheme.labelLarge,
              ),
              Text(
                cryptoToolText(
                  context,
                  'cipher_vault.ui.when_enabled_selected_files_are_sort.9ed0d7d6bfc9',
                ),
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ),
        ),
        Switch(
          key: const ValueKey<String>('life_crypto_use_key_file_switch'),
          value: useKeyFiles,
          onChanged: busy ? null : onUseKeyFilesChanged,
        ),
      ],
    );
  }

  Widget _buildActions(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: <Widget>[
        FilledButton.icon(
          key: const ValueKey<String>('life_crypto_key_file_button'),
          onPressed: busy ? null : onPickKeyFile,
          icon: const Icon(Icons.upload_file_rounded, size: 18),
          label: Text(
            cryptoToolText(
              context,
              'inline.ui.pages.wordbook_management_page.import_3c273d',
            ),
            overflow: TextOverflow.ellipsis,
          ),
          style: _compactGreenButtonStyle(context),
        ),
        TextButton.icon(
          key: const ValueKey<String>('life_crypto_generate_key_file'),
          onPressed: busy ? null : onGenerateKeyFile,
          icon: const Icon(Icons.casino_rounded, size: 18),
          label: Text(
            cryptoToolText(context, 'cipher_vault.ui.generate.5b935d8599b2'),
          ),
          style: _compactButtonStyle,
        ),
        FilledButton.icon(
          key: const ValueKey<String>('life_crypto_export_key_file'),
          onPressed: busy || !canExportKeyFile ? null : onExportKeyFile,
          icon: const Icon(Icons.save_alt_rounded, size: 18),
          label: Text(
            cryptoToolText(
              context,
              'inline.ui.pages.practice_notebook_page_actions.export_bc626a',
            ),
          ),
          style: _compactGreenButtonStyle(context),
        ),
        IconButton.outlined(
          tooltip: cryptoToolText(
            context,
            'cipher_vault.ui.clear_key_files.6d4d47f368c7',
          ),
          onPressed: busy || !hasKeyFiles ? null : onClearKeyFiles,
          icon: const Icon(Icons.close_rounded, size: 18),
          visualDensity: VisualDensity.compact,
        ),
      ],
    );
  }
}

class SteganographyFingerprintImportRow extends StatelessWidget {
  const SteganographyFingerprintImportRow({
    required this.busy,
    required this.expectedFingerprintName,
    required this.onPickFingerprintFile,
    super.key,
  });

  final bool busy;
  final String? expectedFingerprintName;
  final VoidCallback onPickFingerprintFile;

  @override
  Widget build(BuildContext context) {
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              const Icon(Icons.verified_user_rounded),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  expectedFingerprintName == null
                      ? cryptoToolText(
                          context,
                          'toolbox.crypto.stego.fingerprint_import_hint',
                        )
                      : cryptoToolText(
                          context,
                          'toolbox.crypto.stego.fingerprint_imported',
                          params: <String, Object?>{
                            'name': expectedFingerprintName,
                          },
                        ),
                  maxLines: 3,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          OutlinedButton.icon(
            onPressed: busy ? null : onPickFingerprintFile,
            icon: const Icon(Icons.upload_file_rounded),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.stego.fingerprint_import',
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class SensitiveSteganographyField extends StatelessWidget {
  const SensitiveSteganographyField({
    required this.fieldKey,
    required this.controller,
    required this.labelText,
    this.helperText,
    this.prefixIcon,
    this.maxLines = 1,
    this.obscureText = false,
    this.disableSmartPunctuation = true,
    super.key,
  });

  final Key fieldKey;
  final TextEditingController controller;
  final String labelText;
  final String? helperText;
  final Widget? prefixIcon;
  final int maxLines;
  final bool obscureText;
  final bool disableSmartPunctuation;

  @override
  Widget build(BuildContext context) {
    return ContentPasteBoundary(
      child: TextField(
        key: fieldKey,
        controller: controller,
        maxLines: maxLines,
        obscureText: obscureText,
        keyboardType: maxLines > 1 ? TextInputType.multiline : null,
        enableIMEPersonalizedLearning: false,
        selectionControls: ContentPasteBoundary.controlsOf(context),
        contextMenuBuilder: ContentPasteBoundary.menu,
        enableSuggestions: false,
        autocorrect: false,
        smartDashesType: disableSmartPunctuation
            ? SmartDashesType.disabled
            : null,
        smartQuotesType: disableSmartPunctuation
            ? SmartQuotesType.disabled
            : null,
        decoration: InputDecoration(
          border: const OutlineInputBorder(),
          prefixIcon: prefixIcon,
          labelText: labelText,
          helperText: helperText,
        ),
      ),
    );
  }
}

IconData steganographyMediaIcon(ToolboxSteganographyMediaKind kind) {
  return switch (kind) {
    ToolboxSteganographyMediaKind.image => Icons.image_rounded,
    ToolboxSteganographyMediaKind.audio => Icons.audiotrack_rounded,
    ToolboxSteganographyMediaKind.video => Icons.movie_rounded,
  };
}

ButtonStyle steganographyGreenActionButtonStyle(BuildContext context) {
  const green = Color(0xFF168A45);
  return FilledButton.styleFrom(
    backgroundColor: green,
    foregroundColor: Colors.white,
    disabledBackgroundColor: Theme.of(context)
        .colorScheme
        .surfaceContainerHighest,
    disabledForegroundColor: Theme.of(context).colorScheme.onSurfaceVariant,
    minimumSize: const Size(48, 48),
  );
}

const ButtonStyle _compactButtonStyle = ButtonStyle(
  visualDensity: VisualDensity.compact,
  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
  padding: WidgetStatePropertyAll<EdgeInsetsGeometry>(
    EdgeInsets.symmetric(horizontal: 12, vertical: 8),
  ),
  minimumSize: WidgetStatePropertyAll<Size>(Size(0, 36)),
);

ButtonStyle _compactGreenButtonStyle(BuildContext context) {
  return steganographyGreenActionButtonStyle(context).copyWith(
    visualDensity: VisualDensity.compact,
    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
    padding: const WidgetStatePropertyAll<EdgeInsetsGeometry>(
      EdgeInsets.symmetric(horizontal: 12, vertical: 8),
    ),
    minimumSize: const WidgetStatePropertyAll<Size>(Size(0, 36)),
  );
}
