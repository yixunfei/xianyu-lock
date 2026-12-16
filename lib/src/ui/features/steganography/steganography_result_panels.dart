import 'package:flutter/material.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_tool_widgets.dart';

typedef SteganographyBytesFormatter = String Function(int bytes);
typedef SteganographyAlgorithmLabel = String Function(
  ToolboxCryptoAlgorithm algorithm,
);
typedef SteganographyStrengthLabel = String Function(
  ToolboxCryptoStrength strength,
);
typedef SteganographyFingerprintPanelBuilder = Widget Function(
  ToolboxSteganographyCarrierFingerprint fingerprint,
);

class SteganographyTextResultPanel extends StatelessWidget {
  const SteganographyTextResultPanel({
    required this.embedMode,
    required this.embed,
    required this.fileEmbed,
    required this.reveal,
    required this.previewPanel,
    required this.uploadPanel,
    required this.formatBytes,
    required this.algorithmLabel,
    required this.strengthLabel,
    required this.fingerprintPanelBuilder,
    super.key,
  });

  final bool embedMode;
  final ToolboxSteganographyEmbedResult? embed;
  final ToolboxSteganographyFileEmbedResult? fileEmbed;
  final ToolboxSteganographyRevealResult? reveal;
  final Widget? previewPanel;
  final Widget? uploadPanel;
  final SteganographyBytesFormatter formatBytes;
  final SteganographyAlgorithmLabel algorithmLabel;
  final SteganographyStrengthLabel strengthLabel;
  final SteganographyFingerprintPanelBuilder fingerprintPanelBuilder;

  @override
  Widget build(BuildContext context) {
    if (embed == null && fileEmbed == null && reveal == null) {
      return previewPanel ?? _buildEmptyPanel(context);
    }
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'inline.ui.pages.toolbox_human_tests_memory.result_7f4e06',
      ),
      subtitle: cryptoToolText(
        context,
        embedMode
            ? 'cipher_vault.ui.a_stego_media_file_is_ready_to_expor.30d737047505'
            : 'cipher_vault.ui.text_has_been_revealed_from_the_medi.ad7d7073d832',
      ),
      children: <Widget>[
        if (embed != null) ..._buildEmbedResult(context, embed!),
        if (fileEmbed != null) ..._buildFileEmbedResult(context, fileEmbed!),
        if (reveal != null) ..._buildRevealResult(context, reveal!),
      ],
    );
  }

  Widget _buildEmptyPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'inline.ui.pages.toolbox_human_tests_memory.result_7f4e06',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.after_embedding_or_revealing_payload.faf76c822ad6',
      ),
      children: <Widget>[
        Text(
          cryptoToolText(context, 'cipher_vault.ui.no_result_yet.ec5979dbfff5'),
        ),
      ],
    );
  }

  List<Widget> _buildEmbedResult(
    BuildContext context,
    ToolboxSteganographyEmbedResult result,
  ) {
    return <Widget>[
      Wrap(
        spacing: 10,
        runSpacing: 10,
        children: <Widget>[
          _metric(
            context,
            'cipher_vault.ui.source.43c32f0f6d5f',
            formatBytes(result.sourceBytes),
          ),
          _metric(
            context,
            'cipher_vault.ui.output.c96e3b239a69',
            formatBytes(result.outputBytes),
          ),
          _metric(
            context,
            'cipher_vault.ui.payload.c49239eb0674',
            formatBytes(result.payloadBytes),
          ),
          if (result.capacityBytes != null)
            _metric(
              context,
              'cipher_vault.ui.capacity.087427ad50cb',
              formatBytes(result.capacityBytes!),
            ),
        ],
      ),
      const SizedBox(height: 12),
      fingerprintPanelBuilder(result.fingerprint),
      if (uploadPanel != null) ...<Widget>[
        const SizedBox(height: 12),
        uploadPanel!,
      ],
    ];
  }

  List<Widget> _buildRevealResult(
    BuildContext context,
    ToolboxSteganographyRevealResult result,
  ) {
    return <Widget>[
      Wrap(
        spacing: 10,
        runSpacing: 10,
        children: <Widget>[
          _metric(
            context,
            'cipher_vault.ui.payload.c49239eb0674',
            formatBytes(result.payloadBytes),
          ),
          _metric(
            context,
            'cipher_vault.ui.algorithm.8435288f5f2f',
            algorithmLabel(result.encryption),
          ),
          _metric(
            context,
            'cipher_vault.ui.strength.6ceaff5bfe8e',
            strengthLabel(result.strength),
          ),
        ],
      ),
      const SizedBox(height: 12),
      CipherVaultSensitiveText(
        result.text,
        key: const ValueKey<String>('life_stego_revealed_text'),
      ),
    ];
  }

  List<Widget> _buildFileEmbedResult(
    BuildContext context,
    ToolboxSteganographyFileEmbedResult result,
  ) {
    return <Widget>[
      Wrap(
        spacing: 10,
        runSpacing: 10,
        children: <Widget>[
          _metric(
            context,
            'cipher_vault.ui.source.43c32f0f6d5f',
            formatBytes(result.sourceBytes),
          ),
          _metric(
            context,
            'cipher_vault.ui.output.c96e3b239a69',
            formatBytes(result.outputBytes),
          ),
          _metric(
            context,
            'cipher_vault.ui.payload.c49239eb0674',
            formatBytes(result.payloadBytes),
          ),
          _metric(
            context,
            'cipher_vault.ui.capacity.087427ad50cb',
            formatBytes(result.capacityBytes),
          ),
        ],
      ),
      const SizedBox(height: 12),
      fingerprintPanelBuilder(result.fingerprint),
    ];
  }

  CipherVaultMetricCard _metric(
    BuildContext context,
    String labelKey,
    String value,
  ) {
    return CipherVaultMetricCard(
      label: cryptoToolText(context, labelKey),
      value: value,
    );
  }
}

class SteganographyFileResultPanel extends StatelessWidget {
  const SteganographyFileResultPanel({
    required this.encryptMode,
    required this.embed,
    required this.fileEmbed,
    required this.reveal,
    required this.previewPanel,
    required this.uploadPanel,
    required this.sourceBytes,
    required this.outputBytes,
    required this.currentEncryption,
    required this.currentStrength,
    required this.formatBytes,
    required this.algorithmLabel,
    required this.strengthLabel,
    required this.fingerprintPanelBuilder,
    super.key,
  });

  final bool encryptMode;
  final ToolboxSteganographyEmbedResult? embed;
  final ToolboxSteganographyFileEmbedResult? fileEmbed;
  final ToolboxSteganographyFileRevealResult? reveal;
  final Widget? previewPanel;
  final Widget? uploadPanel;
  final int sourceBytes;
  final int outputBytes;
  final ToolboxCryptoAlgorithm currentEncryption;
  final ToolboxCryptoStrength currentStrength;
  final SteganographyBytesFormatter formatBytes;
  final SteganographyAlgorithmLabel algorithmLabel;
  final SteganographyStrengthLabel strengthLabel;
  final SteganographyFingerprintPanelBuilder fingerprintPanelBuilder;

  @override
  Widget build(BuildContext context) {
    if (embed == null && fileEmbed == null && reveal == null) {
      return previewPanel ?? _buildEmptyPanel(context);
    }
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.file_result.aeb81128e66e',
      ),
      subtitle: cryptoToolText(
        context,
        encryptMode
            ? 'cipher_vault.ui.a_stego_media_file_is_ready_to_expor.30d737047505'
            : 'cipher_vault.ui.the_hidden_file_has_been_revealed_an.b0014c24e865',
      ),
      children: <Widget>[
        _buildMetrics(context),
        if (embed != null) ..._buildEmbedDetails(context, embed!),
        if (fileEmbed != null) ..._buildFileEmbedDetails(context, fileEmbed!),
        if (reveal?.fileName != null) ...<Widget>[
          const SizedBox(height: 12),
          CipherVaultSensitiveText(
            cryptoToolText(
              context,
              'cipher_vault.ui.file_name.a83051dc77',
              params: <String, Object?>{'fileName': reveal!.fileName},
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildEmptyPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.file_result.aeb81128e66e',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.after_embedding_or_revealing_payload.882367be609c',
      ),
      children: <Widget>[
        Text(
          cryptoToolText(context, 'cipher_vault.ui.no_result_yet.ec5979dbfff5'),
        ),
      ],
    );
  }

  Widget _buildMetrics(BuildContext context) {
    final revealed = reveal;
    final embedded = embed;
    final fileEmbedded = fileEmbed;
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      children: <Widget>[
        _metric(
          context,
          'cipher_vault.ui.carrier.74dd5c193871',
          formatBytes(sourceBytes),
        ),
        _metric(
          context,
          'inline.ui.pages.toolbox_human_tests_auditory.output_dafb97',
          formatBytes(outputBytes),
        ),
        if (revealed != null || embedded != null || fileEmbedded != null)
          _metric(
            context,
            'cipher_vault.ui.payload.c49239eb0674',
            formatBytes(
              revealed?.payloadBytes ??
                  embedded?.payloadBytes ??
                  fileEmbedded!.payloadBytes,
            ),
          ),
        _metric(
          context,
          'cipher_vault.ui.algorithm.8435288f5f2f',
          algorithmLabel(revealed?.encryption ?? currentEncryption),
        ),
        _metric(
          context,
          'cipher_vault.ui.strength.6ceaff5bfe8e',
          strengthLabel(revealed?.strength ?? currentStrength),
        ),
        if (embedded?.capacityBytes != null)
          _metric(
            context,
            'cipher_vault.ui.capacity.087427ad50cb',
            formatBytes(embedded!.capacityBytes!),
          ),
        if (embedded == null && fileEmbedded != null)
          _metric(
            context,
            'cipher_vault.ui.capacity.087427ad50cb',
            formatBytes(fileEmbedded.capacityBytes),
          ),
      ],
    );
  }

  List<Widget> _buildEmbedDetails(
    BuildContext context,
    ToolboxSteganographyEmbedResult result,
  ) {
    return <Widget>[
      const SizedBox(height: 12),
      fingerprintPanelBuilder(result.fingerprint),
      if (uploadPanel != null) ...<Widget>[
        const SizedBox(height: 12),
        uploadPanel!,
      ],
    ];
  }

  List<Widget> _buildFileEmbedDetails(
    BuildContext context,
    ToolboxSteganographyFileEmbedResult result,
  ) {
    return <Widget>[
      const SizedBox(height: 12),
      fingerprintPanelBuilder(result.fingerprint),
      if (uploadPanel != null) ...<Widget>[
        const SizedBox(height: 12),
        uploadPanel!,
      ],
    ];
  }

  CipherVaultMetricCard _metric(
    BuildContext context,
    String labelKey,
    String value,
  ) {
    return CipherVaultMetricCard(
      label: cryptoToolText(context, labelKey),
      value: value,
    );
  }
}
