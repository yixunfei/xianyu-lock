import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';
import '../../shared/communication_artifact_return.dart';
import '../../shared/communication_exchange_return.dart';

mixin SteganographyPagePresentationPrimaryResults<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Widget steganographyBuildResultPanel(BuildContext context) {
    final embed = steganographyEmbedResult;
    final reveal = steganographyRevealResult;
    final preview =
        steganographyMode == SteganographyMode.embed &&
            steganographyWritePreview != null
        ? steganographyBuildWritePreviewPanel(
            context,
            steganographyWritePreview!,
          )
        : null;
    final canUpload = embed != null && steganographyOutputBytes != null;
    final result = SteganographyTextResultPanel(
      embedMode: steganographyMode == SteganographyMode.embed,
      embed: embed,
      fileEmbed: steganographyFilePathEmbedResult,
      reveal: reveal,
      previewPanel: preview,
      uploadPanel: canUpload
          ? steganographyBuildStegoPublicUploadPanel(context)
          : null,
      formatBytes: steganographyFormatBytes,
      algorithmLabel: (algorithm) =>
          steganographyEncryptionLabel(context, algorithm),
      strengthLabel: (strength) =>
          steganographyStrengthLabel(context, strength),
      fingerprintPanelBuilder: (fingerprint) =>
          steganographyBuildFingerprintPanel(context, fingerprint),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if ((widget.onCommunicationReturn == null ||
                widget.onExchangeReturn != null) &&
            reveal != null &&
            steganographyMode != SteganographyMode.embed)
          CommunicationExchangeReturn(
            text: reveal.text,
            enabled: !steganographyBusy,
            onReturn: widget.onExchangeReturn,
          ),
        if (widget.onCommunicationReturn != null &&
            widget.onExchangeReturn == null &&
            reveal != null &&
            steganographyMode != SteganographyMode.embed)
          CommunicationArtifactReturn(
            text: reveal.text,
            enabled: !steganographyBusy,
            onReturn: widget.onCommunicationReturn,
          ),
        result,
      ],
    );
  }

  @override
  Widget steganographyBuildFileResultPanel(BuildContext context) {
    final embed = steganographyFileEmbedResult;
    final reveal = steganographyFileRevealResult;
    final preview =
        steganographyFileMode == SteganographyFileMode.encrypt &&
            steganographyWritePreview != null
        ? steganographyBuildWritePreviewPanel(
            context,
            steganographyWritePreview!,
          )
        : null;
    final canUpload =
        steganographyFileMode == SteganographyFileMode.encrypt &&
        (embed != null || steganographyFilePathEmbedResult != null) &&
        (steganographyFileOutputBytes != null ||
            steganographyFileOutputPath != null);
    final result = SteganographyFileResultPanel(
      encryptMode: steganographyFileMode == SteganographyFileMode.encrypt,
      embed: embed,
      fileEmbed: steganographyFilePathEmbedResult,
      reveal: reveal,
      previewPanel: preview,
      uploadPanel: canUpload
          ? steganographyBuildStegoPublicUploadPanel(context, fileMode: true)
          : null,
      sourceBytes:
          steganographySourceBytes?.length ??
          steganographyFilePathEmbedResult?.sourceBytes ??
          steganographySourceFileLength ??
          0,
      outputBytes:
          steganographyFileOutputBytes?.length ??
          steganographyFilePathEmbedResult?.outputBytes ??
          0,
      currentEncryption: steganographyEncryption,
      currentStrength: steganographyStrength,
      formatBytes: steganographyFormatBytes,
      algorithmLabel: (algorithm) =>
          steganographyEncryptionLabel(context, algorithm),
      strengthLabel: (strength) =>
          steganographyStrengthLabel(context, strength),
      fingerprintPanelBuilder: (fingerprint) =>
          steganographyBuildFingerprintPanel(context, fingerprint),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (reveal != null &&
            steganographyFileMode != SteganographyFileMode.encrypt)
          CommunicationExchangeReturn.bytes(
            bytes: reveal.bytes,
            enabled: !steganographyBusy,
            onReturn: widget.onExchangeReturn,
          ),
        result,
      ],
    );
  }

  @override
  Widget steganographyBuildStegoPublicUploadPanel(
    BuildContext context, {
    bool fileMode = false,
  }) {
    return ToolboxPublicSharePanel(
      title: cryptoToolText(context, 'toolbox.crypto.public_share.title'),
      riskText: cryptoToolText(context, 'toolbox.crypto.public_share.risk'),
      waitingText: cryptoToolText(
        context,
        'toolbox.crypto.public_share.waiting',
      ),
      uploadLabel: cryptoToolText(
        context,
        'toolbox.crypto.public_share.upload',
      ),
      uploadingLabel: cryptoToolText(
        context,
        'toolbox.crypto.public_share.uploading_short',
      ),
      copyLabel: cryptoToolText(context, 'toolbox.crypto.public_share.copy'),
      openLabel: cryptoToolText(context, 'toolbox.crypto.public_share.open'),
      provider: steganographyPublicShareProvider,
      providers: ToolboxPublicShareService.providers,
      result: steganographyPublicShareResult,
      busy: steganographyBusy,
      uploading: steganographyStegoUploading,
      onProviderChanged: (provider) {
        setState(() {
          steganographyPublicShareProvider = provider;
          steganographyPublicShareResult = null;
        });
      },
      onUpload: () => steganographyUploadOutput(fileMode: fileMode),
      onCopy: steganographyCopyStegoUploadLink,
      onOpen: steganographyOpenStegoUploadLink,
      formatBytes: steganographyFormatBytes,
    );
  }

  @override
  Widget steganographyBuildFingerprintPanel(
    BuildContext context,
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) {
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              const Icon(Icons.fingerprint_rounded),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.stego.fingerprint_ready',
                  ),
                  style: Theme.of(context).textTheme.titleSmall,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          SelectableText(
            fingerprint.sha256Hex,
            key: const ValueKey<String>('stego_fingerprint_sha256'),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              OutlinedButton.icon(
                onPressed: steganographyBusy
                    ? null
                    : () => steganographyCopyFingerprint(fingerprint),
                icon: const Icon(Icons.copy_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.stego.fingerprint_copy',
                  ),
                ),
              ),
              OutlinedButton.icon(
                onPressed: steganographyBusy
                    ? null
                    : () => steganographySaveFingerprintFile(fingerprint),
                icon: const Icon(Icons.save_alt_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.stego.fingerprint_export',
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
