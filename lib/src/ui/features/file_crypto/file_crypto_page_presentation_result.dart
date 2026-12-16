import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPagePresentationResult<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Widget fileCryptoBuildActionPanel(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.icon(
            onPressed: fileCryptoBusy
                ? null
                : (fileCryptoIsEncrypt
                      ? fileCryptoEncryptSource
                      : fileCryptoDecryptSource),
            icon: Icon(
              fileCryptoIsEncrypt
                  ? Icons.lock_rounded
                  : Icons.lock_open_rounded,
            ),
            label: Text(
              fileCryptoBusy
                  ? cryptoToolText(context, 'toolbox.crypto.common.working')
                  : cryptoToolText(
                      context,
                      fileCryptoIsEncrypt
                          ? 'toolbox.crypto.file.encrypt_button'
                          : 'toolbox.crypto.file.decrypt_button',
                    ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        IconButton.filledTonal(
          tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
          onPressed: fileCryptoBusy ? null : fileCryptoClearAll,
          icon: const Icon(Icons.delete_sweep_rounded),
        ),
      ],
    );
  }

  @override
  Widget fileCryptoBuildResultPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.file.result_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.file.result_subtitle'),
      children: <Widget>[
        if (fileCryptoUploadUnconfirmed)
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.public_space.upload_cancelled_unconfirmed',
            ),
          ),
        if (!fileCryptoHasOutput)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.file.no_result'),
            ),
          )
        else ...<Widget>[
          CryptoToolPreviewFrame(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.common.file_name',
                  ),
                  value:
                      fileCryptoOutputName ??
                      cryptoToolText(
                        context,
                        'toolbox.crypto.common.unnamed_file',
                      ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(context, 'toolbox.crypto.common.size'),
                  value: formatCryptoBytes(fileCryptoOutputLength ?? 0),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.common.sha256',
                  ),
                  value: fileCryptoOutputSha256 ?? '-',
                ),
                if (fileCryptoSavedPath != null)
                  CryptoMetricRow(
                    label: cryptoToolText(
                      context,
                      'toolbox.crypto.common.saved_path',
                    ),
                    value: fileCryptoSavedPath!,
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              key: const ValueKey<String>('file_crypto_export_button'),
              onPressed:
                  fileCryptoBusy || fileCryptoUploading || fileCryptoExporting
                  ? null
                  : fileCryptoExportOutput,
              icon: const Icon(Icons.save_alt_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  fileCryptoOutputKind?.saveKey ??
                      'toolbox.crypto.file.export_button',
                ),
              ),
            ),
          ),
          const SizedBox(height: 12),
          if (fileCryptoOutputKind case final kind?)
            ExpansionTile(
              key: const ValueKey('file_crypto_public_options'),
              tilePadding: EdgeInsets.zero,
              title: Text(cryptoToolText(context, kind.uploadKey)),
              leading: const Icon(Icons.public_rounded),
              children: [
                ToolboxPublicSharePanel(
                  title: cryptoToolText(
                    context,
                    'toolbox.crypto.public_share.title',
                  ),
                  riskText: cryptoToolText(
                    context,
                    'toolbox.crypto.public_share.risk',
                  ),
                  waitingText: cryptoToolText(
                    context,
                    'toolbox.crypto.public_share.waiting',
                  ),
                  uploadLabel: cryptoToolText(context, kind.uploadKey),
                  uploadingLabel: cryptoToolText(
                    context,
                    'toolbox.crypto.public_share.uploading_short',
                  ),
                  copyLabel: cryptoToolText(
                    context,
                    'toolbox.crypto.public_share.copy',
                  ),
                  openLabel: cryptoToolText(
                    context,
                    'toolbox.crypto.public_share.open',
                  ),
                  provider: fileCryptoShareProvider,
                  providers: ToolboxPublicShareService.providers,
                  result: fileCryptoShareResult,
                  busy: fileCryptoBusy || fileCryptoExporting,
                  uploading: fileCryptoUploading,
                  onProviderChanged: (provider) {
                    setState(() {
                      fileCryptoClipboardClearer.invalidatePendingFlows();
                      fileCryptoStatusMessage = null;
                      fileCryptoError = null;
                      fileCryptoShareProvider = provider;
                      fileCryptoShareResult = null;
                    });
                  },
                  onUpload: fileCryptoUploadOutput,
                  onCopy: fileCryptoCopyShareLink,
                  onOpen: fileCryptoOpenShareLink,
                  formatBytes: formatCryptoBytes,
                ),
              ],
            ),
        ],
      ],
    );
  }
}
