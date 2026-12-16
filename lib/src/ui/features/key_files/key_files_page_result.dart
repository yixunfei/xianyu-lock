import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageResult<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Widget keyFilesBuildResultPanel(BuildContext context) {
    final bytes = keyFilesKeyBytes;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.result_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.keyfile.result_subtitle',
      ),
      children: <Widget>[
        if (bytes == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.keyfile.no_result'),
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
                      keyFilesFileName ??
                      cryptoToolText(
                        context,
                        'toolbox.crypto.common.unnamed_file',
                      ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(context, 'toolbox.crypto.common.size'),
                  value: formatCryptoBytes(bytes.length),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.common.sha256',
                  ),
                  value: keyFilesSha256 ?? cryptoSha256Short(bytes),
                ),
                if (keyFilesEntries.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 6),
                  ...keyFilesEntries.map(
                    (entry) => CryptoMetricRow(
                      label: entry.name,
                      value: cryptoToolText(
                        context,
                        'toolbox.crypto.common.key_file_entry',
                        params: <String, Object?>{
                          'size': formatCryptoBytes(entry.length),
                          // [L-10] Hash removed from display.
                        },
                      ),
                    ),
                  ),
                ],
                if (keyFilesSavedPath != null)
                  CryptoMetricRow(
                    label: cryptoToolText(
                      context,
                      'toolbox.crypto.common.saved_path',
                    ),
                    value: keyFilesSavedPath!,
                  ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: <Widget>[
              Expanded(
                child: OutlinedButton.icon(
                  key: const ValueKey<String>('crypto_keyfile_export_button'),
                  onPressed: keyFilesBusy ? null : keyFilesExportCurrent,
                  icon: const Icon(Icons.ios_share_rounded),
                  label: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.keyfile.export_button',
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              IconButton.filledTonal(
                tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
                onPressed: keyFilesBusy ? null : keyFilesClearResult,
                icon: const Icon(Icons.delete_sweep_rounded),
              ),
            ],
          ),
        ],
      ],
    );
  }
}
