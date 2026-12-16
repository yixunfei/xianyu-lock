import 'package:flutter/services.dart' show MaxLengthEnforcement;

import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPagePresentationSource<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Widget fileCryptoBuildSourcePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.file.source_section'),
      subtitle: cryptoToolText(
        context,
        fileCryptoIsEncrypt
            ? 'toolbox.crypto.file.source_encrypt_subtitle'
            : 'toolbox.crypto.file.source_decrypt_subtitle',
      ),
      children: <Widget>[
        _buildFileCryptoSourcePickerRow(context),
        const SizedBox(height: 12),
        if (!fileCryptoIsEncrypt) ...<Widget>[
          ..._buildFileCryptoPublicSourceControls(context),
        ],
        CryptoToolPreviewFrame(child: _buildFileCryptoSourcePreview(context)),
      ],
    );
  }

  Widget _buildFileCryptoSourcePickerRow(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.tonalIcon(
            key: const ValueKey<String>('file_crypto_pick_source_button'),
            onPressed: fileCryptoBusy ? null : fileCryptoPickSource,
            icon: const Icon(Icons.attach_file_rounded),
            label: Text(
              cryptoToolText(
                context,
                fileCryptoIsEncrypt
                    ? 'toolbox.crypto.file.pick_plain'
                    : 'toolbox.crypto.file.pick_envelope',
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        IconButton.filledTonal(
          tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
          onPressed: fileCryptoBusy ? null : fileCryptoClearSource,
          icon: const Icon(Icons.close_rounded),
        ),
      ],
    );
  }

  List<Widget> _buildFileCryptoPublicSourceControls(BuildContext context) {
    return <Widget>[
      TextField(
        key: const ValueKey<String>('file_crypto_public_source_url_field'),
        controller: fileCryptoPublicSourceUrlController,
        enabled: !fileCryptoBusy && !fileCryptoDownloadingSource,
        keyboardType: TextInputType.url,
        autocorrect: false,
        enableSuggestions: false,
        maxLength: 4096,
        decoration: InputDecoration(
          labelText: cryptoToolText(
            context,
            'toolbox.crypto.public_space.download_url',
          ),
          helperText: cryptoToolText(
            context,
            'toolbox.crypto.file.public_source_url_hint',
          ),
          helperMaxLines: 3,
          prefixIcon: const Icon(Icons.link_rounded),
        ),
        onChanged: (_) => setState(() {
          fileCryptoError = null;
          fileCryptoStatusMessage = null;
        }),
        onSubmitted: (_) {
          if (!fileCryptoBusy && !fileCryptoDownloadingSource) {
            unawaited(fileCryptoLoadPublicSource());
          }
        },
      ),
      TextField(
        key: const ValueKey<String>('file_crypto_public_source_sha256_field'),
        controller: fileCryptoPublicSourceSha256Controller,
        enabled: !fileCryptoBusy && !fileCryptoDownloadingSource,
        autocorrect: false,
        enableSuggestions: false,
        onChanged: (_) => setState(() {
          fileCryptoError = null;
          fileCryptoStatusMessage = null;
        }),
        maxLength: 64,
        maxLengthEnforcement: MaxLengthEnforcement.none,
        decoration: InputDecoration(
          labelText: cryptoToolText(
            context,
            'toolbox.crypto.public_space.expected_sha256',
          ),
          helperText: cryptoToolText(
            context,
            'toolbox.crypto.public_space.expected_sha256_hint',
          ),
          helperMaxLines: 2,
          prefixIcon: const Icon(Icons.fingerprint_rounded),
        ),
      ),
      _buildFileCryptoPublicSourceLoadRow(context),
      if (fileCryptoPublicSourceProgress case final progress?) ...<Widget>[
        const SizedBox(height: 8),
        LinearProgressIndicator(
          value: progress.totalBytes != null && progress.totalBytes! > 0
              ? (progress.receivedBytes / progress.totalBytes!).clamp(0.0, 1.0)
              : null,
          minHeight: 4,
        ),
      ],
      const SizedBox(height: 12),
    ];
  }

  Widget _buildFileCryptoPublicSourceLoadRow(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.tonalIcon(
            key: const ValueKey<String>(
              'file_crypto_load_public_source_button',
            ),
            onPressed: fileCryptoBusy || fileCryptoDownloadingSource
                ? null
                : fileCryptoLoadPublicSource,
            icon: fileCryptoDownloadingSource
                ? const SizedBox.square(
                    dimension: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.cloud_download_rounded),
            label: Text(
              cryptoToolText(
                context,
                fileCryptoDownloadingSource
                    ? 'toolbox.crypto.file.public_source_loading'
                    : 'toolbox.crypto.file.public_source_load',
              ),
            ),
          ),
        ),
        if (fileCryptoDownloadingSource) ...<Widget>[
          const SizedBox(width: 10),
          IconButton.outlined(
            key: const ValueKey<String>(
              'file_crypto_cancel_public_source_button',
            ),
            tooltip: cryptoToolText(
              context,
              'toolbox.crypto.public_space.cancel',
            ),
            onPressed: () => fileCryptoCancelPublicSourceLoad(rebuild: true),
            icon: const Icon(Icons.close_rounded),
          ),
        ],
      ],
    );
  }

  Widget _buildFileCryptoSourcePreview(BuildContext context) {
    if (!fileCryptoHasSource) {
      return Text(cryptoToolText(context, 'toolbox.crypto.file.no_source'));
    }
    return Text(
      cryptoToolText(
        context,
        'toolbox.crypto.file.selected_source',
        params: <String, Object?>{
          'name':
              fileCryptoSourceName ??
              cryptoToolText(context, 'toolbox.crypto.common.unnamed_file'),
          'size': formatCryptoBytes(fileCryptoSourceLength ?? 0),
        },
      ),
    );
  }
}
