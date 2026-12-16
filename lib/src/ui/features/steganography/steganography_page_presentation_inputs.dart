import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPagePresentationInputs<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Widget steganographyBuildInputPanel(BuildContext context) {
    final hasKeyFiles = steganographyKeyFileEntryNames.isNotEmpty;
    final sourceLength =
        steganographySourceBytes?.length ?? steganographySourceFileLength;
    final sourceSummary = sourceLength == null
        ? cryptoToolText(
            context,
            'cipher_vault.ui.no_media_selected_yet.d02fab4a20b3',
          )
        : '${steganographySourceName ?? cryptoToolText(context, 'cipher_vault.ui.unnamed_media.1a870df9500f')} · ${steganographyFormatBytes(sourceLength)}';
    return SteganographyInputPanel(
      mode: steganographyMode,
      mediaKind: steganographyMediaKind,
      busy: steganographyBusy,
      sourceSummary: sourceSummary,
      mediaUrlController: steganographyMediaUrlController,
      dualLayerEnabled: steganographyDualLayerEnabled,
      secretController: steganographySecretController,
      coverSecretController: steganographyCoverSecretController,
      useKeyFiles: steganographyUseKeyFiles,
      hasKeyFiles: hasKeyFiles,
      canExportKeyFile: steganographyKeyFileBytes != null,
      keyFileSummary: hasKeyFiles
          ? steganographyKeyFileSummary(context)
          : cryptoToolText(
              context,
              'cipher_vault.ui.no_key_files_selected.618b460527ba',
            ),
      expectedFingerprintName: steganographyExpectedFingerprintName,
      recommendsHighSecurityKeyFile: steganographyRecommendsHighSecurityKeyFile,
      hiddenCredentialController: steganographyHiddenCredentialInput,
      coverCredentialController: steganographyCoverCredentialInput,
      onPickMedia: steganographyPickMedia,
      onLoadNetworkMedia: steganographyLoadNetworkMedia,
      onClear: steganographyResetAll,
      onUseKeyFilesChanged: (value) =>
          setState(() => steganographyUseKeyFiles = value),
      onPickKeyFile: steganographyPickKeyFile,
      onGenerateKeyFile: steganographyShowKeyFileDialog,
      onExportKeyFile: steganographySaveKeyFile,
      onClearKeyFiles: steganographyClearKeyFiles,
      onPickFingerprintFile: steganographyPickFingerprintFile,
      onCaptureHiddenCredential: _steganographyCaptureHiddenCredential,
      onCaptureCoverCredential: _steganographyCaptureCoverCredential,
    );
  }

  @override
  Widget steganographyBuildActionPanel(BuildContext context) {
    final lockRemaining = steganographyDecodeLockRemaining;
    final hasSource =
        steganographySourceBytes != null || steganographySourceFilePath != null;
    final hasOutput =
        steganographyOutputBytes != null || steganographyFileOutputPath != null;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (lockRemaining != null) ...<Widget>[
          steganographyBuildInlineNotice(
            context,
            icon: Icons.lock_clock_rounded,
            text: steganographyDecodeLockText(context, lockRemaining),
          ),
          const SizedBox(height: 10),
        ],
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.icon(
                key: const ValueKey<String>('life_stego_run_button'),
                onPressed:
                    steganographyBusy ||
                        !hasSource ||
                        steganographyIsWriteBlocked ||
                        (steganographyMode == SteganographyMode.reveal &&
                            steganographyIsDecodeLocked)
                    ? null
                    : (steganographyMode == SteganographyMode.embed
                          ? steganographyEmbed
                          : steganographyReveal),
                icon: steganographyBusy
                    ? const SizedBox.square(
                        dimension: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : Icon(
                        steganographyMode == SteganographyMode.embed
                            ? Icons.hide_image_rounded
                            : Icons.visibility_rounded,
                      ),
                label: Text(
                  steganographyBusy
                      ? cryptoToolText(
                          context,
                          'cipher_vault.ui.working.c85bfe260dff',
                        )
                      : steganographyMode == SteganographyMode.embed
                      ? cryptoToolText(
                          context,
                          'cipher_vault.ui.generate_stego.388ccea2136d',
                        )
                      : cryptoToolText(
                          context,
                          'cipher_vault.ui.reveal_text.1382920ca59b',
                        ),
                ),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton.icon(
                key: const ValueKey<String>('life_stego_save_button'),
                onPressed: steganographyBusy || !hasOutput
                    ? null
                    : steganographySaveOutput,
                style: steganographyGreenActionButtonStyle(context),
                icon: const Icon(Icons.save_alt_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'cipher_vault.ui.export.f7657dd92440',
                  ),
                ),
              ),
            ),
          ],
        ),
        if (steganographyMode == SteganographyMode.reveal &&
            steganographyRevealResult != null &&
            hasSource) ...<Widget>[
          const SizedBox(height: 10),
          steganographyBuildRevealedCarrierActions(context),
        ],
        if (steganographyMode == SteganographyMode.embed) ...<Widget>[
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              key: const ValueKey<String>('life_stego_preview_write_button'),
              onPressed:
                  steganographyBusy || !hasSource || steganographyIsWriteBlocked
                  ? null
                  : steganographyPreviewTextWrite,
              icon: const Icon(Icons.fact_check_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'cipher_vault.ui.preview_write.01a4546d7dc0',
                ),
              ),
            ),
          ),
        ],
      ],
    );
  }

  @override
  Widget steganographyBuildRevealedCarrierActions(BuildContext context) {
    final canDelete = steganographyCanDeleteOriginalCarrier;
    return Row(
      children: <Widget>[
        Expanded(
          child: OutlinedButton.icon(
            key: const ValueKey<String>('life_stego_export_carrier_copy'),
            onPressed: steganographyBusy
                ? null
                : steganographyExportRevealedCarrierCopy,
            icon: const Icon(Icons.save_as_rounded),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.stego.export_carrier_copy',
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: Tooltip(
            message: canDelete
                ? ''
                : cryptoToolText(
                    context,
                    'toolbox.crypto.stego.delete_source_unavailable',
                  ),
            child: OutlinedButton.icon(
              key: const ValueKey<String>('life_stego_delete_source'),
              onPressed: steganographyBusy || !canDelete
                  ? null
                  : steganographyDeleteOriginalCarrier,
              icon: const Icon(Icons.delete_forever_rounded),
              label: Text(
                cryptoToolText(context, 'toolbox.crypto.stego.delete_source'),
              ),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget steganographyBuildFilePanel(BuildContext context) {
    final sourceLength =
        steganographySourceBytes?.length ?? steganographySourceFileLength;
    final hasSource = sourceLength != null;
    final hasFile = steganographyFileBytes != null;
    final hasCoverFile = steganographyCoverFileBytes != null;
    final sourceSummary = hasSource
        ? '${steganographySourceName ?? cryptoToolText(context, 'cipher_vault.ui.unnamed_media.1a870df9500f')} · ${steganographyFormatBytes(sourceLength)}'
        : cryptoToolText(
            context,
            'cipher_vault.ui.no_carrier_media_selected_yet.c4a640e196b0',
          );
    final fileSummary = hasFile
        ? '${steganographyFileName ?? cryptoToolText(context, 'cipher_vault.ui.unnamed_file.39c2b3e183d0')} · ${steganographyFormatBytes(steganographyFileBytes!.length)}'
        : cryptoToolText(
            context,
            'cipher_vault.ui.no_file_selected_yet.c331376825ef',
          );
    final coverFileSummary = hasCoverFile
        ? '${steganographyCoverFileName ?? cryptoToolText(context, 'cipher_vault.ui.unnamed_cover_file.0d4ac9a6898e')} · ${steganographyFormatBytes(steganographyCoverFileBytes!.length)}'
        : cryptoToolText(
            context,
            'cipher_vault.ui.no_cover_file_selected_yet.144f37e90cec',
          );
    final encrypting = steganographyFileMode == SteganographyFileMode.encrypt;
    return SteganographyFileInputPanel(
      mode: steganographyFileMode,
      mediaKind: steganographyMediaKind,
      busy: steganographyBusy,
      sourceSummary: sourceSummary,
      mediaUrlController: steganographyMediaUrlController,
      fileSummary: fileSummary,
      coverFileSummary: coverFileSummary,
      dualLayerEnabled: steganographyDualLayerEnabled,
      useKeyFiles: steganographyUseKeyFiles,
      hasKeyFiles: steganographyKeyFileEntryNames.isNotEmpty,
      canExportKeyFile: steganographyKeyFileBytes != null,
      keyFileSummary: steganographyKeyFileEntryNames.isNotEmpty
          ? steganographyKeyFileSummary(context)
          : cryptoToolText(
              context,
              'cipher_vault.ui.no_key_files_selected.618b460527ba',
            ),
      expectedFingerprintName: steganographyExpectedFingerprintName,
      recommendsHighSecurityKeyFile: steganographyRecommendsHighSecurityKeyFile,
      decodeLockText: !encrypting && steganographyDecodeLockRemaining != null
          ? steganographyDecodeLockText(
              context,
              steganographyDecodeLockRemaining!,
            )
          : null,
      canRun:
          !steganographyBusy &&
          hasSource &&
          !steganographyIsWriteBlocked &&
          (encrypting
              ? hasFile && (!steganographyDualLayerEnabled || hasCoverFile)
              : !steganographyIsDecodeLocked),
      canSave:
          !steganographyBusy &&
          (steganographyFileOutputBytes != null ||
              steganographyFileOutputPath != null),
      canPreview:
          !steganographyBusy &&
          encrypting &&
          hasSource &&
          !steganographyIsWriteBlocked &&
          hasFile &&
          (!steganographyDualLayerEnabled || hasCoverFile),
      revealedCarrierActions:
          !encrypting && steganographyFileRevealResult != null && hasSource
          ? steganographyBuildRevealedCarrierActions(context)
          : null,
      hiddenCredentialController: steganographyHiddenCredentialInput,
      coverCredentialController: steganographyCoverCredentialInput,
      onPickCarrier: steganographyPickMedia,
      onLoadNetworkMedia: steganographyLoadNetworkMedia,
      onClearCarrier: steganographyResetFileCarrier,
      onPickFile: steganographyPickCryptoFile,
      onClearFile: steganographyResetFileCrypto,
      onPickCoverFile: steganographyPickCoverCryptoFile,
      onClearCoverFile: steganographyResetCoverFileCrypto,
      onUseKeyFilesChanged: (value) =>
          setState(() => steganographyUseKeyFiles = value),
      onPickKeyFile: steganographyPickKeyFile,
      onGenerateKeyFile: steganographyShowKeyFileDialog,
      onExportKeyFile: steganographySaveKeyFile,
      onClearKeyFiles: steganographyClearKeyFiles,
      onPickFingerprintFile: steganographyPickFingerprintFile,
      onRun: encrypting ? steganographyEncryptFile : steganographyDecryptFile,
      onSave: steganographySaveFileOutput,
      onPreview: steganographyPreviewFileWrite,
      onCaptureHiddenCredential: _steganographyCaptureHiddenCredential,
      onCaptureCoverCredential: _steganographyCaptureCoverCredential,
    );
  }

  Future<void> _steganographyCaptureHiddenCredential() {
    return _steganographyCaptureCredential(
      steganographyHiddenCredentialInput,
      coverLayer: false,
    );
  }

  Future<void> _steganographyCaptureCoverCredential() {
    return _steganographyCaptureCredential(
      steganographyCoverCredentialInput,
      coverLayer: true,
    );
  }

  Future<void> _steganographyCaptureCredential(
    NativeCredentialInputController controller, {
    required bool coverLayer,
  }) async {
    final writing = !steganographyIsRevealMode;
    try {
      final captured = await controller.capture(
        () => steganographyCredential.prompt(
          context: context,
          argon2MemoryKib: 0,
          confirmation: writing && steganographyConfirmNewCredentials,
          allowEmpty: !coverLayer && steganographyActiveKeyFileBytes != null,
          minimumUnicodeScalars:
              !coverLayer && steganographyActiveKeyFileBytes != null ? 0 : 1,
          purpose: writing
              ? coverLayer
                    ? NativeCryptoCredentialPurpose.steganographyCoverWrite
                    : NativeCryptoCredentialPurpose.steganographyHiddenWrite
              : NativeCryptoCredentialPurpose.steganographyReveal,
          warnIfWeak: writing,
        ),
      );
      if (captured && mounted) {
        setState(() {
          steganographyError = null;
          steganographyStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        setState(() {
          steganographyError = steganographyFriendlyError(context, error);
          steganographyStatusMessage = null;
        });
      }
    }
  }

  @override
  Widget steganographyBuildHashPanel(BuildContext context) {
    final source = steganographyFileBytes ?? steganographySourceBytes;
    final name = steganographyFileName ?? steganographySourceName;
    final sourceText = source == null
        ? cryptoToolText(
            context,
            'cipher_vault.ui.no_file_selected_yet.c331376825ef',
          )
        : '${name ?? cryptoToolText(context, 'cipher_vault.ui.unnamed_file.39c2b3e183d0')} · ${steganographyFormatBytes(source.length)}';
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'cipher_vault.ui.hash_digest.90114149c380',
      ),
      subtitle: cryptoToolText(
        context,
        'cipher_vault.ui.pick_any_file_and_calculate_a_digest.7236f3988537',
      ),
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: FilledButton.tonalIcon(
                key: const ValueKey<String>('life_crypto_hash_pick_button'),
                onPressed: steganographyBusy ? null : steganographyPickHashFile,
                style: steganographyGreenActionButtonStyle(context),
                icon: const Icon(Icons.file_open_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'cipher_vault.ui.pick_file.32fb96644740',
                  ),
                ),
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              tooltip: cryptoToolText(
                context,
                'cipher_vault.ui.clear.ea17218b',
              ),
              onPressed: steganographyBusy ? null : steganographyResetHash,
              icon: const Icon(Icons.clear_rounded),
            ),
          ],
        ),
        const SizedBox(height: 10),
        CryptoToolPreviewFrame(
          child: Row(
            children: <Widget>[
              const Icon(Icons.tag_rounded),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  sourceText,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const ValueKey<String>('life_crypto_hash_run_button'),
            onPressed: steganographyBusy || source == null
                ? null
                : steganographyHashFile,
            icon: steganographyBusy
                ? const SizedBox.square(
                    dimension: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.functions_rounded),
            label: Text(
              steganographyBusy
                  ? cryptoToolText(
                      context,
                      'cipher_vault.ui.working.c85bfe260dff',
                    )
                  : cryptoToolText(
                      context,
                      'cipher_vault.ui.calculate_hash.c14e85390338',
                    ),
            ),
          ),
        ),
      ],
    );
  }
}
