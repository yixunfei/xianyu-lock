import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPagePresentationInputs<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Widget fileCryptoBuildModePanel(BuildContext context) {
    return CryptoToolSegmentedField<FileCryptoMode>(
      label: cryptoToolText(context, 'toolbox.crypto.file.mode_section'),
      inlineHelp: cryptoToolText(context, 'toolbox.crypto.file.mode_subtitle'),
      value: fileCryptoMode,
      options: const <CryptoToolOption<FileCryptoMode>>[
        CryptoToolOption<FileCryptoMode>(
          value: FileCryptoMode.encrypt,
          labelKey: 'toolbox.crypto.file.mode_encrypt',
        ),
        CryptoToolOption<FileCryptoMode>(
          value: FileCryptoMode.decrypt,
          labelKey: 'toolbox.crypto.file.mode_decrypt',
        ),
      ],
      onChanged: fileCryptoBusy
          ? null
          : (value) {
              if (value == fileCryptoMode) return;
              fileCryptoInvalidateFileCryptoOperation();
              fileCryptoRecipientKeyCredentialInput.clear();
              fileCryptoCredentialInput.clear();
              fileCryptoPublicSourceUrlController.clear();
              fileCryptoPublicSourceSha256Controller.clear();
              setState(() {
                fileCryptoMode = value;
                fileCryptoCredentialMode = FileCryptoCredentialMode.passphrase;
                fileCryptoRecipientKey = null;
                fileCryptoManagedKeyRevision += 1;
                fileCryptoClearOutputOnly();
                fileCryptoError = null;
                fileCryptoStatusMessage = null;
              });
            },
    );
  }

  @override
  Widget fileCryptoBuildCredentialPanel(BuildContext context) {
    final entries =
        fileCryptoCombinedKeyFile?.entries ??
        const <ToolboxCryptoKeyFileEntryInfo>[];
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.file.credential_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.file.credential_subtitle',
      ),
      children: <Widget>[
        _buildFileCryptoCredentialModePicker(context),
        const SizedBox(height: 12),
        if (fileCryptoCredentialMode ==
            FileCryptoCredentialMode.managedKey) ...<Widget>[
          ToolboxManagedAsymmetricKeySelector(
            key: ValueKey<String>(
              'file-recipient-${fileCryptoMode.name}-$fileCryptoManagedKeyRevision',
            ),
            purpose: fileCryptoIsEncrypt
                ? ToolboxManagedKeyPurpose.recipientPublic
                : ToolboxManagedKeyPurpose.recipientPrivate,
            enabled: !fileCryptoBusy,
            repository: fileCryptoManagedKeyRepository,
            showAlgorithmFilter: true,
            onManageKeys: widget.onManageKeys,
            onChanged: _fileCryptoAdoptRecipientKey,
          ),
          if (!fileCryptoIsEncrypt) ...<Widget>[
            const SizedBox(height: 12),
            _buildFileCryptoPrivateKeyPassphrase(context),
          ],
        ] else ...<Widget>[
          NativeCredentialInputField(
            controlId: 'file_crypto_native_credential_prompt',
            controller: fileCryptoCredentialInput,
            title: cryptoToolText(
              context,
              'toolbox.crypto.file.passphrase_label',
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
            enabled: !fileCryptoBusy,
            onCapture: _fileCryptoCaptureCredential,
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              key: const ValueKey<String>(
                'file_crypto_import_key_files_button',
              ),
              onPressed: fileCryptoBusy ? null : fileCryptoPickKeyFiles,
              icon: const Icon(Icons.upload_file_rounded),
              label: Text(
                cryptoToolText(context, 'toolbox.crypto.file.import_key_files'),
              ),
            ),
          ),
          const SizedBox(height: 10),
          fileCryptoBuildKeyFileActionRow(context),
          const SizedBox(height: 12),
          CryptoToolPreviewFrame(
            child: entries.isEmpty
                ? Text(
                    cryptoToolText(context, 'toolbox.crypto.file.no_key_files'),
                  )
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.file.key_files_selected',
                          params: <String, Object?>{
                            'count': entries.length,
                            'size': formatCryptoBytes(
                              fileCryptoCombinedKeyFile!.length,
                            ),
                            // [L-10] Hash removed from display — see L-10 fix note.
                          },
                        ),
                      ),
                      const SizedBox(height: 8),
                      ...entries.map(
                        (entry) => CryptoMetricRow(
                          label: entry.name,
                          value: cryptoToolText(
                            context,
                            'toolbox.crypto.common.key_file_entry',
                            params: <String, Object?>{
                              'size': formatCryptoBytes(entry.length),
                              // [L-10] Hash removed from per-entry display.
                            },
                          ),
                        ),
                      ),
                    ],
                  ),
          ),
        ],
      ],
    );
  }

  Widget _buildFileCryptoCredentialModePicker(BuildContext context) {
    return CryptoToolSegmentedField<FileCryptoCredentialMode>(
      key: const ValueKey<String>('file_crypto_credential_mode'),
      label: cryptoToolText(
        context,
        'toolbox.crypto.managed_key.credential_mode_label',
      ),
      value: fileCryptoCredentialMode,
      options: <CryptoToolOption<FileCryptoCredentialMode>>[
        const CryptoToolOption<FileCryptoCredentialMode>(
          value: FileCryptoCredentialMode.passphrase,
          labelKey: 'toolbox.crypto.managed_key.credential_mode_passphrase',
        ),
        CryptoToolOption<FileCryptoCredentialMode>(
          value: FileCryptoCredentialMode.managedKey,
          labelKey: fileCryptoIsEncrypt
              ? 'toolbox.crypto.managed_key.credential_mode_public_key'
              : 'toolbox.crypto.managed_key.credential_mode_private_key',
        ),
      ],
      onChanged: fileCryptoBusy ? null : _fileCryptoChangeCredentialMode,
    );
  }

  Widget _buildFileCryptoPrivateKeyPassphrase(BuildContext context) {
    return NativeCredentialInputField(
      controlId: 'file_crypto_recipient_private_native_prompt',
      controller: fileCryptoRecipientKeyCredentialInput,
      title: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.private_passphrase_label',
      ),
      helperText: cryptoToolText(context, 'toolbox.crypto.secure_input.helper'),
      inputLabel: cryptoToolText(context, 'toolbox.crypto.secure_input.input'),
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
      enabled: !fileCryptoBusy,
      onCapture: _fileCryptoCaptureRecipientKeyCredential,
    );
  }

  void _fileCryptoChangeCredentialMode(FileCryptoCredentialMode mode) {
    fileCryptoInvalidateFileCryptoOperation();
    fileCryptoCredentialInput.clear();
    fileCryptoRecipientKeyCredentialInput.clear();
    if (mode == FileCryptoCredentialMode.managedKey) {
      fileCryptoWipeCombinedKeyFile();
      fileCryptoCombinedKeyFile = null;
    }
    setState(() {
      fileCryptoCredentialMode = mode;
      fileCryptoRecipientKey = null;
      fileCryptoManagedKeyRevision += 1;
      fileCryptoClearOutputOnly();
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
  }

  Future<void> _fileCryptoCaptureCredential() async {
    final encrypting = fileCryptoIsEncrypt;
    try {
      final captured = await fileCryptoCredentialInput.capture(
        () => fileCryptoCredential.prompt(
          context: context,
          argon2MemoryKib: 0,
          confirmation: encrypting && fileCryptoConfirmNewCredentials,
          allowEmpty: fileCryptoCombinedKeyFile != null,
          minimumUnicodeScalars: fileCryptoCombinedKeyFile != null ? 0 : 1,
          purpose: encrypting
              ? NativeCryptoCredentialPurpose.fileEncrypt
              : NativeCryptoCredentialPurpose.fileDecrypt,
          warnIfWeak: encrypting,
        ),
      );
      if (captured && mounted) {
        setState(() {
          fileCryptoError = null;
          fileCryptoStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        fileCryptoSetError(
          encrypting
              ? 'toolbox.crypto.file.encrypt_failed'
              : 'toolbox.crypto.file.decrypt_failed_with_count',
          error,
        );
      }
    }
  }

  Future<void> _fileCryptoCaptureRecipientKeyCredential() async {
    try {
      final captured = await fileCryptoRecipientKeyCredentialInput
          .captureRequiredHandle(
            () => fileCryptoPrivateKeyCredential.prompt(
              context: context,
              confirmation: false,
            ),
          );
      if (captured && mounted) {
        setState(() {
          fileCryptoError = null;
          fileCryptoStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        fileCryptoSetError(
          'toolbox.crypto.file.decrypt_failed_with_count',
          error,
        );
      }
    }
  }

  void _fileCryptoAdoptRecipientKey(
    ToolboxManagedAsymmetricKeySelection? selection,
  ) {
    if (!mounted) {
      return;
    }
    fileCryptoRecipientKeyCredentialInput.clear();
    setState(() {
      fileCryptoRecipientKey = selection;
      if (selection != null) {
        fileCryptoWipeCombinedKeyFile();
        fileCryptoCombinedKeyFile = null;
      }
      if (fileCryptoIsEncrypt &&
          selection?.record.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2) {
        fileCryptoAlgorithm = ToolboxCryptoAlgorithm.sm4Gcm;
      }
      fileCryptoClearOutputOnly();
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
  }

  @override
  Widget fileCryptoBuildKeyFileActionRow(BuildContext context) {
    final generateButton = OutlinedButton.icon(
      onPressed: fileCryptoBusy
          ? null
          : fileCryptoGenerateKeyFileForCurrentSelection,
      icon: const Icon(Icons.casino_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.file.generate_key_file'),
      ),
    );
    final exportButton = OutlinedButton.icon(
      onPressed: fileCryptoBusy || fileCryptoCombinedKeyFile == null
          ? null
          : fileCryptoExportCurrentKeyFile,
      icon: const Icon(Icons.ios_share_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.file.export_key_file'),
      ),
    );
    final clearButton = IconButton.filledTonal(
      tooltip: cryptoToolText(context, 'toolbox.crypto.file.clear_key_files'),
      onPressed: fileCryptoBusy || fileCryptoCombinedKeyFile == null
          ? null
          : fileCryptoClearKeyFiles,
      icon: const Icon(Icons.key_off_rounded),
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 420) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              generateButton,
              const SizedBox(height: 10),
              exportButton,
              const SizedBox(height: 8),
              Align(alignment: Alignment.centerRight, child: clearButton),
            ],
          );
        }
        return Row(
          children: <Widget>[
            Expanded(child: generateButton),
            const SizedBox(width: 10),
            Expanded(child: exportButton),
            const SizedBox(width: 10),
            clearButton,
          ],
        );
      },
    );
  }
}
