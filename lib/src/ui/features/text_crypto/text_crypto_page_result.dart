import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';
import '../../shared/communication_artifact_return.dart';

mixin TextCryptoPageResultPresentation<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Widget textCryptoBuildCredentialPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.file.credential_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.text.credential_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<bool>(
          key: const ValueKey('text_crypto_credential_mode'),
          label: cryptoToolText(
            context,
            'toolbox.crypto.managed_key.credential_mode_label',
          ),
          value: textCryptoUseManagedKey,
          options: [
            const CryptoToolOption<bool>(
              value: false,
              labelKey: 'toolbox.crypto.managed_key.credential_mode_passphrase',
            ),
            CryptoToolOption<bool>(
              value: true,
              labelKey: textCryptoIsEncrypt
                  ? 'toolbox.crypto.managed_key.credential_mode_public_key'
                  : 'toolbox.crypto.managed_key.credential_mode_private_key',
            ),
          ],
          onChanged: textCryptoBusy
              ? null
              : (useKey) {
                  if (useKey == textCryptoUseManagedKey) return;
                  textCryptoCredentialInput.clear();
                  textCryptoRecipientKeyCredentialInput.clear();
                  textCryptoChangeParameters(() {
                    textCryptoWipeKeyFile();
                    textCryptoCombinedKeyFile = null;
                    textCryptoRecipientKey = null;
                    textCryptoUseManagedKey = useKey;
                  });
                },
        ),
        if (textCryptoUseManagedKey)
          ToolboxManagedAsymmetricKeySelector(
            key: ValueKey<String>(
              'text-recipient-${textCryptoMode.name}-$textCryptoManagedKeyRevision',
            ),
            purpose: textCryptoIsEncrypt
                ? ToolboxManagedKeyPurpose.recipientPublic
                : ToolboxManagedKeyPurpose.recipientPrivate,
            repository: textCryptoManagedKeyRepository,
            onManageKeys: widget.onManageKeys,
            enabled: !textCryptoBusy,
            onChanged: _adoptTextCryptoRecipientKey,
          ),
        const SizedBox(height: 12),
        if (!textCryptoUseManagedKey)
          ..._buildTextCryptoSymmetricCredentials(context)
        else if (!textCryptoIsEncrypt && textCryptoRecipientKey != null)
          _buildTextCryptoPrivateKeyPassphrase(context),
        if (!textCryptoIsEncrypt) ...<Widget>[
          const SizedBox(height: 12),
          ToolboxManagedAsymmetricKeySelector(
            key: ValueKey<String>(
              'text-verification-key-$textCryptoManagedKeyRevision',
            ),
            purpose: ToolboxManagedKeyPurpose.verificationPublic,
            repository: textCryptoManagedKeyRepository,
            onManageKeys: widget.onManageKeys,
            enabled: !textCryptoBusy,
            onChanged: (selection) {
              if (mounted) {
                textCryptoChangeParameters(
                  () => textCryptoVerificationKey = selection,
                );
              }
            },
          ),
        ],
      ],
    );
  }

  void _adoptTextCryptoRecipientKey(
    ToolboxManagedAsymmetricKeySelection? selection,
  ) {
    if (!mounted) {
      return;
    }
    if (selection != null) {
      textCryptoCredentialInput.clear();
    }
    textCryptoRecipientKeyCredentialInput.clear();
    textCryptoChangeParameters(() {
      textCryptoRecipientKey = selection;
      if (selection != null) {
        textCryptoWipeKeyFile();
        textCryptoCombinedKeyFile = null;
      }
      if (textCryptoIsEncrypt &&
          selection?.record.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2) {
        textCryptoAlgorithm = ToolboxCryptoAlgorithm.sm4Gcm;
      }
    });
  }

  List<Widget> _buildTextCryptoSymmetricCredentials(BuildContext context) {
    final keyFile = textCryptoCombinedKeyFile;
    return <Widget>[
      NativeCredentialInputField(
        controlId: 'crypto_text_native_credential_prompt',
        controller: textCryptoCredentialInput,
        title: cryptoToolText(context, 'toolbox.crypto.file.passphrase_label'),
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
        enabled: !textCryptoBusy,
        onCleared: () => textCryptoChangeParameters(() {}),
        onCapture: _captureTextCryptoCredential,
      ),
      const SizedBox(height: 12),
      Row(
        children: <Widget>[
          Expanded(
            child: OutlinedButton.icon(
              key: const ValueKey<String>('crypto_text_keyfile_pick_button'),
              onPressed: textCryptoBusy ? null : textCryptoPickKeyFiles,
              icon: const Icon(Icons.upload_file_rounded),
              label: Text(
                cryptoToolText(context, 'toolbox.crypto.file.pick_key_files'),
              ),
            ),
          ),
          const SizedBox(width: 10),
          IconButton.filledTonal(
            tooltip: cryptoToolText(
              context,
              'toolbox.crypto.file.clear_key_files',
            ),
            onPressed: textCryptoBusy || keyFile == null
                ? null
                : textCryptoClearKeyFiles,
            icon: const Icon(Icons.key_off_rounded),
          ),
        ],
      ),
      const SizedBox(height: 12),
      CryptoToolPreviewFrame(
        child: keyFile == null
            ? Text(cryptoToolText(context, 'toolbox.crypto.file.no_key_files'))
            : CryptoMetricRow(
                label: cryptoToolText(context, 'toolbox.crypto.common.sha256'),
                value: keyFile.sha256,
              ),
      ),
    ];
  }

  Future<void> _captureTextCryptoCredential() async {
    final encrypting = textCryptoIsEncrypt;
    try {
      final captured = await textCryptoCredentialInput.capture(
        () => textCryptoCredential.prompt(
          context: context,
          argon2MemoryKib: 0,
          confirmation: encrypting && textCryptoConfirmNewCredentials,
          allowEmpty: textCryptoCombinedKeyFile != null,
          minimumUnicodeScalars: textCryptoCombinedKeyFile != null ? 0 : 1,
          purpose: encrypting
              ? NativeCryptoCredentialPurpose.textEncrypt
              : NativeCryptoCredentialPurpose.textDecrypt,
          warnIfWeak: encrypting,
        ),
      );
      if (captured && mounted) {
        textCryptoChangeParameters(() {});
      }
    } on Object catch (error) {
      if (mounted) {
        textCryptoSetError(
          encrypting
              ? 'toolbox.crypto.text.encrypt_failed'
              : 'toolbox.crypto.text.decrypt_failed',
          error,
          operationEpoch: textCryptoOperationEpoch.begin(),
        );
      }
    }
  }

  Widget _buildTextCryptoPrivateKeyPassphrase(BuildContext context) {
    return NativeCredentialInputField(
      controlId: 'crypto_text_recipient_private_native_prompt',
      controller: textCryptoRecipientKeyCredentialInput,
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
      enabled: !textCryptoBusy,
      onCleared: () => textCryptoChangeParameters(() {}),
      onCapture: _captureTextCryptoRecipientKeyCredential,
    );
  }

  Future<void> _captureTextCryptoRecipientKeyCredential() async {
    try {
      final captured = await textCryptoRecipientKeyCredentialInput
          .captureRequiredHandle(
            () => textCryptoPrivateKeyCredential.prompt(
              context: context,
              confirmation: false,
            ),
          );
      if (captured && mounted) {
        textCryptoChangeParameters(() {});
      }
    } on Object catch (error) {
      if (mounted) {
        textCryptoSetError(
          'toolbox.crypto.text.decrypt_failed',
          error,
          operationEpoch: textCryptoOperationEpoch.begin(),
        );
      }
    }
  }

  @override
  Widget textCryptoBuildActionPanel(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: FilledButton.icon(
        key: const ValueKey<String>('crypto_text_action_button'),
        onPressed: textCryptoBusy
            ? null
            : (textCryptoIsEncrypt
                  ? textCryptoEncryptText
                  : textCryptoDecryptText),
        icon: Icon(
          textCryptoIsEncrypt ? Icons.lock_rounded : Icons.lock_open_rounded,
        ),
        label: Text(
          textCryptoBusy
              ? cryptoToolText(context, 'toolbox.crypto.common.working')
              : cryptoToolText(
                  context,
                  textCryptoIsEncrypt
                      ? 'toolbox.crypto.text.encrypt_button'
                      : 'toolbox.crypto.text.decrypt_button',
                ),
        ),
      ),
    );
  }

  @override
  Widget textCryptoBuildResultPanel(BuildContext context) {
    final output = textCryptoOutputText;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.text.result_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.text.result_subtitle'),
      children: <Widget>[
        if (output == null || output.isEmpty)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.text.no_result'),
            ),
          )
        else ...<Widget>[
          if (!textCryptoIsEncrypt)
            CommunicationArtifactReturn(
              text: output,
              enabled: !textCryptoBusy,
              onReturn: widget.onCommunicationReturn,
            ),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.text.output_size',
              params: {'bytes': textCryptoOutputSize},
            ),
          ),
          if (output.length > 2048)
            Text(cryptoToolText(context, 'toolbox.crypto.text.preview_only')),
          const SizedBox(height: 12),
          Row(
            children: <Widget>[
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: textCryptoBusy
                      ? null
                      : () => textCryptoCopyText(output),
                  icon: const Icon(Icons.copy_rounded),
                  label: Text(
                    cryptoToolText(context, 'toolbox.crypto.text.copy_result'),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              IconButton.filledTonal(
                tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
                onPressed: textCryptoBusy ? null : textCryptoClearResult,
                icon: const Icon(Icons.delete_sweep_rounded),
              ),
            ],
          ),
          const SizedBox(height: 8),
          OutlinedButton.icon(
            key: const ValueKey('crypto_text_save_txt'),
            onPressed: textCryptoBusy ? null : () => _saveText(output),
            icon: const Icon(Icons.save_alt_rounded),
            label: Text(
              cryptoToolText(
                context,
                textCryptoIsEncrypt
                    ? 'toolbox.crypto.text.save_cipher'
                    : 'toolbox.crypto.public_share.save_plaintext',
              ),
            ),
          ),
          const SizedBox(height: 10),
          CryptoToolPreviewFrame(
            child: CipherVaultSensitiveText(
              output.length <= 2048
                  ? output
                  : String.fromCharCodes(output.runes.take(2048)),
            ),
          ),
        ],
      ],
    );
  }

  Future<void> _saveText(String output) async {
    if (textCryptoBusy || !identical(output, textCryptoOutputText)) return;
    final epoch = textCryptoOperationEpoch.begin();
    final encrypted = textCryptoIsEncrypt;
    bool current() =>
        textCryptoIsOperationCurrent(epoch) &&
        identical(output, textCryptoOutputText) &&
        ModalRoute.of(context)?.isCurrent != false;
    if (!encrypted) {
      final confirmed = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => AlertDialog(
          content: Text(
            cryptoToolText(ctx, 'toolbox.crypto.text.plain_warning'),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: Text(
                cryptoToolText(
                  ctx,
                  'toolbox.crypto.public_share.save_plaintext',
                ),
              ),
            ),
          ],
        ),
      );
      if (confirmed != true || !mounted || !current()) return;
    }
    setState(() {
      textCryptoBusy = true;
      textCryptoError = null;
      textCryptoStatusMessage = null;
    });
    final bytes = utf8.encode(output);
    final name = encrypted ? 'encrypted.txt' : 'decrypted.txt';
    try {
      final result = await saveCryptoBytesPurposeBound(
        interactionCoordinator: textCryptoKeyFilePickerCoordinator,
        useAndroidDocumentSave: true,
        allowReplacingSelectedFile: false,
        allowLocalFallback: encrypted,
        purpose: 'text-crypto-export',
        dialogTitle: cryptoToolText(
          context,
          encrypted
              ? 'toolbox.crypto.text.save_cipher'
              : 'toolbox.crypto.public_share.save_plaintext',
        ),
        fileName: name,
        extension: 'txt',
        bytes: bytes,
        fallbackSegments: const ['cipher_vault', 'files'],
        fallbackFileName: name,
        isCurrent: current,
      );
      if (!mounted || !current()) return;
      setState(() {
        switch (result.outcome) {
          case ToolboxPickerSaveOutcome.committed:
            textCryptoStatusMessage = cryptoToolText(
              context,
              'toolbox.crypto.dense_text.saved',
            );
          case ToolboxPickerSaveOutcome.indeterminate:
            textCryptoError = cryptoToolText(
              context,
              'toolbox.crypto.common.export_indeterminate',
            );
          case ToolboxPickerSaveOutcome.cancelledBeforeCommit:
            break;
        }
      });
    } on Object {
      if (mounted && current()) {
        setState(
          () => textCryptoError = cryptoToolText(
            context,
            'toolbox.crypto.error.operation_failed_redacted',
          ),
        );
      }
    } finally {
      wipeCryptoBytes(bytes);
      if (textCryptoIsOperationCurrent(epoch)) {
        setState(() => textCryptoBusy = false);
      }
    }
  }
}
