import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageConfigControls<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Widget contentMediaBuildCredentialPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.file.credential_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.credential_subtitle',
      ),
      children: <Widget>[
        _buildContentMediaCredentialModePicker(context),
        const SizedBox(height: 10),
        if (contentMediaCredentialMode == ContentMediaCredentialMode.passphrase)
          ..._buildContentMediaSymmetricCredentials(context)
        else ...<Widget>[
          _buildContentMediaRecipientKeySelector(),
          if (!contentMediaIsEncode) ...<Widget>[
            const SizedBox(height: 10),
            _buildContentMediaPrivateKeyPassphrase(context),
          ],
        ],
        if (!contentMediaIsEncode) ...<Widget>[
          const SizedBox(height: 12),
          ToolboxManagedAsymmetricKeySelector(
            key: ValueKey<String>(
              'content-media-verification-$contentMediaManagedKeyRevision',
            ),
            purpose: ToolboxManagedKeyPurpose.verificationPublic,
            enabled: !contentMediaBusy,
            repository: contentMediaManagedKeyRepository,
            showAlgorithmFilter: true,
            onManageKeys: widget.onManageKeys,
            onChanged: (selection) {
              if (mounted) {
                setState(() => contentMediaVerificationKey = selection);
              }
            },
          ),
        ],
        const SizedBox(height: 12),
        contentMediaBuildSessionLimitPanel(context),
      ],
    );
  }

  Widget _buildContentMediaCredentialModePicker(BuildContext context) {
    return CryptoToolSegmentedField<ContentMediaCredentialMode>(
      key: const ValueKey<String>('content_media_credential_mode'),
      label: cryptoToolText(
        context,
        'toolbox.crypto.managed_key.credential_mode_label',
      ),
      value: contentMediaCredentialMode,
      options: <CryptoToolOption<ContentMediaCredentialMode>>[
        const CryptoToolOption<ContentMediaCredentialMode>(
          value: ContentMediaCredentialMode.passphrase,
          labelKey: 'toolbox.crypto.managed_key.credential_mode_passphrase',
        ),
        CryptoToolOption<ContentMediaCredentialMode>(
          value: ContentMediaCredentialMode.managedKey,
          labelKey: contentMediaIsEncode
              ? 'toolbox.crypto.managed_key.credential_mode_public_key'
              : 'toolbox.crypto.managed_key.credential_mode_private_key',
        ),
      ],
      onChanged: contentMediaBusy ? null : _changeContentMediaCredentialMode,
    );
  }

  Widget _buildContentMediaRecipientKeySelector() {
    return ToolboxManagedAsymmetricKeySelector(
      key: ValueKey<String>(
        'content-media-recipient-${contentMediaMode.name}-$contentMediaManagedKeyRevision',
      ),
      purpose: contentMediaIsEncode
          ? ToolboxManagedKeyPurpose.recipientPublic
          : ToolboxManagedKeyPurpose.recipientPrivate,
      enabled: !contentMediaBusy,
      repository: contentMediaManagedKeyRepository,
      showAlgorithmFilter: true,
      onManageKeys: widget.onManageKeys,
      onChanged: _adoptContentMediaRecipientKey,
    );
  }

  void _changeContentMediaCredentialMode(ContentMediaCredentialMode mode) {
    contentMediaResetContentMediaSourceInteraction();
    contentMediaCredentialInput.clear();
    contentMediaRecipientKeyCredentialInput.clear();
    if (mode == ContentMediaCredentialMode.managedKey) {
      contentMediaWipeCombinedKeyFile();
      contentMediaCombinedKeyFile = null;
    }
    setState(() {
      contentMediaCredentialMode = mode;
      contentMediaRecipientKey = null;
      contentMediaManagedKeyRevision += 1;
      contentMediaClearResultOnly();
      contentMediaError = null;
      contentMediaStatusMessage = null;
    });
  }

  void _adoptContentMediaRecipientKey(
    ToolboxManagedAsymmetricKeySelection? selection,
  ) {
    if (!mounted) {
      return;
    }
    if (selection != null) {
      contentMediaCredentialInput.clear();
    }
    contentMediaRecipientKeyCredentialInput.clear();
    setState(() {
      contentMediaRecipientKey = selection;
      if (selection != null) {
        contentMediaWipeCombinedKeyFile();
        contentMediaCombinedKeyFile = null;
      }
      if (contentMediaIsEncode &&
          selection?.record.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2) {
        contentMediaAlgorithm = ToolboxCryptoAlgorithm.sm4Gcm;
      }
    });
  }

  List<Widget> _buildContentMediaSymmetricCredentials(BuildContext context) {
    final keyFile = contentMediaCombinedKeyFile;
    return <Widget>[
      NativeCredentialInputField(
        controlId: 'content_media_native_credential_prompt',
        controller: contentMediaCredentialInput,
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
        enabled: !contentMediaBusy,
        onCapture: _captureContentMediaCredential,
      ),
      const SizedBox(height: 10),
      contentMediaBuildContentMediaKeyFileActionRow(context),
      const SizedBox(height: 12),
      CryptoToolPreviewFrame(
        child: keyFile == null
            ? Text(cryptoToolText(context, 'toolbox.crypto.file.no_key_files'))
            : Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.file.key_files_selected',
                      params: <String, Object?>{
                        'count': keyFile.entries.length,
                        'size': formatCryptoBytes(keyFile.length),
                      },
                    ),
                  ),
                  const SizedBox(height: 8),
                  CryptoMetricRow(
                    label: cryptoToolText(
                      context,
                      'toolbox.crypto.common.sha256',
                    ),
                    value: keyFile.sha256,
                  ),
                  CryptoMetricRow(
                    label: cryptoToolText(
                      context,
                      'toolbox.crypto.common.size',
                    ),
                    value: formatCryptoBytes(keyFile.length),
                  ),
                ],
              ),
      ),
    ];
  }

  Future<void> _captureContentMediaCredential() async {
    final encoding = contentMediaIsEncode;
    try {
      final captured = await contentMediaCredentialInput.capture(
        () => contentMediaCredential.prompt(
          context: context,
          argon2MemoryKib: encoding
              ? contentMediaStrength.argon2MemoryKib
              : ToolboxCryptoStrength.extreme.argon2MemoryKib,
          confirmation: encoding && contentMediaConfirmNewCredentials,
          allowEmpty: contentMediaCombinedKeyFile != null,
          minimumUnicodeScalars: contentMediaCombinedKeyFile != null ? 0 : 1,
          purpose: encoding
              ? NativeCryptoCredentialPurpose.mediaEncrypt
              : NativeCryptoCredentialPurpose.mediaDecrypt,
          warnIfWeak: encoding,
        ),
      );
      if (captured && mounted) {
        setState(() {
          contentMediaError = null;
          contentMediaStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        contentMediaSetError(
          encoding
              ? 'toolbox.crypto.content_media.encode_failed'
              : 'toolbox.crypto.content_media.decode_failed',
          error,
          operationEpoch: contentMediaOperationEpoch.begin(),
        );
      }
    }
  }

  Widget _buildContentMediaPrivateKeyPassphrase(BuildContext context) {
    return NativeCredentialInputField(
      controlId: 'content_media_recipient_private_native_prompt',
      controller: contentMediaRecipientKeyCredentialInput,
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
      enabled: !contentMediaBusy,
      onCapture: _captureContentMediaRecipientKeyCredential,
    );
  }

  Future<void> _captureContentMediaRecipientKeyCredential() async {
    try {
      final captured = await contentMediaRecipientKeyCredentialInput
          .captureRequiredHandle(
            () => contentMediaPrivateKeyCredential.prompt(
              context: context,
              confirmation: false,
            ),
          );
      if (captured && mounted) {
        setState(() {
          contentMediaError = null;
          contentMediaStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        contentMediaSetError(
          'toolbox.crypto.content_media.decode_failed',
          error,
          operationEpoch: contentMediaOperationEpoch.begin(),
        );
      }
    }
  }

  @override
  Widget contentMediaBuildSessionLimitPanel(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerHighest.withValues(
          alpha: 0.45,
        ),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(context, 'toolbox.crypto.content_media.limit_title'),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            cryptoToolText(context, 'toolbox.crypto.file.last_delivery_note'),
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(height: 12),
          LayoutBuilder(
            builder: (context, constraints) {
              final maxErrorsField = TextField(
                key: const ValueKey<String>('content_media_max_errors_field'),
                controller: contentMediaMaxErrorsController,
                enabled: !contentMediaBusy,
                keyboardType: TextInputType.number,
                decoration: InputDecoration(
                  labelText: cryptoToolText(
                    context,
                    'toolbox.crypto.file.max_errors_label',
                  ),
                  helperText: cryptoToolText(
                    context,
                    'toolbox.crypto.file.max_errors_helper',
                  ),
                  border: const OutlineInputBorder(),
                ),
              );
              final maxDecryptsField = TextField(
                key: const ValueKey<String>('content_media_max_decrypts_field'),
                controller: contentMediaMaxDecryptsController,
                enabled: !contentMediaBusy,
                keyboardType: TextInputType.number,
                decoration: InputDecoration(
                  labelText: cryptoToolText(
                    context,
                    'toolbox.crypto.file.max_decrypts_label',
                  ),
                  helperText: cryptoToolText(
                    context,
                    'toolbox.crypto.file.max_decrypts_helper',
                  ),
                  border: const OutlineInputBorder(),
                ),
              );
              if (constraints.maxWidth < 420) {
                return Column(
                  children: <Widget>[
                    maxErrorsField,
                    const SizedBox(height: 10),
                    maxDecryptsField,
                  ],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Expanded(child: maxErrorsField),
                  const SizedBox(width: 10),
                  Expanded(child: maxDecryptsField),
                ],
              );
            },
          ),
        ],
      ),
    );
  }

  @override
  Widget contentMediaBuildContentMediaKeyFileActionRow(BuildContext context) {
    final keyFile = contentMediaCombinedKeyFile;
    final importButton = OutlinedButton.icon(
      onPressed: contentMediaBusy ? null : contentMediaPickKeyFiles,
      icon: const Icon(Icons.upload_file_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.file.import_key_files'),
      ),
    );
    final generateButton = OutlinedButton.icon(
      onPressed: contentMediaBusy
          ? null
          : contentMediaShowGenerateKeyFileDialog,
      icon: const Icon(Icons.casino_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.file.generate_key_file'),
      ),
    );
    final exportButton = OutlinedButton.icon(
      onPressed: contentMediaBusy || keyFile == null
          ? null
          : contentMediaExportCurrentKeyFile,
      icon: const Icon(Icons.ios_share_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.file.export_key_file'),
      ),
    );
    final clearButton = IconButton.filledTonal(
      tooltip: cryptoToolText(context, 'toolbox.crypto.file.clear_key_files'),
      onPressed: contentMediaBusy || keyFile == null
          ? null
          : contentMediaClearKeyFiles,
      icon: const Icon(Icons.key_off_rounded),
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 420) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              importButton,
              const SizedBox(height: 8),
              generateButton,
              const SizedBox(height: 8),
              exportButton,
              const SizedBox(height: 6),
              Align(alignment: Alignment.centerRight, child: clearButton),
            ],
          );
        }
        return Column(
          children: <Widget>[
            Row(
              children: <Widget>[
                Expanded(child: importButton),
                const SizedBox(width: 10),
                Expanded(child: generateButton),
              ],
            ),
            const SizedBox(height: 10),
            Row(
              children: <Widget>[
                Expanded(child: exportButton),
                const SizedBox(width: 10),
                clearButton,
              ],
            ),
          ],
        );
      },
    );
  }

  @override
  Widget contentMediaBuildActionPanel(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.icon(
            key: const ValueKey<String>('content_media_action_button'),
            onPressed: contentMediaBusy
                ? null
                : (contentMediaIsEncode
                      ? contentMediaEncodeContent
                      : contentMediaDecodeContent),
            icon: Icon(
              contentMediaIsEncode
                  ? Icons.auto_awesome_mosaic
                  : Icons.lock_open_rounded,
            ),
            label: Text(
              contentMediaBusy
                  ? cryptoToolText(context, 'toolbox.crypto.common.working')
                  : cryptoToolText(
                      context,
                      contentMediaIsEncode
                          ? 'toolbox.crypto.content_media.encode_button'
                          : 'toolbox.crypto.content_media.decode_button',
                    ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        IconButton.filledTonal(
          tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
          onPressed: contentMediaBusy ? null : contentMediaClearAll,
          icon: const Icon(Icons.delete_sweep_rounded),
        ),
      ],
    );
  }
}
