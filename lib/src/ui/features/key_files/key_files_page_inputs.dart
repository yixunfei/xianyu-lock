import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageInputs<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Widget keyFilesBuildRandomPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.random_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.keyfile.random_subtitle',
      ),
      children: <Widget>[
        keyFilesBuildLengthField(context),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const ValueKey<String>('crypto_keyfile_random_button'),
            onPressed: keyFilesBusy ? null : keyFilesGenerateRandom,
            icon: const Icon(Icons.casino_rounded),
            label: Text(
              keyFilesBusy
                  ? cryptoToolText(context, 'toolbox.crypto.common.working')
                  : cryptoToolText(
                      context,
                      'toolbox.crypto.keyfile.generate_random',
                    ),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget keyFilesBuildPassphrasePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.derive_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.keyfile.derive_subtitle',
      ),
      children: <Widget>[
        keyFilesBuildLengthField(context),
        const SizedBox(height: 12),
        NativeCredentialInputField(
          controlId: 'crypto_keyfile_native_credential_notice',
          controller: keyFilesCredentialInput,
          title: cryptoToolText(
            context,
            'toolbox.crypto.keyfile.passphrase_label',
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
          enabled: !keyFilesBusy,
          onCapture: _captureKeyFilesCredential,
          onCleared: keyFilesDropDerivedResultForInputChange,
        ),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('crypto_keyfile_salt_field'),
          controller: keyFilesSaltController,
          enabled: !keyFilesBusy,
          onChanged: (_) => keyFilesDropDerivedResultForInputChange(),
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.keyfile.salt_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.keyfile.salt_helper',
            ),
            suffixIcon: IconButton(
              tooltip: cryptoToolText(
                context,
                'toolbox.crypto.keyfile.regenerate_salt',
              ),
              onPressed: keyFilesBusy ? null : keyFilesRegenerateDerivationSalt,
              icon: const Icon(Icons.refresh_rounded),
            ),
          ),
        ),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxCryptoStrength>(
          label: cryptoToolText(context, 'toolbox.crypto.file.strength_label'),
          value: keyFilesStrength,
          options: const <CryptoToolOption<ToolboxCryptoStrength>>[
            CryptoToolOption<ToolboxCryptoStrength>(
              value: ToolboxCryptoStrength.standard,
              labelKey: 'toolbox.crypto.strength.standard',
            ),
            CryptoToolOption<ToolboxCryptoStrength>(
              value: ToolboxCryptoStrength.strong,
              labelKey: 'toolbox.crypto.strength.strong',
            ),
            CryptoToolOption<ToolboxCryptoStrength>(
              value: ToolboxCryptoStrength.extreme,
              labelKey: 'toolbox.crypto.strength.extreme',
            ),
          ],
          onChanged: keyFilesBusy
              ? (_) {}
              : (value) {
                  if (keyFilesStrength == value) return;
                  keyFilesDropDerivedResultForInputChange();
                  setState(() => keyFilesStrength = value);
                },
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const ValueKey<String>('crypto_keyfile_derive_button'),
            onPressed: keyFilesBusy ? null : keyFilesDeriveFromPassphrase,
            icon: const Icon(Icons.password_rounded),
            label: Text(
              keyFilesBusy
                  ? cryptoToolText(context, 'toolbox.crypto.common.working')
                  : cryptoToolText(
                      context,
                      'toolbox.crypto.keyfile.derive_button',
                    ),
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _captureKeyFilesCredential() async {
    try {
      final captured = await keyFilesCredentialInput.capture(
        () => keyFilesCredential.prompt(
          context: context,
          argon2MemoryKib: 0,
          confirmation: keyFilesConfirmNewCredentials,
          allowEmpty: false,
          minimumUnicodeScalars: 1,
          purpose: NativeCryptoCredentialPurpose.keyDerivation,
          warnIfWeak: true,
        ),
      );
      if (captured && mounted) {
        keyFilesDropDerivedResultForInputChange();
      }
    } on Object catch (error) {
      if (mounted) {
        keyFilesSetError(
          'toolbox.crypto.keyfile.derive_failed',
          error,
          operationEpoch: keyFilesOperationEpoch.begin(),
        );
      }
    }
  }

  @override
  Widget keyFilesBuildCombinePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.combine_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.keyfile.combine_subtitle',
      ),
      children: <Widget>[
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const ValueKey<String>('crypto_keyfile_combine_button'),
            style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
            onPressed: keyFilesBusy ? null : keyFilesCombineImported,
            icon: const Icon(Icons.merge_type_rounded),
            label: Text(
              keyFilesBusy
                  ? cryptoToolText(context, 'toolbox.crypto.common.working')
                  : cryptoToolText(
                      context,
                      'toolbox.crypto.keyfile.pick_and_combine',
                    ),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget keyFilesBuildLengthField(BuildContext context) {
    return TextField(
      key: const ValueKey<String>('crypto_keyfile_length_field'),
      controller: keyFilesLengthController,
      enabled: !keyFilesBusy,
      keyboardType: TextInputType.number,
      onChanged: (_) {
        if (keyFilesInvalidLength) {
          setState(() => keyFilesInvalidLength = false);
        }
        keyFilesDropDerivedResultForInputChange();
      },
      decoration: InputDecoration(
        labelText: cryptoToolText(
          context,
          'toolbox.crypto.keyfile.length_label',
        ),
        helperText: cryptoToolText(
          context,
          'toolbox.crypto.keyfile.length_helper',
        ),
        errorMaxLines: 3,
        errorText: keyFilesInvalidLength
            ? cryptoToolText(
                context,
                'toolbox.crypto.keyfile.invalid_length',
                params: {
                  'min': ToolboxCryptoService.minKeyFileBytes,
                  'max': ToolboxCryptoService.maxKeyFileBytes,
                },
              )
            : null,
      ),
    );
  }
}
