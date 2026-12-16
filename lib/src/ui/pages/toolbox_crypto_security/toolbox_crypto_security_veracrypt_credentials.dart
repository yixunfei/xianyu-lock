import '../../features/veracrypt/veracrypt_security_work.dart';
import '../../features/veracrypt/veracrypt_source_picker.dart';
import '../../features/veracrypt/veracrypt_page_base.dart';
import '../../features/veracrypt/veracrypt_page_dependencies.dart';
import 'toolbox_crypto_security_veracrypt_form_sections.dart';

mixin VeraCryptPageCredentialFields<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptPageCreateDestinationFields<TConfig> {
  Widget veraCryptBuildHiddenVolumeSection(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        border: Border.all(color: theme.colorScheme.outlineVariant),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SwitchListTile.adaptive(
            key: const ValueKey<String>(
              'crypto_veracrypt_create_hidden_volume_switch',
            ),
            contentPadding: EdgeInsets.zero,
            value: veraCryptCreateHiddenVolume,
            onChanged: veraCryptCreateBusy
                ? null
                : _veraCryptSetHiddenVolumeEnabled,
            title: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.hidden_volume',
              ),
            ),
            subtitle: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.hidden_volume_helper',
              ),
            ),
          ),
          if (veraCryptCreateHiddenVolume) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.hidden_full_format_note',
              ),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
                height: 1.35,
              ),
            ),
            ..._veraCryptBuildHiddenVolumeFields(context, theme),
          ],
        ],
      ),
    );
  }

  List<Widget> _veraCryptBuildHiddenVolumeFields(
    BuildContext context,
    ThemeData theme,
  ) {
    return <Widget>[
      const SizedBox(height: 12),
      _veraCryptBuildNativeCredentialNotice(
        context,
        keyName: 'crypto_veracrypt_hidden_native_credential_notice',
        forCreate: true,
        hidden: true,
      ),
      const SizedBox(height: 12),
      _veraCryptBuildHiddenCreateKdfField(context),
      const SizedBox(height: 12),
      _veraCryptBuildHiddenCreateCipherField(context),
      const SizedBox(height: 12),
      buildVeraCryptHiddenCapacityFields(
        context: context,
        sizeController: veraCryptHiddenCreateSizeController,
        sizeUnit: veraCryptHiddenCreateSizeUnit,
        busy: veraCryptCreateBusy,
        onSizeUnitChanged: (value) =>
            setState(() => veraCryptHiddenCreateSizeUnit = value),
      ),
      const SizedBox(height: 12),
      ...buildVeraCryptAdvancedCredentialFields(
        context: context,
        forCreate: true,
        pimController: veraCryptHiddenCreatePimController,
        keyFileBusy: veraCryptHiddenCreateKeyFileBusy,
        keyFileName: veraCryptHiddenCreateKeyFileName,
        onPickKeyFile: veraCryptPickHiddenCreateKeyFile,
        onClearKeyFile: veraCryptClearHiddenCreateKeyFile,
        unlockBusy: veraCryptCreateBusy,
        keyPrefix: 'crypto_veracrypt_hidden_create',
      ),
      const SizedBox(height: 12),
      OutlinedButton.icon(
        key: const ValueKey<String>(
          'crypto_veracrypt_hidden_create_pick_file_button',
        ),
        onPressed: veraCryptCreateBusy
            ? null
            : veraCryptPickHiddenCreateSourceFile,
        icon: const Icon(Icons.visibility_off_rounded),
        label: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.hidden_pick_file',
          ),
        ),
      ),
      const SizedBox(height: 8),
      Text(
        veraCryptCreateSourceSummary(context, veraCryptHiddenCreateSources),
        style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
      ),
    ];
  }

  void _veraCryptSetHiddenVolumeEnabled(bool enabled) {
    setState(() {
      veraCryptCreateHiddenVolume = enabled;
      if (enabled) {
        veraCryptCreateFormat = ToolboxVeraCryptCreateFormat.full;
        return;
      }
      veraCryptHiddenCreatePimController.clear();
      veraCryptDisposeHiddenCreateSources();
      veraCryptDisposeHiddenCreateKeyFileInspection();
    });
  }

  List<Widget> veraCryptBuildCredentialFields(
    BuildContext context, {
    required bool forCreate,
  }) {
    return <Widget>[
      _veraCryptBuildNativeCredentialNotice(
        context,
        keyName: forCreate
            ? 'crypto_veracrypt_create_native_credential_notice'
            : 'crypto_veracrypt_unlock_native_credential_notice',
        forCreate: forCreate,
      ),
      const SizedBox(height: 10),
      TextButton.icon(
        key: const ValueKey<String>(
          'crypto_veracrypt_advanced_credentials_button',
        ),
        onPressed: () {
          setState(
            () => veraCryptShowAdvancedUnlock = !veraCryptShowAdvancedUnlock,
          );
        },
        icon: Icon(
          veraCryptShowAdvancedUnlock
              ? Icons.expand_less_rounded
              : Icons.expand_more_rounded,
        ),
        label: Text(
          cryptoToolText(
            context,
            forCreate
                ? 'toolbox.crypto.veracrypt.create.advanced_credentials'
                : 'toolbox.crypto.veracrypt.advanced_unlock',
          ),
        ),
      ),
      if (veraCryptShowAdvancedUnlock) ...<Widget>[
        const SizedBox(height: 8),
        ..._veraCryptBuildAdvancedCredentialFields(
          context,
          forCreate: forCreate,
        ),
      ],
    ];
  }

  Widget _veraCryptBuildNativeCredentialNotice(
    BuildContext context, {
    required String keyName,
    required bool forCreate,
    bool hidden = false,
  }) {
    return NativeCredentialInputField(
      controlId: keyName,
      controller: hidden
          ? veraCryptHiddenCredentialInput
          : veraCryptPrimaryCredentialInput,
      title: cryptoToolText(
        context,
        hidden
            ? 'toolbox.crypto.veracrypt.create.hidden_passphrase'
            : 'toolbox.crypto.veracrypt.passphrase',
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
      enabled: !(forCreate ? veraCryptCreateBusy : veraCryptUnlockBusy),
      onCapture: () =>
          _veraCryptCaptureCredential(forCreate: forCreate, hidden: hidden),
    );
  }

  Future<void> _veraCryptCaptureCredential({
    required bool forCreate,
    required bool hidden,
  }) async {
    final pimController = hidden
        ? veraCryptHiddenCreatePimController
        : veraCryptPimController;
    final pim = parseVeraCryptPimInput(pimController.text);
    if (pim == null) {
      setState(() {
        veraCryptError = cryptoToolText(
          context,
          hidden
              ? 'toolbox.crypto.veracrypt.create.hidden_pim_invalid'
              : 'toolbox.crypto.veracrypt.material_invalid_pim',
        );
      });
      return;
    }
    final memoryBytes = forCreate
        ? veraCryptCreateMemoryHardBytes(
            kdf: hidden ? veraCryptHiddenCreateKdf : veraCryptCreateKdf,
            pim: pim,
          )
        : veraCryptUnlockMemoryHardBytes(pim);
    final controller = hidden
        ? veraCryptHiddenCredentialInput
        : veraCryptPrimaryCredentialInput;
    try {
      final captured = await controller.capture(
        () => veraCryptCredential.prompt(
          context: context,
          argon2MemoryKib: memoryBytes ~/ 1024,
          confirmation: forCreate && veraCryptConfirmNewCredentials,
          allowEmpty: !forCreate && veraCryptKeyFileInspection != null,
          minimumUnicodeScalars:
              !forCreate && veraCryptKeyFileInspection != null ? 0 : 1,
          purpose: forCreate
              ? hidden
                    ? NativeCryptoCredentialPurpose.veraCryptHiddenCreate
                    : NativeCryptoCredentialPurpose.veraCryptCreate
              : NativeCryptoCredentialPurpose.veraCryptUnlock,
          warnIfWeak: forCreate,
        ),
      );
      if (captured && mounted) {
        final validationLease = controller.duplicateSelection();
        try {
          final credential = validationLease.credential;
          if (credential != null &&
              credential.utf8Length >
                  ToolboxVeraCryptService.maxPassphraseBytes) {
            controller.clear();
            setState(() {
              veraCryptError = cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.note.header_unlock_passphrase_too_long',
              );
            });
            return;
          }
        } finally {
          validationLease.dispose();
        }
        setState(() => veraCryptError = null);
      }
    } on Object catch (error) {
      if (mounted) {
        setState(() => veraCryptError = veraCryptFriendlyVeraCryptError(error));
      }
    }
  }

  List<Widget> _veraCryptBuildAdvancedCredentialFields(
    BuildContext context, {
    required bool forCreate,
  }) {
    return buildVeraCryptAdvancedCredentialFields(
      context: context,
      forCreate: forCreate,
      pimController: veraCryptPimController,
      keyFileBusy: veraCryptKeyFileBusy,
      keyFileName: veraCryptKeyFileName,
      onPickKeyFile: veraCryptPickKeyFile,
      onClearKeyFile: veraCryptClearKeyFile,
      unlockBusy: veraCryptUnlockBusy,
    );
  }

  Widget veraCryptBuildCreateKdfField(BuildContext context) {
    return _veraCryptBuildKdfField(
      context: context,
      keyName: 'crypto_veracrypt_create_kdf_field',
      value: veraCryptCreateKdf,
      onChanged: (value) => setState(() => veraCryptCreateKdf = value),
    );
  }

  Widget _veraCryptBuildHiddenCreateKdfField(BuildContext context) {
    return _veraCryptBuildKdfField(
      context: context,
      keyName: 'crypto_veracrypt_hidden_create_kdf_field',
      value: veraCryptHiddenCreateKdf,
      onChanged: (value) => setState(() => veraCryptHiddenCreateKdf = value),
    );
  }

  Widget _veraCryptBuildKdfField({
    required BuildContext context,
    required String keyName,
    required ToolboxVeraCryptKdf value,
    required ValueChanged<ToolboxVeraCryptKdf> onChanged,
  }) {
    final compatibleKdfs = ToolboxVeraCryptService.candidateKdfs.where(
      (candidate) => candidate != ToolboxVeraCryptKdf.argon2id,
    );
    return DropdownButtonFormField<ToolboxVeraCryptKdf>(
      key: ValueKey<String>(keyName),
      initialValue: value,
      isExpanded: true,
      decoration: InputDecoration(
        labelText: cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.create.kdf',
        ),
        border: const OutlineInputBorder(),
      ),
      items: <DropdownMenuItem<ToolboxVeraCryptKdf>>[
        for (final kdf in compatibleKdfs)
          DropdownMenuItem<ToolboxVeraCryptKdf>(
            value: kdf,
            child: Text(
              cryptoToolText(context, kdf.labelKey),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
      ],
      onChanged: veraCryptCreateBusy
          ? null
          : (selected) {
              if (selected != null) {
                onChanged(selected);
              }
            },
    );
  }

  Widget veraCryptBuildCreateCipherField(BuildContext context) {
    return _veraCryptBuildCipherField(
      context: context,
      keyName: 'crypto_veracrypt_create_cipher_chain_field',
      value: veraCryptCreateCipherChain,
      onChanged: (value) => setState(() => veraCryptCreateCipherChain = value),
    );
  }

  Widget _veraCryptBuildHiddenCreateCipherField(BuildContext context) {
    return _veraCryptBuildCipherField(
      context: context,
      keyName: 'crypto_veracrypt_hidden_create_cipher_chain_field',
      value: veraCryptHiddenCreateCipherChain,
      onChanged: (value) =>
          setState(() => veraCryptHiddenCreateCipherChain = value),
    );
  }

  Widget _veraCryptBuildCipherField({
    required BuildContext context,
    required String keyName,
    required ToolboxVeraCryptCipherChain value,
    required ValueChanged<ToolboxVeraCryptCipherChain> onChanged,
  }) {
    return DropdownButtonFormField<ToolboxVeraCryptCipherChain>(
      key: ValueKey<String>(keyName),
      initialValue: value,
      isExpanded: true,
      decoration: InputDecoration(
        labelText: cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.support.feature.cipher_chains',
        ),
        border: const OutlineInputBorder(),
      ),
      items: <DropdownMenuItem<ToolboxVeraCryptCipherChain>>[
        for (final chain in ToolboxVeraCryptService.candidateCipherChains)
          DropdownMenuItem<ToolboxVeraCryptCipherChain>(
            value: chain,
            child: Text(
              cryptoToolText(context, chain.labelKey),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
      ],
      onChanged: veraCryptCreateBusy
          ? null
          : (value) {
              if (value != null) {
                onChanged(value);
              }
            },
    );
  }
}

mixin VeraCryptPageCreateDestinationFields<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  List<Widget> veraCryptBuildCreateDestinationFields(BuildContext context) {
    final theme = Theme.of(context);
    final destination = veraCryptCreateDestination;
    final deferred = veraCryptCreateUsesDeferredProviderDestination;
    return <Widget>[
      TextField(
        key: const ValueKey<String>('crypto_veracrypt_create_file_name_field'),
        controller: veraCryptCreateFileNameController,
        enabled: !veraCryptCreateBusy,
        autocorrect: false,
        enableSuggestions: false,
        smartDashesType: SmartDashesType.disabled,
        smartQuotesType: SmartQuotesType.disabled,
        decoration: InputDecoration(
          labelText: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.file_name',
          ),
          helperText: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.file_name_helper',
          ),
          border: const OutlineInputBorder(),
        ),
      ),
      const SizedBox(height: 10),
      OutlinedButton.icon(
        key: const ValueKey<String>(
          'crypto_veracrypt_create_destination_button',
        ),
        style: OutlinedButton.styleFrom(minimumSize: const Size(48, 48)),
        onPressed:
            veraCryptCreateBusy || veraCryptNormalizedCreateFileName == null
            ? null
            : veraCryptPickCreateDestination,
        icon: Icon(deferred ? Icons.check_rounded : Icons.save_as_rounded),
        label: Text(
          cryptoToolText(
            context,
            deferred
                ? 'toolbox.crypto.veracrypt.create.confirm_file_name'
                : 'toolbox.crypto.veracrypt.create.select_destination',
          ),
        ),
      ),
      const SizedBox(height: 8),
      Text(
        destination == null
            ? cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.no_destination',
              )
            : cryptoToolText(
                context,
                destination.usesDeferredProvider
                    ? 'toolbox.crypto.veracrypt.create.deferred_destination'
                    : 'toolbox.crypto.veracrypt.create.selected_destination',
                params: <String, Object?>{'name': destination.fileName},
              ),
        style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
      ),
      if (deferred) ...<Widget>[
        const SizedBox(height: 6),
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.provider_destination_note',
          ),
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
            height: 1.35,
          ),
        ),
      ],
    ];
  }

  Widget veraCryptBuildCreateActions(
    BuildContext context, {
    required bool canCreate,
  }) {
    return Wrap(
      spacing: 10,
      runSpacing: 10,
      children: <Widget>[
        OutlinedButton.icon(
          key: const ValueKey<String>(
            'crypto_veracrypt_create_pick_file_button',
          ),
          style: OutlinedButton.styleFrom(minimumSize: const Size(48, 48)),
          onPressed: veraCryptCreateBusy ? null : veraCryptPickCreateSourceFile,
          icon: const Icon(Icons.file_open_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.create.pick_file',
            ),
          ),
        ),
        FilledButton.icon(
          key: const ValueKey<String>(
            'crypto_veracrypt_create_container_button',
          ),
          style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
          onPressed: canCreate ? veraCryptCreateEncryptedContainer : null,
          icon: veraCryptCreateBusy
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.enhanced_encryption_rounded),
          label: Text(
            cryptoToolText(
              context,
              veraCryptCreateBusy
                  ? 'toolbox.crypto.veracrypt.create.creating'
                  : 'toolbox.crypto.veracrypt.create.button',
            ),
          ),
        ),
      ],
    );
  }

  String veraCryptCreateSourceSummary(
    BuildContext context,
    List<VeraCryptCreateSource> sources,
  ) {
    if (sources.isEmpty) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.no_source',
      );
    }
    if (sources.length == 1) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.selected_source',
        params: <String, Object?>{'name': sources.single.name},
      );
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.veracrypt.create.selected_sources',
      params: <String, Object?>{
        'count': sources.length,
        'size': veraCryptFormatBytes(
          sources.fold<int>(0, (sum, source) => sum + source.size),
        ),
      },
    );
  }
}
