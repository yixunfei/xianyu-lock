import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_security_work.dart';

mixin FileCryptoPagePresentationControls<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  List<Widget> fileCryptoBuildEncryptionControls(BuildContext context) {
    return <Widget>[
      ..._buildAlgorithmControls(context),
      const SizedBox(height: 12),
      ..._buildPaddingControls(context),
      const SizedBox(height: 12),
      _buildPrivacyExportControl(context),
    ];
  }

  List<Widget> _buildAlgorithmControls(BuildContext context) {
    return <Widget>[
      CryptoToolSegmentedField<ToolboxCryptoAlgorithm>(
        label: cryptoToolText(context, 'toolbox.crypto.file.algorithm_label'),
        value: fileCryptoAlgorithm,
        options: fileCryptoAlgorithmOptions,
        onChanged: fileCryptoBusy
            ? (_) {}
            : (value) => setState(() => fileCryptoAlgorithm = value),
      ),
      if (fileCryptoAlgorithm ==
          ToolboxCryptoAlgorithm.customCascade) ...<Widget>[
        const SizedBox(height: 12),
        fileCryptoBuildCascadePicker(context),
      ],
      const SizedBox(height: 12),
      CryptoToolSegmentedField<ToolboxCryptoStrength>(
        label: cryptoToolText(context, 'toolbox.crypto.file.strength_label'),
        value: fileCryptoStrength,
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
        onChanged: fileCryptoBusy
            ? (_) {}
            : (value) => setState(() => fileCryptoStrength = value),
      ),
      const SizedBox(height: 12),
      CryptoToolSegmentedField<FileCryptoDerivedKeyMaterialChoice>(
        label: cryptoToolText(context, 'toolbox.crypto.file.key_bits_label'),
        value: fileCryptoDerivedKeyMaterialChoice,
        options: FileCryptoDerivedKeyMaterialChoice.values
            .map(
              (choice) => CryptoToolOption<FileCryptoDerivedKeyMaterialChoice>(
                value: choice,
                labelKey: choice.labelKey,
              ),
            )
            .toList(growable: false),
        onChanged: fileCryptoBusy
            ? (_) {}
            : (value) => setState(() {
                fileCryptoDerivedKeyMaterialChoice = value;
                final preset = value.presetBits;
                if (preset != null) {
                  fileCryptoDerivedKeyMaterialController.text = '$preset';
                }
              }),
      ),
      if (fileCryptoDerivedKeyMaterialChoice ==
          FileCryptoDerivedKeyMaterialChoice.custom) ...<Widget>[
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('file_crypto_derived_key_material_field'),
          controller: fileCryptoDerivedKeyMaterialController,
          enabled: !fileCryptoBusy,
          keyboardType: TextInputType.number,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.file.derived_key_material_custom_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.file.derived_key_material_helper',
            ),
            helperMaxLines: 3,
            errorMaxLines: 3,
          ),
        ),
      ],
    ];
  }

  List<Widget> _buildPaddingControls(BuildContext context) {
    return <Widget>[
      CryptoToolSegmentedField<ToolboxCryptoFilePaddingPolicy>(
        label: cryptoToolText(context, 'toolbox.crypto.file.padding_label'),
        value: fileCryptoPaddingPolicy,
        options: const <CryptoToolOption<ToolboxCryptoFilePaddingPolicy>>[
          CryptoToolOption<ToolboxCryptoFilePaddingPolicy>(
            value: ToolboxCryptoFilePaddingPolicy.compact,
            labelKey: 'toolbox.crypto.file.padding.compact',
          ),
          CryptoToolOption<ToolboxCryptoFilePaddingPolicy>(
            value: ToolboxCryptoFilePaddingPolicy.sizeClass,
            labelKey: 'toolbox.crypto.file.padding.size_class',
          ),
          CryptoToolOption<ToolboxCryptoFilePaddingPolicy>(
            value: ToolboxCryptoFilePaddingPolicy.powerOfTwo,
            labelKey: 'toolbox.crypto.file.padding.power_of_two',
          ),
          CryptoToolOption<ToolboxCryptoFilePaddingPolicy>(
            value: ToolboxCryptoFilePaddingPolicy.fixedTarget,
            labelKey: 'toolbox.crypto.file.padding.fixed_target',
          ),
        ],
        onChanged: fileCryptoBusy
            ? (_) {}
            : (value) => setState(() => fileCryptoPaddingPolicy = value),
      ),
      if (fileCryptoPaddingPolicy ==
          ToolboxCryptoFilePaddingPolicy.fixedTarget) ...<Widget>[
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('file_crypto_fixed_target_mib_field'),
          controller: fileCryptoFixedTargetMiBController,
          enabled: !fileCryptoBusy,
          keyboardType: TextInputType.number,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.file.fixed_target_mib_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.file.fixed_target_mib_helper',
            ),
            helperMaxLines: 3,
            errorMaxLines: 3,
          ),
        ),
      ] else ...<Widget>[
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('file_crypto_cover_chunks_field'),
          controller: fileCryptoMaximumCoverChunksController,
          enabled: !fileCryptoBusy,
          keyboardType: TextInputType.number,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.file.cover_chunks_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.file.cover_chunks_helper',
            ),
            helperMaxLines: 3,
            errorMaxLines: 3,
          ),
        ),
      ],
    ];
  }

  Widget _buildPrivacyExportControl(BuildContext context) {
    return Material(
      type: MaterialType.transparency,
      child: SwitchListTile.adaptive(
        key: const ValueKey<String>('file_crypto_privacy_export_switch'),
        contentPadding: EdgeInsets.zero,
        value: fileCryptoPrivacyExport,
        onChanged: fileCryptoBusy
            ? null
            : (value) => setState(() => fileCryptoPrivacyExport = value),
        title: Text(
          cryptoToolText(context, 'toolbox.crypto.file.privacy_export_label'),
        ),
        subtitle: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.file.privacy_export_subtitle',
          ),
        ),
      ),
    );
  }

  @override
  Widget fileCryptoBuildCascadePicker(BuildContext context) {
    final theme = Theme.of(context);
    final canAdd = !fileCryptoBusy && fileCryptoCascade.length < 8;
    return Column(
      key: const ValueKey<String>('file_crypto_custom_cascade_picker'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.file.cascade_label'),
          style: theme.textTheme.labelLarge,
        ),
        const SizedBox(height: 4),
        Text(
          cryptoToolText(
            context,
            'cipher_vault.ui.custom_cascade_encrypts_in_the_order.5ccc9729aa9e',
          ),
          style: theme.textTheme.bodySmall,
        ),
        const SizedBox(height: 8),
        CryptoToolResponsiveChipWrap(
          children: <Widget>[
            for (final cipher in fileCryptoCascadeOptions)
              ActionChip(
                key: ValueKey<String>('file_crypto_cascade_add_${cipher.name}'),
                avatar: const Icon(Icons.add_rounded, size: 18),
                label: Text(
                  cryptoToolText(context, cryptoCascadeKey(cipher)),
                  softWrap: true,
                ),
                onPressed: canAdd && !fileCryptoCascade.contains(cipher)
                    ? () => setState(() {
                        fileCryptoCascade = <ToolboxCryptoCascadeCipher>[
                          ...fileCryptoCascade,
                          cipher,
                        ];
                      })
                    : null,
              ),
          ],
        ),
        const SizedBox(height: 10),
        for (var index = 0; index < fileCryptoCascade.length; index += 1)
          Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: Material(
              key: ValueKey<String>('file_crypto_cascade_stage_$index'),
              color: theme.colorScheme.surfaceContainerHighest.withValues(
                alpha: 0.55,
              ),
              borderRadius: BorderRadius.circular(14),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 4,
                ),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        '${index + 1}. '
                        '${cryptoToolText(context, cryptoCascadeKey(fileCryptoCascade[index]))}',
                        style: theme.textTheme.bodyMedium,
                      ),
                    ),
                    IconButton(
                      key: ValueKey<String>('file_crypto_cascade_up_$index'),
                      onPressed: fileCryptoBusy || index == 0
                          ? null
                          : () => setState(() {
                              final next = fileCryptoCascade.toList(
                                growable: false,
                              );
                              final previous = next[index - 1];
                              next[index - 1] = next[index];
                              next[index] = previous;
                              fileCryptoCascade = next;
                            }),
                      icon: const Icon(Icons.arrow_upward_rounded),
                    ),
                    IconButton(
                      key: ValueKey<String>('file_crypto_cascade_down_$index'),
                      onPressed:
                          fileCryptoBusy ||
                              index == fileCryptoCascade.length - 1
                          ? null
                          : () => setState(() {
                              final next = fileCryptoCascade.toList(
                                growable: false,
                              );
                              final following = next[index + 1];
                              next[index + 1] = next[index];
                              next[index] = following;
                              fileCryptoCascade = next;
                            }),
                      icon: const Icon(Icons.arrow_downward_rounded),
                    ),
                    IconButton(
                      key: ValueKey<String>(
                        'file_crypto_cascade_remove_$index',
                      ),
                      onPressed: fileCryptoBusy || fileCryptoCascade.length <= 1
                          ? null
                          : () => setState(() {
                              final next = fileCryptoCascade.toList(
                                growable: true,
                              )..removeAt(index);
                              fileCryptoCascade = next;
                            }),
                      icon: const Icon(Icons.remove_circle_outline_rounded),
                    ),
                  ],
                ),
              ),
            ),
          ),
      ],
    );
  }

  @override
  Widget fileCryptoBuildConfigHint(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Container(
      key: ValueKey<bool>(fileCryptoConfigExpanded),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: colorScheme.surfaceContainerHighest.withValues(alpha: 0.42),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: colorScheme.outlineVariant),
      ),
      child: Row(
        children: <Widget>[
          Icon(
            fileCryptoConfigExpanded
                ? Icons.unfold_less_rounded
                : Icons.touch_app_rounded,
            size: 18,
            color: const Color(0xFF286F7D),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                fileCryptoConfigExpanded
                    ? 'toolbox.crypto.file.config_collapse_hint'
                    : 'toolbox.crypto.file.config_expand_hint',
              ),
              style: theme.textTheme.bodySmall?.copyWith(
                color: colorScheme.onSurfaceVariant,
                height: 1.35,
              ),
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget fileCryptoBuildLimitControls(BuildContext context) {
    final theme = Theme.of(context);
    final warningColor = theme.colorScheme.error;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.file.limit_section'),
          style: theme.textTheme.labelLarge,
        ),
        const SizedBox(height: 4),
        Text(
          cryptoToolText(context, 'toolbox.crypto.file.last_delivery_note'),
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
            height: 1.35,
          ),
        ),
        const SizedBox(height: 10),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: warningColor.withValues(alpha: 0.08),
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: warningColor.withValues(alpha: 0.22)),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(Icons.warning_amber_rounded, size: 18, color: warningColor),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.file.limit_encrypt_warning',
                  ),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: warningColor,
                    height: 1.35,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: <Widget>[
            Expanded(
              child: TextField(
                controller: fileCryptoMaxErrorsController,
                enabled: !fileCryptoBusy,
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
                ),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: TextField(
                controller: fileCryptoMaxDecryptsController,
                enabled: !fileCryptoBusy,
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
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }
}
