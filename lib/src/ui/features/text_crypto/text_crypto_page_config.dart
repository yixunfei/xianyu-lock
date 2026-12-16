import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

const Color _textCryptoConfigAccent = Color(0xFF286F7D);

mixin TextCryptoPageConfigPresentation<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Widget textCryptoBuildEncryptionPanel(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: theme.colorScheme.outlineVariant),
        boxShadow: <BoxShadow>[
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.05),
            blurRadius: 18,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _textCryptoConfigHeader(context),
          const SizedBox(height: 12),
          _textCryptoConfigSummary(context),
          AnimatedCrossFade(
            firstChild: const SizedBox(width: double.infinity),
            secondChild: Padding(
              padding: const EdgeInsets.only(top: 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: textCryptoBuildEncryptionControls(context),
              ),
            ),
            crossFadeState: textCryptoConfigExpanded
                ? CrossFadeState.showSecond
                : CrossFadeState.showFirst,
            duration: const Duration(milliseconds: 240),
            firstCurve: Curves.easeInOutCubic,
            secondCurve: Curves.easeInOutCubic,
            sizeCurve: Curves.easeInOutCubic,
          ),
        ],
      ),
    );
  }

  Widget _textCryptoConfigHeader(BuildContext context) {
    return CryptoToolCollapsibleHeader(
      key: const ValueKey<String>('text_crypto_config_toggle'),
      title: cryptoToolText(context, 'toolbox.crypto.text.config_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.text.config_subtitle'),
      icon: Icons.tune_rounded,
      accent: _textCryptoConfigAccent,
      expanded: textCryptoConfigExpanded,
      onTap: textCryptoBusy
          ? null
          : () => setState(
              () => textCryptoConfigExpanded = !textCryptoConfigExpanded,
            ),
    );
  }

  Widget _textCryptoConfigSummary(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        _textCryptoConfigPill(
          cryptoToolText(context, cryptoAlgorithmKey(textCryptoAlgorithm)),
        ),
        _textCryptoConfigPill(
          cryptoToolText(context, cryptoStrengthKey(textCryptoStrength)),
        ),
        _textCryptoConfigPill(
          cryptoToolText(context, cryptoKeyBitsKey(textCryptoKeyBits)),
        ),
      ],
    );
  }

  Widget _textCryptoConfigPill(String text) {
    return ToolboxInfoPill(
      text: text,
      accent: _textCryptoConfigAccent,
      backgroundColor: _textCryptoConfigAccent.withValues(alpha: 0.08),
    );
  }

  @override
  List<Widget> textCryptoBuildEncryptionControls(BuildContext context) {
    return <Widget>[
      _textCryptoAlgorithmField(context),
      if (textCryptoAlgorithm ==
          ToolboxCryptoAlgorithm.customCascade) ...<Widget>[
        const SizedBox(height: 12),
        textCryptoBuildCascadePicker(context),
      ],
      const SizedBox(height: 12),
      _textCryptoStrengthField(context),
      const SizedBox(height: 12),
      _textCryptoKeyBitsField(context),
      const SizedBox(height: 12),
      _textCryptoMacField(context),
      const SizedBox(height: 12),
      _textCryptoSignatureField(context),
    ];
  }

  Widget _textCryptoAlgorithmField(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoAlgorithm>(
      label: cryptoToolText(context, 'toolbox.crypto.file.algorithm_label'),
      value: textCryptoAlgorithm,
      options: const <CryptoToolOption<ToolboxCryptoAlgorithm>>[
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.xchacha20Poly1305,
          labelKey: 'toolbox.crypto.algorithm.xchacha20_poly1305',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesGcm,
          labelKey: 'toolbox.crypto.algorithm.aes_gcm',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.twofishGcm,
          labelKey: 'toolbox.crypto.algorithm.twofish_gcm',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.camelliaGcm,
          labelKey: 'toolbox.crypto.algorithm.camellia_gcm',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.serpentGcm,
          labelKey: 'toolbox.crypto.algorithm.serpent_gcm',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.kuznyechikGcm,
          labelKey: 'toolbox.crypto.algorithm.kuznyechik_gcm',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.sm4Gcm,
          labelKey: 'toolbox.crypto.algorithm.sm4_gcm',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesXchacha20Poly1305,
          labelKey: 'toolbox.crypto.algorithm.aes_xchacha20',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesTwofishGcm,
          labelKey: 'toolbox.crypto.algorithm.aes_twofish',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesCamelliaGcm,
          labelKey: 'toolbox.crypto.algorithm.aes_camellia',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm,
          labelKey: 'toolbox.crypto.algorithm.aes_twofish_camellia',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm,
          labelKey: 'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm,
          labelKey: 'toolbox.crypto.algorithm.full_five_cascade',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.aesSm4Gcm,
          labelKey: 'toolbox.crypto.algorithm.aes_sm4',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm,
          labelKey: 'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
        ),
        CryptoToolOption(
          value:
              ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
          labelKey: 'toolbox.crypto.algorithm.full_six_cascade',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm
              .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm,
          labelKey: 'toolbox.crypto.algorithm.full_seven_cascade',
        ),
        CryptoToolOption(
          value: ToolboxCryptoAlgorithm.customCascade,
          labelKey: 'toolbox.crypto.algorithm.custom_cascade',
        ),
      ],
      onChanged: textCryptoBusy
          ? (_) {}
          : (value) =>
                textCryptoChangeParameters(() => textCryptoAlgorithm = value),
    );
  }

  Widget _textCryptoStrengthField(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoStrength>(
      label: cryptoToolText(context, 'toolbox.crypto.file.strength_label'),
      value: textCryptoStrength,
      options: const <CryptoToolOption<ToolboxCryptoStrength>>[
        CryptoToolOption(
          value: ToolboxCryptoStrength.standard,
          labelKey: 'toolbox.crypto.strength.standard',
        ),
        CryptoToolOption(
          value: ToolboxCryptoStrength.strong,
          labelKey: 'toolbox.crypto.strength.strong',
        ),
        CryptoToolOption(
          value: ToolboxCryptoStrength.extreme,
          labelKey: 'toolbox.crypto.strength.extreme',
        ),
      ],
      onChanged: textCryptoBusy
          ? (_) {}
          : (value) =>
                textCryptoChangeParameters(() => textCryptoStrength = value),
    );
  }

  Widget _textCryptoKeyBitsField(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoKeyBits>(
      label: cryptoToolText(context, 'toolbox.crypto.file.key_bits_label'),
      value: textCryptoKeyBits,
      options: const <CryptoToolOption<ToolboxCryptoKeyBits>>[
        CryptoToolOption(
          value: ToolboxCryptoKeyBits.bits256,
          labelKey: 'toolbox.crypto.key_bits.256',
        ),
      ],
      onChanged: textCryptoBusy
          ? (_) {}
          : (value) =>
                textCryptoChangeParameters(() => textCryptoKeyBits = value),
    );
  }

  Widget _textCryptoMacField(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoMacAlgorithm>(
      label: cryptoToolText(context, 'toolbox.crypto.file.mac_label'),
      value: textCryptoMacAlgorithm,
      options: const <CryptoToolOption<ToolboxCryptoMacAlgorithm>>[
        CryptoToolOption(
          value: ToolboxCryptoMacAlgorithm.sha256,
          labelKey: 'toolbox.crypto.mac.sha256',
        ),
        CryptoToolOption(
          value: ToolboxCryptoMacAlgorithm.whirlpool,
          labelKey: 'toolbox.crypto.mac.whirlpool',
        ),
        CryptoToolOption(
          value: ToolboxCryptoMacAlgorithm.sm3,
          labelKey: 'toolbox.crypto.mac.sm3',
        ),
      ],
      onChanged: textCryptoBusy
          ? (_) {}
          : (value) => textCryptoChangeParameters(
              () => textCryptoMacAlgorithm = value,
            ),
    );
  }

  Widget _textCryptoSignatureField(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        ToolboxManagedAsymmetricKeySelector(
          key: ValueKey<String>(
            'text-signing-key-$textCryptoManagedKeyRevision',
          ),
          purpose: ToolboxManagedKeyPurpose.signingPrivate,
          repository: textCryptoManagedKeyRepository,
          onManageKeys: widget.onManageKeys,
          enabled: !textCryptoBusy,
          onChanged: (selection) {
            if (!mounted) {
              return;
            }
            textCryptoSigningKeyCredentialInput.clear();
            textCryptoChangeParameters(() {
              textCryptoSigningKey = selection;
              textCryptoSignatureMode =
                  selection?.signatureMode ?? ToolboxCryptoSignatureMode.none;
              if (selection?.record.algorithm ==
                  ToolboxCryptoAsymmetricAlgorithm.sm2) {
                textCryptoAlgorithm = ToolboxCryptoAlgorithm.sm4Gcm;
              }
            });
          },
        ),
        if (textCryptoSigningKey != null) ...<Widget>[
          const SizedBox(height: 12),
          NativeCredentialInputField(
            controlId: 'crypto_text_signing_native_prompt',
            controller: textCryptoSigningKeyCredentialInput,
            title: cryptoToolText(
              context,
              'toolbox.crypto.asymmetric.private_passphrase_label',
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
            enabled: !textCryptoBusy,
            onCleared: () => textCryptoChangeParameters(() {}),
            onCapture: _captureTextCryptoSigningKeyCredential,
          ),
        ],
      ],
    );
  }

  Future<void> _captureTextCryptoSigningKeyCredential() async {
    try {
      final captured = await textCryptoSigningKeyCredentialInput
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
          'toolbox.crypto.text.encrypt_failed',
          error,
          operationEpoch: textCryptoOperationEpoch.begin(),
        );
      }
    }
  }

  @override
  Widget textCryptoBuildCascadePicker(BuildContext context) {
    const ciphers = <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.xchacha20,
      ToolboxCryptoCascadeCipher.twofish,
      ToolboxCryptoCascadeCipher.camellia,
      ToolboxCryptoCascadeCipher.serpent,
      ToolboxCryptoCascadeCipher.kuznyechik,
      ToolboxCryptoCascadeCipher.sm4,
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.file.cascade_label'),
          style: Theme.of(context).textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        CryptoToolResponsiveChipWrap(
          children: ciphers
              .map((cipher) => _textCryptoCascadeChip(context, cipher))
              .toList(growable: false),
        ),
        const SizedBox(height: 8),
        Text(
          textCryptoCascade.indexed
              .map(
                (entry) =>
                    '${entry.$1 + 1}. ${cryptoToolText(context, cryptoCascadeKey(entry.$2))}',
              )
              .join('  →  '),
          key: const ValueKey<String>('crypto_text_cascade_order'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }

  Widget _textCryptoCascadeChip(
    BuildContext context,
    ToolboxCryptoCascadeCipher cipher,
  ) {
    final selected = textCryptoCascade.contains(cipher);
    return FilterChip(
      selected: selected,
      label: Text(
        cryptoToolText(context, cryptoCascadeKey(cipher)),
        softWrap: true,
      ),
      onSelected: textCryptoBusy
          ? null
          : (value) {
              textCryptoChangeParameters(() {
                final next = textCryptoCascade.toList(growable: true);
                if (value) {
                  next.add(cipher);
                } else {
                  next.remove(cipher);
                }
                textCryptoCascade = next.isEmpty
                    ? const <ToolboxCryptoCascadeCipher>[
                        ToolboxCryptoCascadeCipher.aes,
                      ]
                    : next.take(8).toList(growable: false);
              });
            },
    );
  }
}
