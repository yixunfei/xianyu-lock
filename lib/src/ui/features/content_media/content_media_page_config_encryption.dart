import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

const List<CryptoToolOption<ToolboxCryptoAlgorithm>>
_contentMediaAlgorithmOptions = <CryptoToolOption<ToolboxCryptoAlgorithm>>[
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.xchacha20Poly1305,
    labelKey: 'toolbox.crypto.algorithm.xchacha20_poly1305',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesGcm,
    labelKey: 'toolbox.crypto.algorithm.aes_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.twofishGcm,
    labelKey: 'toolbox.crypto.algorithm.twofish_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.camelliaGcm,
    labelKey: 'toolbox.crypto.algorithm.camellia_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.serpentGcm,
    labelKey: 'toolbox.crypto.algorithm.serpent_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.kuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.kuznyechik_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.sm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.sm4_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesXchacha20Poly1305,
    labelKey: 'toolbox.crypto.algorithm.aes_xchacha20',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishGcm,
    labelKey: 'toolbox.crypto.algorithm.aes_twofish',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesCamelliaGcm,
    labelKey: 'toolbox.crypto.algorithm.aes_camellia',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm,
    labelKey: 'toolbox.crypto.algorithm.aes_twofish_camellia',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.full_five_cascade',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesSm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.aes_sm4',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.full_six_cascade',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm
        .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.full_seven_cascade',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.customCascade,
    labelKey: 'toolbox.crypto.algorithm.custom_cascade',
  ),
];

mixin ContentMediaPageConfigEncryption<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Widget contentMediaBuildEncryptionPanel(BuildContext context) {
    final theme = Theme.of(context);
    const accent = Color(0xFF1F7A72);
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
          _buildContentMediaEncryptionHeader(context, accent),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  cryptoAlgorithmKey(contentMediaAlgorithm),
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  cryptoStrengthKey(contentMediaStrength),
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  cryptoKeyBitsKey(contentMediaKeyBits),
                ),
                accent: accent,
                backgroundColor: accent.withValues(alpha: 0.08),
              ),
            ],
          ),
          AnimatedCrossFade(
            firstChild: const SizedBox(width: double.infinity),
            secondChild: Padding(
              padding: const EdgeInsets.only(top: 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: contentMediaBuildEncryptionControls(context),
              ),
            ),
            crossFadeState: contentMediaConfigExpanded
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

  Widget _buildContentMediaEncryptionHeader(
    BuildContext context,
    Color accent,
  ) {
    return CryptoToolCollapsibleHeader(
      key: const ValueKey<String>('content_media_config_toggle'),
      title: cryptoToolText(context, 'toolbox.crypto.text.config_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.config_subtitle',
      ),
      icon: Icons.tune_rounded,
      accent: accent,
      expanded: contentMediaConfigExpanded,
      onTap: contentMediaBusy
          ? null
          : () => setState(
              () => contentMediaConfigExpanded = !contentMediaConfigExpanded,
            ),
    );
  }

  @override
  List<Widget> contentMediaBuildEncryptionControls(BuildContext context) {
    return <Widget>[
      CryptoToolSegmentedField<ToolboxCryptoAlgorithm>(
        label: cryptoToolText(context, 'toolbox.crypto.file.algorithm_label'),
        value: contentMediaAlgorithm,
        options: _contentMediaAlgorithmOptions,
        onChanged: contentMediaBusy
            ? (_) {}
            : (value) => setState(() => contentMediaAlgorithm = value),
      ),
      if (contentMediaAlgorithm ==
          ToolboxCryptoAlgorithm.customCascade) ...<Widget>[
        const SizedBox(height: 12),
        contentMediaBuildCascadePicker(context),
      ],
      const SizedBox(height: 12),
      _buildContentMediaStrengthControl(context),
      const SizedBox(height: 12),
      CryptoToolSegmentedField<ToolboxCryptoKeyBits>(
        label: cryptoToolText(context, 'toolbox.crypto.file.key_bits_label'),
        value: contentMediaKeyBits,
        options: const <CryptoToolOption<ToolboxCryptoKeyBits>>[
          CryptoToolOption<ToolboxCryptoKeyBits>(
            value: ToolboxCryptoKeyBits.bits256,
            labelKey: 'toolbox.crypto.key_bits.256',
          ),
        ],
        onChanged: contentMediaBusy
            ? (_) {}
            : (value) => setState(() => contentMediaKeyBits = value),
      ),
      const SizedBox(height: 12),
      CryptoToolSegmentedField<ToolboxCryptoMacAlgorithm>(
        label: cryptoToolText(context, 'toolbox.crypto.file.mac_label'),
        value: contentMediaMacAlgorithm,
        options: const <CryptoToolOption<ToolboxCryptoMacAlgorithm>>[
          CryptoToolOption<ToolboxCryptoMacAlgorithm>(
            value: ToolboxCryptoMacAlgorithm.sha256,
            labelKey: 'toolbox.crypto.mac.sha256',
          ),
          CryptoToolOption<ToolboxCryptoMacAlgorithm>(
            value: ToolboxCryptoMacAlgorithm.whirlpool,
            labelKey: 'toolbox.crypto.mac.whirlpool',
          ),
          CryptoToolOption<ToolboxCryptoMacAlgorithm>(
            value: ToolboxCryptoMacAlgorithm.sm3,
            labelKey: 'toolbox.crypto.mac.sm3',
          ),
        ],
        onChanged: contentMediaBusy
            ? (_) {}
            : (value) => setState(() => contentMediaMacAlgorithm = value),
      ),
      const SizedBox(height: 12),
      ..._buildContentMediaSigningControls(context),
    ];
  }

  List<Widget> _buildContentMediaSigningControls(BuildContext context) {
    return <Widget>[
      ToolboxManagedAsymmetricKeySelector(
        key: ValueKey<String>(
          'content-media-signing-key-$contentMediaManagedKeyRevision',
        ),
        purpose: ToolboxManagedKeyPurpose.signingPrivate,
        enabled: !contentMediaBusy,
        repository: contentMediaManagedKeyRepository,
        showAlgorithmFilter: true,
        onManageKeys: widget.onManageKeys,
        onChanged: (selection) {
          if (!mounted) {
            return;
          }
          contentMediaSigningKeyCredentialInput.clear();
          setState(() {
            contentMediaSigningKey = selection;
            contentMediaSignatureMode =
                selection?.signatureMode ?? ToolboxCryptoSignatureMode.none;
            if (selection?.record.algorithm ==
                ToolboxCryptoAsymmetricAlgorithm.sm2) {
              contentMediaAlgorithm = ToolboxCryptoAlgorithm.sm4Gcm;
            }
          });
        },
      ),
      if (contentMediaSigningKey != null) ...<Widget>[
        const SizedBox(height: 12),
        NativeCredentialInputField(
          controlId: 'content_media_signing_native_prompt',
          controller: contentMediaSigningKeyCredentialInput,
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
          enabled: !contentMediaBusy,
          onCapture: _captureContentMediaSigningKeyCredential,
        ),
      ],
    ];
  }

  Future<void> _captureContentMediaSigningKeyCredential() async {
    try {
      final captured = await contentMediaSigningKeyCredentialInput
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
          'toolbox.crypto.content_media.encode_failed',
          error,
          operationEpoch: contentMediaOperationEpoch.begin(),
        );
      }
    }
  }

  Widget _buildContentMediaStrengthControl(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoStrength>(
      label: cryptoToolText(context, 'toolbox.crypto.file.strength_label'),
      value: contentMediaStrength,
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
      onChanged: contentMediaBusy
          ? (_) {}
          : (value) => setState(() => contentMediaStrength = value),
    );
  }

  @override
  Widget contentMediaBuildCascadePicker(BuildContext context) {
    final ciphers = const <ToolboxCryptoCascadeCipher>[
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
              .map((cipher) {
                final selected = contentMediaCascade.contains(cipher);
                return FilterChip(
                  selected: selected,
                  label: Text(
                    cryptoToolText(context, cryptoCascadeKey(cipher)),
                    softWrap: true,
                  ),
                  onSelected: contentMediaBusy
                      ? null
                      : (value) {
                          setState(() {
                            final next = contentMediaCascade.toList(
                              growable: true,
                            );
                            if (value) {
                              next.add(cipher);
                            } else {
                              next.remove(cipher);
                            }
                            contentMediaCascade = next.isEmpty
                                ? const <ToolboxCryptoCascadeCipher>[
                                    ToolboxCryptoCascadeCipher.aes,
                                  ]
                                : next.take(8).toList(growable: false);
                          });
                        },
                );
              })
              .toList(growable: false),
        ),
        const SizedBox(height: 8),
        Text(
          contentMediaCascade.indexed
              .map(
                (entry) =>
                    '${entry.$1 + 1}. ${cryptoToolText(context, cryptoCascadeKey(entry.$2))}',
              )
              .join('  →  '),
          key: const ValueKey<String>('content_media_cascade_order'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }
}
