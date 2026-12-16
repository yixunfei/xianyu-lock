import 'package:flutter/material.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'steganography_stage_options.dart';

const List<CryptoToolOption<ToolboxSteganographyLocatorStrength>>
_locatorStrengthOptions =
    <CryptoToolOption<ToolboxSteganographyLocatorStrength>>[
      CryptoToolOption<ToolboxSteganographyLocatorStrength>(
        value: ToolboxSteganographyLocatorStrength.standard,
        labelKey: 'cipher_vault.literal.steganography.standard_4096_4d6ce0',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorStrength>(
        value: ToolboxSteganographyLocatorStrength.strong,
        labelKey: 'cipher_vault.literal.steganography.strong_12000_325e9b',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorStrength>(
        value: ToolboxSteganographyLocatorStrength.extreme,
        labelKey: 'cipher_vault.literal.steganography.extreme_24000_ad0947',
      ),
    ];

final class SteganographyCryptoAdvancedPanel extends StatelessWidget {
  const SteganographyCryptoAdvancedPanel({
    required this.initiallyExpanded,
    required this.busy,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.managedKeyControls,
    required this.isRevealMode,
    required this.revealHiddenLayer,
    required this.dualLayerEnabled,
    required this.locatorAlgorithm,
    required this.locatorStrength,
    required this.carrierProtectionMode,
    required this.embeddingPreference,
    required this.exportFingerprintFile,
    required this.localStegoVaultEnabled,
    required this.localStegoVaultAvailable,
    required this.onKeyBitsChanged,
    required this.onMacAlgorithmChanged,
    required this.onRevealHiddenLayerChanged,
    required this.onDualLayerChanged,
    required this.onLocatorAlgorithmChanged,
    required this.onLocatorStrengthChanged,
    required this.onCarrierProtectionModeChanged,
    required this.onEmbeddingPreferenceChanged,
    required this.onExportFingerprintFileChanged,
    required this.onLocalStegoVaultEnabledChanged,
    required this.onClearLocalStegoVault,
    super.key,
  });

  final bool initiallyExpanded;
  final bool busy;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final Widget managedKeyControls;
  final bool isRevealMode;
  final bool revealHiddenLayer;
  final bool dualLayerEnabled;
  final ToolboxSteganographyLocatorAlgorithm locatorAlgorithm;
  final ToolboxSteganographyLocatorStrength locatorStrength;
  final ToolboxSteganographyCarrierProtectionMode carrierProtectionMode;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final bool exportFingerprintFile;
  final bool localStegoVaultEnabled;
  final bool localStegoVaultAvailable;
  final ValueChanged<ToolboxCryptoKeyBits> onKeyBitsChanged;
  final ValueChanged<ToolboxCryptoMacAlgorithm> onMacAlgorithmChanged;
  final ValueChanged<bool> onRevealHiddenLayerChanged;
  final ValueChanged<bool> onDualLayerChanged;
  final ValueChanged<ToolboxSteganographyLocatorAlgorithm>
  onLocatorAlgorithmChanged;
  final ValueChanged<ToolboxSteganographyLocatorStrength>
  onLocatorStrengthChanged;
  final ValueChanged<ToolboxSteganographyCarrierProtectionMode>
  onCarrierProtectionModeChanged;
  final ValueChanged<ToolboxSteganographyEmbeddingPreference>
  onEmbeddingPreferenceChanged;
  final ValueChanged<bool> onExportFingerprintFileChanged;
  final ValueChanged<bool> onLocalStegoVaultEnabledChanged;
  final VoidCallback onClearLocalStegoVault;

  @override
  Widget build(BuildContext context) {
    final primary = Theme.of(context).colorScheme.primary;
    final background = Theme.of(context).colorScheme.primaryContainer;
    final border = BorderSide(color: primary.withValues(alpha: 0.35));
    return Material(
      key: const ValueKey<String>('life_stego_advanced_crypto_panel'),
      color: background.withValues(alpha: 0.10),
      clipBehavior: Clip.antiAlias,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: border,
      ),
      child: ExpansionTile(
        initiallyExpanded: initiallyExpanded,
        tilePadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
        childrenPadding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
        maintainState: true,
        expandedCrossAxisAlignment: CrossAxisAlignment.start,
        leading: Icon(Icons.tune_rounded, color: primary),
        iconColor: primary,
        collapsedIconColor: primary,
        backgroundColor: background.withValues(alpha: 0.20),
        collapsedBackgroundColor: background.withValues(alpha: 0.10),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(8),
          side: border,
        ),
        collapsedShape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(8),
          side: border,
        ),
        title: Text(
          cryptoToolText(
            context,
            'cipher_vault.ui.advanced_crypto.3f9a90e0b348',
          ),
        ),
        subtitle: Text(
          '${keyBits.bits}-bit · ${macAlgorithm.id} · '
          '${_signatureModeLabel(context)} · '
          '${locatorAlgorithm.label}/${locatorStrength.id}',
          softWrap: true,
        ),
        children: <Widget>[_buildContent(context)],
      ),
    );
  }

  Widget _buildContent(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxCryptoKeyBits>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.key_bits.187269d6b250',
          ),
          value: keyBits,
          options: steganographyKeyBitsOptions,
          onChanged: busy ? (_) {} : onKeyBitsChanged,
        ),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxCryptoMacAlgorithm>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.mac_hash.f7ae2017d6ed',
          ),
          value: macAlgorithm,
          options: steganographyMacOptions,
          onChanged: busy ? (_) {} : onMacAlgorithmChanged,
        ),
        const SizedBox(height: 12),
        managedKeyControls,
        const SizedBox(height: 12),
        _buildLayerControl(context),
        if (!isRevealMode && dualLayerEnabled) ...<Widget>[
          const SizedBox(height: 8),
          _buildInlineNotice(
            context,
            icon: Icons.privacy_tip_rounded,
            text: cryptoToolText(
              context,
              'cipher_vault.ui.dual_layer_mode_writes_cover_and_hid.688598b49f5a',
            ),
          ),
        ],
        if (!isRevealMode) ...<Widget>[
          const SizedBox(height: 12),
          _buildWriteSettings(context),
        ],
      ],
    );
  }

  Widget _buildLayerControl(BuildContext context) {
    if (isRevealMode) {
      return SwitchListTile(
        key: const ValueKey<String>('life_stego_reveal_hidden_layer_switch'),
        contentPadding: EdgeInsets.zero,
        value: revealHiddenLayer,
        onChanged: busy ? null : onRevealHiddenLayerChanged,
        secondary: const Icon(Icons.layers_rounded),
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.stego.reveal_hidden_layer_label',
          ),
        ),
        subtitle: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.stego.reveal_hidden_layer_subtitle',
          ),
        ),
      );
    }
    return SwitchListTile(
      key: const ValueKey<String>('life_stego_dual_layer_switch'),
      contentPadding: EdgeInsets.zero,
      value: dualLayerEnabled,
      onChanged: busy ? null : onDualLayerChanged,
      secondary: const Icon(Icons.layers_rounded),
      title: Text(
        cryptoToolText(context, 'cipher_vault.ui.dual_layer.9d7703c2e1ed'),
      ),
      subtitle: Text(
        cryptoToolText(
          context,
          'cipher_vault.ui.explicitly_writes_cover_and_hidden_c.a293ba98ad55',
        ),
      ),
    );
  }

  Widget _buildWriteSettings(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxSteganographyLocatorAlgorithm>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.locator_algorithm.111bf25c9873',
          ),
          value: locatorAlgorithm,
          options: steganographyLocatorAlgorithmOptions,
          onChanged: busy ? (_) {} : onLocatorAlgorithmChanged,
        ),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxSteganographyLocatorStrength>(
          label: cryptoToolText(
            context,
            'cipher_vault.ui.locator_strength.1a07a07caf35',
          ),
          value: locatorStrength,
          options: _locatorStrengthOptions,
          onChanged: busy ? (_) {} : onLocatorStrengthChanged,
        ),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxSteganographyCarrierProtectionMode>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.stego.carrier_protection_label',
          ),
          value: carrierProtectionMode,
          options: steganographyCarrierProtectionOptions,
          onChanged: busy ? (_) {} : onCarrierProtectionModeChanged,
        ),
        const SizedBox(height: 12),
        CryptoToolSegmentedField<ToolboxSteganographyEmbeddingPreference>(
          label: cryptoToolText(
            context,
            'toolbox.crypto.stego.embedding_mode_label',
          ),
          value: embeddingPreference,
          options: steganographyEmbeddingPreferenceOptions,
          onChanged: busy ? (_) {} : onEmbeddingPreferenceChanged,
        ),
        const SizedBox(height: 10),
        _buildInlineNotice(
          context,
          icon:
              carrierProtectionMode ==
                  ToolboxSteganographyCarrierProtectionMode.guarded
              ? Icons.visibility_rounded
              : Icons.visibility_off_rounded,
          text: cryptoToolText(
            context,
            carrierProtectionMode ==
                    ToolboxSteganographyCarrierProtectionMode.guarded
                ? 'toolbox.crypto.stego.carrier_protection_guarded_notice'
                : 'toolbox.crypto.stego.carrier_protection_deniable_notice',
          ),
        ),
        if (embeddingPreference !=
            ToolboxSteganographyEmbeddingPreference.stealth) ...<Widget>[
          const SizedBox(height: 10),
          _buildInlineNotice(
            context,
            icon: Icons.warning_amber_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.stego.embedding_mode_capacity_notice',
            ),
          ),
        ],
        _buildTraceControls(context),
      ],
    );
  }

  Widget _buildTraceControls(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          value: exportFingerprintFile,
          onChanged: busy ? null : onExportFingerprintFileChanged,
          secondary: const Icon(Icons.fingerprint_rounded),
          title: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.stego.fingerprint_file_label',
            ),
          ),
          subtitle: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.stego.fingerprint_file_subtitle',
            ),
          ),
        ),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          value: localStegoVaultEnabled,
          onChanged: busy || !localStegoVaultAvailable
              ? null
              : onLocalStegoVaultEnabledChanged,
          secondary: const Icon(Icons.inventory_2_rounded),
          title: Text(
            cryptoToolText(context, 'toolbox.crypto.stego.local_vault_label'),
          ),
          subtitle: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.stego.local_vault_subtitle',
            ),
          ),
        ),
        if (exportFingerprintFile || localStegoVaultEnabled) ...<Widget>[
          const SizedBox(height: 10),
          _buildInlineNotice(
            context,
            icon: Icons.warning_amber_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.stego.local_trace_warning',
            ),
          ),
        ],
        Align(
          alignment: Alignment.centerLeft,
          child: OutlinedButton.icon(
            onPressed: busy || !localStegoVaultAvailable
                ? null
                : onClearLocalStegoVault,
            style: OutlinedButton.styleFrom(minimumSize: const Size(0, 48)),
            icon: const Icon(Icons.delete_sweep_rounded),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.stego.local_vault_clear'),
            ),
          ),
        ),
      ],
    );
  }

  String _signatureModeLabel(BuildContext context) {
    return switch (signatureMode) {
      ToolboxCryptoSignatureMode.none => cryptoToolText(
        context,
        'toolbox.crypto.stego.integrity_check_none',
      ),
      ToolboxCryptoSignatureMode.mlDsa65 => cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.algorithm.ml_dsa_65',
      ),
      ToolboxCryptoSignatureMode.ecdsaSha256 => cryptoToolText(
        context,
        'toolbox.crypto.stego.integrity_check_ecdsa',
      ),
      ToolboxCryptoSignatureMode.sm2Sm3 => cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.chip_sm2_sm3',
      ),
    };
  }
}

Widget _buildInlineNotice(
  BuildContext context, {
  required IconData icon,
  required String text,
}) {
  final theme = Theme.of(context);
  return CryptoToolPreviewFrame(
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(icon, size: 20, color: theme.colorScheme.primary),
        const SizedBox(width: 10),
        Expanded(child: Text(text, style: theme.textTheme.bodySmall)),
      ],
    ),
  );
}
