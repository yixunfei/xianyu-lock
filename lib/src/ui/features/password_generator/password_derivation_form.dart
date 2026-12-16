import 'package:flutter/material.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../features/password_derivation/domain/derivation_biometry.dart';
import '../../shared/native_credential_input_field.dart';
import 'derivation_biometric_notice.dart';
import 'password_derivation_dialogs.dart';

final class PasswordDerivationForm extends StatelessWidget {
  const PasswordDerivationForm({
    super.key,
    required this.fields,
    required this.busy,
    required this.shortInput,
    required this.masterInput,
    required this.useMaster,
    required this.useBiometric,
    required this.capability,
    required this.onRetry,
    this.showBiometricControls = true,
    required this.algorithm,
    required this.cascade,
    required this.requiredClasses,
    required this.onChanged,
    required this.onCapture,
    required this.onMaster,
    required this.onAlgorithm,
    required this.onCascade,
    required this.onClasses,
    required this.onEnroll,
    required this.onRestore,
    required this.onBackupFactor,
    required this.onKdf,
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
  });
  final Map<String, TextEditingController> fields;
  final bool busy, useMaster, useBiometric;
  final DerivationBiometricCapability? capability;
  final VoidCallback onRetry;
  bool get biometricAvailable => capability?.available == true;
  final bool showBiometricControls;
  final NativeCredentialInputController shortInput, masterInput;
  final ToolboxCryptoAlgorithm algorithm;
  final List<ToolboxCryptoCascadeCipher> cascade;
  final int requiredClasses, memoryKib, iterations, parallelism;
  final VoidCallback onChanged, onEnroll, onRestore, onBackupFactor;
  final Future<void> Function(bool master) onCapture;
  final ValueChanged<bool> onMaster;
  final ValueChanged<ToolboxCryptoAlgorithm> onAlgorithm;
  final ValueChanged<List<ToolboxCryptoCascadeCipher>> onCascade;
  final ValueChanged<int> onClasses, onKdf;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        derivationText(context, 'security_note'),
        style: Theme.of(context).textTheme.bodySmall,
      ),
      const SizedBox(height: 12),
      _credential(context, false),
      SwitchListTile(
        contentPadding: EdgeInsets.zero,
        value: useMaster,
        title: Text(derivationText(context, 'use_master')),
        onChanged: busy ? null : onMaster,
      ),
      if (useMaster) _credential(context, true),
      const SizedBox(height: 12),
      _publicFields(context),
      _classControls(context),
      _cipherControls(context),
      if (showBiometricControls) _biometricControls(context),
    ],
  );

  Widget _publicFields(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      for (final name in [
        'purpose',
        'account',
        'revision',
        'length',
        'count',
        'alphabet',
        'exclude',
      ])
        Padding(
          padding: const EdgeInsets.only(bottom: 12),
          child: TextField(
            key: ValueKey('derivation_$name'),
            controller: fields[name],
            enabled: !busy,
            maxLength: ['revision', 'length', 'count'].contains(name)
                ? 10
                : name == 'alphabet'
                ? 1024
                : 256,
            keyboardType: ['revision', 'length', 'count'].contains(name)
                ? TextInputType.number
                : TextInputType.text,
            decoration: InputDecoration(
              labelText: derivationText(context, name),
              counterText: '',
            ),
            onChanged: (_) => onChanged(),
          ),
        ),
    ],
  );

  Widget _classControls(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Wrap(
        spacing: 8,
        children: [
          for (final item in [
            (1, 'lower'),
            (2, 'upper'),
            (4, 'digits'),
            (8, 'symbols'),
          ])
            FilterChip(
              label: Text(derivationText(context, item.$2)),
              selected: requiredClasses & item.$1 != 0,
              onSelected: busy
                  ? null
                  : (selected) => onClasses(
                      selected
                          ? requiredClasses | item.$1
                          : requiredClasses & ~item.$1,
                    ),
            ),
        ],
      ),
    ],
  );

  Widget _cipherControls(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const SizedBox(height: 16),
      DropdownButtonFormField<ToolboxCryptoAlgorithm>(
        key: ValueKey(algorithm),
        initialValue: algorithm,
        isExpanded: true,
        decoration: InputDecoration(
          labelText: derivationText(context, 'algorithm'),
        ),
        items: ToolboxCryptoAlgorithm.values
            .map((v) => DropdownMenuItem(value: v, child: Text(v.label)))
            .toList(),
        onChanged: busy
            ? null
            : (v) {
                if (v != null) onAlgorithm(v);
              },
      ),
      if (algorithm == ToolboxCryptoAlgorithm.customCascade)
        _cascadeControls(context),
      const SizedBox(height: 12),
      Text(
        'Argon2id: ${memoryKib ~/ 1024} MiB · t=$iterations · p=$parallelism',
      ),
      Wrap(
        spacing: 8,
        children: [
          for (final value in [
            (65536, 'standard'),
            (131072, 'strong'),
            (262144, 'extreme'),
          ])
            ActionChip(
              label: Text(derivationText(context, value.$2)),
              onPressed: busy ? null : () => onKdf(value.$1),
            ),
        ],
      ),
      const SizedBox(height: 12),
    ],
  );

  Widget _biometricControls(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        derivationText(
          context,
          useBiometric ? 'biometric_enabled' : 'biometric_optional',
        ),
      ),
      DerivationBiometricNotice(
        capability: capability,
        onRetry: busy ? null : onRetry,
      ),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          if (!useBiometric)
            OutlinedButton.icon(
              onPressed: busy || !biometricAvailable ? null : onEnroll,
              icon: Icon(biometryIcon(capability)),
              label: Text(derivationText(context, 'enroll')),
            ),
          if (useBiometric) ...[
            OutlinedButton(
              onPressed: busy || !biometricAvailable ? null : onBackupFactor,
              child: Text(derivationText(context, 'backup_factor')),
            ),
            OutlinedButton(
              onPressed: busy || !biometricAvailable ? null : onRestore,
              child: Text(derivationText(context, 'restore_factor')),
            ),
          ],
        ],
      ),
    ],
  );

  Widget _credential(BuildContext context, bool master) =>
      NativeCredentialInputField(
        controlId: master ? 'derivation_master' : 'derivation_short',
        controller: master ? masterInput : shortInput,
        enabled: !busy,
        title: derivationText(context, master ? 'master' : 'short'),
        helperText: derivationText(context, 'native_input'),
        inputLabel: derivationText(context, 'input'),
        replaceLabel: derivationText(context, 'replace'),
        configuredLabel: derivationText(context, 'configured'),
        clearTooltip: derivationText(context, 'clear'),
        onCapture: () => onCapture(master),
      );

  Widget _cascadeControls(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const SizedBox(height: 8),
      Text(derivationText(context, 'cascade_help')),
      Wrap(
        spacing: 8,
        children: [
          for (final cipher in ToolboxCryptoCascadeCipher.values)
            FilterChip(
              label: Text(cipher.label),
              selected: cascade.contains(cipher),
              onSelected: busy
                  ? null
                  : (selected) {
                      if (!selected && cascade.length == 1) return;
                      onCascade(
                        selected
                            ? [...cascade, cipher]
                            : cascade.where((c) => c != cipher).toList(),
                      );
                    },
            ),
        ],
      ),
      Text(cascade.map((v) => v.label).join(' → ')),
    ],
  );
}
