import 'package:flutter/material.dart';

import '../../../features/password_derivation/domain/derivation_biometry.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../password_generator/derivation_biometric_notice.dart';
import '../password_generator/password_derivation_dialogs.dart';

enum MappingOutput { raw, combined, password }

String mappingText(BuildContext context, String name) =>
    cryptoToolText(context, 'toolbox.crypto.mapping.$name');

class FingerprintMappingControls extends StatelessWidget {
  const FingerprintMappingControls({
    super.key,
    required this.salt,
    required this.output,
    required this.busy,
    required this.capability,
    required this.onRetry,
    required this.onVerify,
    required this.verificationMessage,
    required this.onCreate,
    required this.onImport,
    required this.onBackup,
    required this.onProfile,
    required this.onChanged,
    required this.onSave,
    required this.onClear,
  });

  final String? salt;
  final MappingOutput output;
  final bool busy;
  final DerivationBiometricCapability? capability;
  final VoidCallback onRetry, onVerify;
  final String? verificationMessage;
  final VoidCallback onCreate, onImport, onBackup, onProfile, onSave, onClear;
  final ValueChanged<MappingOutput> onChanged;

  @override
  Widget build(BuildContext context) {
    final ready = !busy && capability?.available == true;
    final faceID = capability?.method == DerivationBiometry.faceID;
    final colors = Theme.of(context).colorScheme;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(biometryIcon(capability), color: colors.primary, size: 36),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                salt == null
                    ? mappingText(context, 'start')
                    : '${mappingText(context, 'profile')} · ${salt!.substring(0, 10)}',
                style: Theme.of(context).textTheme.titleMedium,
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        DerivationBiometricNotice(
          capability: capability,
          onRetry: busy ? null : onRetry,
        ),
        Text(mappingText(context, 'recovery')),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            if (salt == null)
              FilledButton.icon(
                key: const ValueKey('mapping_create'),
                onPressed: ready ? onCreate : null,
                icon: const Icon(Icons.add_rounded),
                label: Text(mappingText(context, 'create')),
              )
            else
              FilledButton.icon(
                key: const ValueKey('mapping_verify'),
                onPressed: ready ? onVerify : null,
                icon: Icon(biometryIcon(capability)),
                label: Text(
                  mappingText(context, faceID ? 'verify_face' : 'verify'),
                ),
              ),
            OutlinedButton(
              key: const ValueKey('mapping_import'),
              onPressed: busy ? null : onImport,
              child: Text(derivationText(context, 'import')),
            ),
            if (salt != null) ...[
              OutlinedButton(
                onPressed: ready ? onBackup : null,
                child: Text(derivationText(context, 'backup_factor')),
              ),
              OutlinedButton(
                onPressed: busy ? null : onProfile,
                child: Text(derivationText(context, 'export')),
              ),
            ],
            if (busy || salt != null)
              TextButton(
                onPressed: onClear,
                child: Text(derivationText(context, 'clear')),
              ),
          ],
        ),
        if (salt != null) ...[
          if (verificationMessage != null)
            Semantics(liveRegion: true, child: Text(verificationMessage!)),
          const Divider(height: 32),
          CryptoToolSegmentedField<MappingOutput>(
            label: mappingText(context, 'output'),
            value: output,
            options: [
              const CryptoToolOption(
                value: MappingOutput.raw,
                labelKey: 'toolbox.crypto.mapping.raw',
              ),
              const CryptoToolOption(
                value: MappingOutput.combined,
                labelKey: 'toolbox.crypto.mapping.combined',
              ),
              CryptoToolOption(
                value: MappingOutput.password,
                labelKey: faceID
                    ? 'toolbox.crypto.mapping.face_password'
                    : capability?.method == DerivationBiometry.androidStrong
                    ? 'toolbox.crypto.derivation.generate'
                    : 'toolbox.crypto.mapping.password',
              ),
            ],
            onChanged: busy ? null : onChanged,
          ),
          const SizedBox(height: 12),
          Text(mappingText(context, '${output.name}_hint')),
          const SizedBox(height: 12),
          if (output != MappingOutput.password)
            FilledButton.icon(
              key: const ValueKey('mapping_save'),
              onPressed: ready ? onSave : null,
              icon: const Icon(Icons.save_alt_rounded),
              label: Text(mappingText(context, 'save')),
            ),
        ],
        if (busy && ModalRoute.isCurrentOf(context) == true) ...[
          const SizedBox(height: 12),
          const LinearProgressIndicator(),
        ],
      ],
    );
  }
}

Future<bool> confirmMappingExport(
  BuildContext context,
  MappingOutput output,
) async =>
    await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: Text(mappingText(dialog, output.name)),
        content: Text(mappingText(dialog, 'warning')),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialog, false),
            child: Text(derivationText(dialog, 'cancel')),
          ),
          FilledButton(
            key: const ValueKey('mapping_confirm'),
            onPressed: () => Navigator.pop(dialog, true),
            child: Text(mappingText(dialog, 'confirm')),
          ),
        ],
      ),
    ) ??
    false;
