import 'package:flutter/material.dart';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_models.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../shared/crypto_picker/crypto_picker_formatters.dart';
import '../../shared/crypto_tool_widgets.dart';

final class PasswordVaultV1CryptoControls extends StatelessWidget {
  const PasswordVaultV1CryptoControls({
    required this.algorithm,
    required this.customCascade,
    required this.onAlgorithmChanged,
    required this.onCustomCascadeChanged,
    super.key,
  });

  final ToolboxCryptoAlgorithm algorithm;
  final List<ToolboxCryptoCascadeCipher> customCascade;
  final ValueChanged<ToolboxCryptoAlgorithm> onAlgorithmChanged;
  final ValueChanged<List<ToolboxCryptoCascadeCipher>> onCustomCascadeChanged;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        DropdownButtonFormField<ToolboxCryptoAlgorithm>(
          key: const ValueKey<String>('password_vault_v1_crypto_suite'),
          initialValue: algorithm,
          isExpanded: true,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_cipher_suite_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_cipher_suite_helper',
            ),
          ),
          items: ToolboxCryptoAlgorithm.values
              .map(
                (value) => DropdownMenuItem<ToolboxCryptoAlgorithm>(
                  value: value,
                  child: Text(
                    cryptoToolText(context, cryptoAlgorithmKey(value)),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              )
              .toList(growable: false),
          onChanged: (value) {
            if (value != null) {
              onAlgorithmChanged(value);
            }
          },
        ),
        if (algorithm == ToolboxCryptoAlgorithm.customCascade) ...<Widget>[
          const SizedBox(height: 12),
          _buildStageSelection(context),
          const SizedBox(height: 8),
          ...customCascade.indexed.map(
            (entry) => _buildOrderedStage(context, entry.$1, entry.$2),
          ),
        ],
      ],
    );
  }

  Widget _buildStageSelection(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: ToolboxCryptoCascadeCipher.values
          .map((cipher) {
            final selected = customCascade.contains(cipher);
            return FilterChip(
              selected: selected,
              label: Text(cryptoToolText(context, cryptoCascadeKey(cipher))),
              onSelected: (enabled) {
                if (!enabled && customCascade.length == 1) {
                  return;
                }
                final next = enabled
                    ? <ToolboxCryptoCascadeCipher>[...customCascade, cipher]
                    : customCascade
                          .where((stage) => stage != cipher)
                          .toList(growable: false);
                onCustomCascadeChanged(next);
              },
            );
          })
          .toList(growable: false),
    );
  }

  Widget _buildOrderedStage(
    BuildContext context,
    int index,
    ToolboxCryptoCascadeCipher cipher,
  ) {
    return ListTile(
      key: ValueKey<String>('password_vault_v1_stage_${cipher.name}'),
      dense: true,
      contentPadding: EdgeInsets.zero,
      leading: CircleAvatar(radius: 14, child: Text('${index + 1}')),
      title: Text(cryptoToolText(context, cryptoCascadeKey(cipher))),
      trailing: Wrap(
        spacing: 2,
        children: <Widget>[
          IconButton(
            tooltip: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_move_stage_up',
            ),
            onPressed: index == 0 ? null : () => _move(index, index - 1),
            icon: const Icon(Icons.arrow_upward_rounded),
          ),
          IconButton(
            tooltip: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_move_stage_down',
            ),
            onPressed: index == customCascade.length - 1
                ? null
                : () => _move(index, index + 1),
            icon: const Icon(Icons.arrow_downward_rounded),
          ),
        ],
      ),
    );
  }

  void _move(int from, int to) {
    final next = List<ToolboxCryptoCascadeCipher>.of(customCascade);
    final stage = next.removeAt(from);
    next.insert(to, stage);
    onCustomCascadeChanged(List<ToolboxCryptoCascadeCipher>.unmodifiable(next));
  }
}

PasswordVaultV1CryptoSuite passwordVaultV1CryptoSuiteFor(
  ToolboxCryptoAlgorithm algorithm,
  List<ToolboxCryptoCascadeCipher> customCascade,
) {
  final selected = algorithm == ToolboxCryptoAlgorithm.customCascade
      ? customCascade
      : algorithm.predefinedStages;
  return PasswordVaultV1CryptoSuite(selected.map(_nativeAlgorithm));
}

CryptoNativeAeadAlgorithm _nativeAlgorithm(
  ToolboxCryptoCascadeCipher cipher,
) => switch (cipher) {
  ToolboxCryptoCascadeCipher.aes => CryptoNativeAeadAlgorithm.aes256Gcm,
  ToolboxCryptoCascadeCipher.xchacha20 =>
    CryptoNativeAeadAlgorithm.xchacha20Poly1305,
  ToolboxCryptoCascadeCipher.twofish => CryptoNativeAeadAlgorithm.twofish256Gcm,
  ToolboxCryptoCascadeCipher.camellia =>
    CryptoNativeAeadAlgorithm.camellia256Gcm,
  ToolboxCryptoCascadeCipher.serpent => CryptoNativeAeadAlgorithm.serpent256Gcm,
  ToolboxCryptoCascadeCipher.kuznyechik =>
    CryptoNativeAeadAlgorithm.kuznyechikGcm,
  ToolboxCryptoCascadeCipher.sm4 => CryptoNativeAeadAlgorithm.sm4Gcm,
};
