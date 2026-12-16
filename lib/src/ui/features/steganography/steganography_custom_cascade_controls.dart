import 'package:flutter/material.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../shared/crypto_tool_widgets.dart';

final class SteganographyCustomCascadeControls extends StatelessWidget {
  const SteganographyCustomCascadeControls({
    required this.busy,
    required this.cascade,
    required this.onChanged,
    super.key,
  });

  final bool busy;
  final List<ToolboxCryptoCascadeCipher> cascade;
  final ValueChanged<List<ToolboxCryptoCascadeCipher>> onChanged;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        _buildInlineNotice(
          context,
          icon: Icons.account_tree_rounded,
          text: cryptoToolText(
            context,
            'cipher_vault.ui.custom_cascade_encrypts_in_the_order.5ccc9729aa9e',
          ),
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: ToolboxCryptoCascadeCipher.values
              .map((cipher) => _buildChip(context, cipher))
              .toList(growable: false),
        ),
        const SizedBox(height: 8),
        Text(
          cascade.indexed
              .map((entry) => '${entry.$1 + 1}. ${_cascadeLabel(entry.$2)}')
              .join('  →  '),
          key: const ValueKey<String>('stego_custom_cascade_order'),
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }

  Widget _buildChip(BuildContext context, ToolboxCryptoCascadeCipher cipher) {
    final selected = cascade.contains(cipher);
    return FilterChip(
      selected: selected,
      label: Text(_cascadeLabel(cipher)),
      onSelected: busy
          ? null
          : (value) {
              if (!value && cascade.length == 1) {
                return;
              }
              final next = value
                  ? <ToolboxCryptoCascadeCipher>{
                      ...cascade,
                      cipher,
                    }.toList(growable: false)
                  : cascade
                        .where((item) => item != cipher)
                        .toList(growable: false);
              onChanged(next);
            },
    );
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

String _cascadeLabel(ToolboxCryptoCascadeCipher cipher) {
  return switch (cipher) {
    ToolboxCryptoCascadeCipher.aes => 'AES',
    ToolboxCryptoCascadeCipher.xchacha20 => 'XChaCha20',
    ToolboxCryptoCascadeCipher.twofish => 'Twofish',
    ToolboxCryptoCascadeCipher.camellia => 'Camellia',
    ToolboxCryptoCascadeCipher.serpent => 'Serpent',
    ToolboxCryptoCascadeCipher.kuznyechik => 'Kuznyechik',
    ToolboxCryptoCascadeCipher.sm4 => 'SM4',
  };
}
