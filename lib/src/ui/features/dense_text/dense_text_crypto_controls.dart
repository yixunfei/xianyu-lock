import 'package:flutter/material.dart';

import '../../../features/dense_text/domain/dense_text_crypto_options.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/crypto_picker/crypto_picker_formatters.dart';
import '../steganography/steganography_custom_cascade_controls.dart';

class DenseTextCryptoControls extends StatelessWidget {
  const DenseTextCryptoControls({
    super.key,
    required this.options,
    required this.enabled,
    required this.onChanged,
  });
  final DenseTextCryptoOptions options;
  final bool enabled;
  final ValueChanged<DenseTextCryptoOptions> onChanged;

  @override
  Widget build(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.dense_text.shared_crypto_detail',
            ),
          ),
          const SizedBox(height: 12),
          _field(
            context,
            'toolbox.crypto.file.algorithm_label',
            options.algorithm,
            ToolboxCryptoAlgorithm.values,
            (value) => cryptoToolText(context, cryptoAlgorithmKey(value)),
            (value) => onChanged(options.copyWith(algorithm: value)),
          ),
          if (options.algorithm == ToolboxCryptoAlgorithm.customCascade) ...[
            const SizedBox(height: 12),
            SteganographyCustomCascadeControls(
              busy: !enabled,
              cascade: options.cascade,
              onChanged: (value) => onChanged(options.copyWith(cascade: value)),
            ),
          ],
          const SizedBox(height: 12),
          _field(
            context,
            'toolbox.crypto.file.strength_label',
            options.strength,
            ToolboxCryptoStrength.values,
            (value) =>
                cryptoToolText(context, 'toolbox.crypto.strength.${value.id}'),
            (value) => onChanged(options.copyWith(strength: value)),
          ),
          const SizedBox(height: 12),
          _field(
            context,
            'toolbox.crypto.file.mac_label',
            options.mac,
            ToolboxCryptoMacAlgorithm.values,
            (value) =>
                cryptoToolText(context, 'toolbox.crypto.mac.${value.id}'),
            (value) => onChanged(options.copyWith(mac: value)),
          ),
        ],
      ),
    ),
  );

  Widget _field<T>(
    BuildContext context,
    String label,
    T value,
    List<T> choices,
    String Function(T) name,
    ValueChanged<T> changed,
  ) => DropdownButtonFormField<T>(
    key: ValueKey('$label-$value'),
    initialValue: value,
    isExpanded: true,
    decoration: InputDecoration(
      labelText: cryptoToolText(context, label),
      border: const OutlineInputBorder(),
    ),
    items: [
      for (final item in choices)
        DropdownMenuItem(
          value: item,
          child: Text(name(item), overflow: TextOverflow.ellipsis),
        ),
    ],
    onChanged: enabled
        ? (next) {
            if (next != null) changed(next);
          }
        : null,
  );
}
