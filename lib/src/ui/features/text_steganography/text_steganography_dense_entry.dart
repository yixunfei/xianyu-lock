import 'package:flutter/material.dart';

import '../../shared/crypto_tool_widgets.dart';
import '../dense_text/dense_text_page.dart';

/// High-capacity transport is a child workflow of text steganography.
class TextSteganographyDenseEntry extends StatelessWidget {
  const TextSteganographyDenseEntry({super.key, required this.enabled});
  final bool enabled;

  @override
  Widget build(BuildContext context) => Card(
    child: ListTile(
      key: const ValueKey('text_steganography_dense_entry'),
      enabled: enabled,
      leading: const Icon(Icons.data_array_rounded),
      title: Text(cryptoToolText(context, 'toolbox.crypto.dense_text.title')),
      subtitle: Text(
        cryptoToolText(context, 'toolbox.crypto.dense_text.subtitle'),
      ),
      trailing: const Icon(Icons.chevron_right_rounded),
      onTap: enabled
          ? () => Navigator.of(context).push<void>(
              MaterialPageRoute(
                settings: const RouteSettings(name: '/tool/dense_text'),
                builder: (_) => const DenseTextPage(),
              ),
            )
          : null,
    ),
  );
}
