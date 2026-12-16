import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

final class SecureCommunicationReceiveControls extends StatelessWidget {
  const SecureCommunicationReceiveControls({
    required this.enabled,
    required this.file,
    required this.paste,
    this.image,
    this.text,
    super.key,
  });
  final bool enabled;
  final VoidCallback file;
  final VoidCallback paste;
  final VoidCallback? image;
  final VoidCallback? text;

  @override
  Widget build(BuildContext context) {
    final actions = [
      (
        'import',
        Icons.file_open_outlined,
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.receive_controls.import_communication_file',
        ),
        file,
      ),
      (
        'paste',
        Icons.content_paste_outlined,
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.receive_controls.paste_communication_ciphertext',
        ),
        paste,
      ),
      if (image != null)
        (
          'receive_image',
          Icons.image_outlined,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.receive_controls.receive_from_image_steganography',
          ),
          image!,
        ),
      if (text != null)
        (
          'receive_text',
          Icons.text_fields_outlined,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.receive_controls.receive_public_keys_from_text_steganography',
          ),
          text!,
        ),
    ];
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.receive_controls.receive_import',
            ),
            style: Theme.of(context).textTheme.titleSmall,
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final action in actions)
                OutlinedButton.icon(
                  key: ValueKey('secure_durable_${action.$1}'),
                  onPressed: enabled ? action.$4 : null,
                  icon: Icon(action.$2, size: 18),
                  label: Text(action.$3),
                ),
            ],
          ),
        ],
      ),
    );
  }
}
