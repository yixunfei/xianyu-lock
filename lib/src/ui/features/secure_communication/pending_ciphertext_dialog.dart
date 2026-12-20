import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';

Future<bool?> confirmDiscardPendingCiphertext(BuildContext context) {
  final i18n = AppI18n(Localizations.localeOf(context).languageCode);
  return showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(
        i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.discard_pending_ciphertext',
        ),
      ),
      content: Text(
        i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.this_permanently_deletes_the_only_local_copy_and',
        ),
      ),
      actions: [
        TextButton(
          autofocus: true,
          onPressed: () => Navigator.pop(context, false),
          child: Text(
            i18n.t('toolbox.crypto.secure_communication.lan_panel.keep'),
          ),
        ),
        FilledButton(
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(context).colorScheme.error,
            foregroundColor: Theme.of(context).colorScheme.onError,
          ),
          onPressed: () => Navigator.pop(context, true),
          child: Text(
            i18n.t(
              'toolbox.crypto.secure_communication.lan_panel.discard_permanently',
            ),
          ),
        ),
      ],
    ),
  );
}
