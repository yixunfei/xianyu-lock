import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';

Future<bool> showSecureKeyboardAudioRouteConfirmation(
  BuildContext context, {
  required AppI18n i18n,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => AlertDialog(
      key: const ValueKey<String>(
        'secure_keyboard_audio_route_confirmation_dialog',
      ),
      icon: const Icon(Icons.headphones_rounded),
      title: Text(
        i18n.t(
          'cipher_vault.settings.secure_keyboard.audio_route.confirm.title',
        ),
      ),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                i18n.t(
                  'cipher_vault.settings.secure_keyboard.audio_route.confirm.body',
                ),
              ),
              const SizedBox(height: 14),
              _RouteWarning(
                icon: Icons.volume_up_rounded,
                text: i18n.t(
                  'cipher_vault.settings.secure_keyboard.audio_route.confirm.risk',
                ),
              ),
              const SizedBox(height: 12),
              _RouteWarning(
                icon: Icons.info_outline_rounded,
                text: i18n.t(
                  'cipher_vault.settings.secure_keyboard.audio_route.confirm.limit',
                ),
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          key: const ValueKey<String>(
            'secure_keyboard_audio_route_confirmation_cancel',
          ),
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(i18n.t('cancel')),
        ),
        FilledButton.icon(
          key: const ValueKey<String>(
            'secure_keyboard_audio_route_confirmation_accept',
          ),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          icon: const Icon(Icons.verified_user_outlined),
          label: Text(
            i18n.t(
              'cipher_vault.settings.secure_keyboard.audio_route.confirm.accept',
            ),
          ),
        ),
      ],
    ),
  );
  return confirmed == true;
}

final class _RouteWarning extends StatelessWidget {
  const _RouteWarning({required this.icon, required this.text});

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(icon, size: 20, color: scheme.error),
        const SizedBox(width: 10),
        Expanded(
          child: Text(
            text,
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(height: 1.35),
          ),
        ),
      ],
    );
  }
}
