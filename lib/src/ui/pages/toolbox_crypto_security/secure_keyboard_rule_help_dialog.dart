import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';

void showSecureKeyboardRuleHelp(BuildContext context, AppI18n i18n) {
  showDialog<void>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      key: const ValueKey<String>('secure_keyboard_rule_help_dialog'),
      icon: const Icon(Icons.rule_rounded),
      title: Text(
        i18n.t('cipher_vault.settings.secure_keyboard.rule.help.title'),
      ),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 520),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                i18n.t('cipher_vault.settings.secure_keyboard.rule.help.intro'),
                style: Theme.of(context).textTheme.bodyMedium,
              ),
              const SizedBox(height: 18),
              _HelpSection(
                title: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.steps.title',
                ),
                body: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.steps.body',
                ),
              ),
              const SizedBox(height: 16),
              _HelpSection(
                title: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.example.title',
                ),
                body: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.example.body',
                ),
              ),
              const SizedBox(height: 16),
              _HelpSection(
                title: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.formulas.title',
                ),
                body: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.formulas.body',
                ),
              ),
              const SizedBox(height: 16),
              _HelpSection(
                title: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.security.title',
                ),
                body: i18n.t(
                  'cipher_vault.settings.secure_keyboard.rule.help.security.body',
                ),
              ),
            ],
          ),
        ),
      ),
      actions: <Widget>[
        FilledButton(
          onPressed: () => Navigator.of(dialogContext).pop(),
          child: Text(i18n.t('close')),
        ),
      ],
    ),
  );
}

final class _HelpSection extends StatelessWidget {
  const _HelpSection({required this.title, required this.body});

  final String title;
  final String body;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          title,
          style: Theme.of(context).textTheme.titleSmall
              ?.copyWith(fontWeight: FontWeight.w800),
        ),
        const SizedBox(height: 6),
        Text(
          body,
          style: Theme.of(context).textTheme.bodySmall?.copyWith(height: 1.45),
        ),
      ],
    );
  }
}
