import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/secure_communication_exchange.dart';
import 'secure_communication_section.dart';

final class SecureCommunicationIdentityExchangeControls
    extends StatelessWidget {
  const SecureCommunicationIdentityExchangeControls({
    required this.identity,
    required this.enabled,
    required this.run,
    required this.openImage,
    required this.openText,
    this.openRecovery,
    super.key,
  });

  final SecureCommunicationPublicIdentity identity;
  final bool enabled;
  final Future<void> Function(Future<void> Function()) run;
  final Future<void> Function() openImage;
  final Future<void> Function() openText;
  final Future<void> Function()? openRecovery;

  @override
  Widget build(BuildContext context) => SecureCommunicationSection(
    key: const ValueKey('secure_communication_identity_exchange_section'),
    title: AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.identity_exchange_controls.public_identity_exchange',
    ),
    subtitle: AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.identity_exchange_controls.share_public_keys_for_comparison_recovery_packages',
    ),
    reveal: true,
    child: Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        OutlinedButton.icon(
          key: const ValueKey('secure_communication_identity_image'),
          onPressed: enabled ? () => run(openImage) : null,
          icon: const Icon(Icons.image_outlined),
          label: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.identity_exchange_controls.image_steganography',
            ),
          ),
        ),
        OutlinedButton.icon(
          key: const ValueKey('secure_communication_identity_text'),
          onPressed: enabled ? () => run(openText) : null,
          icon: const Icon(Icons.text_fields_outlined),
          label: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.identity_exchange_controls.text_steganography',
            ),
          ),
        ),
        if (openRecovery != null)
          OutlinedButton.icon(
            key: const ValueKey('secure_communication_identity_recovery_image'),
            onPressed: enabled ? () => run(openRecovery!) : null,
            icon: const Icon(Icons.restore_page_outlined),
            label: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.identity_exchange_controls.recovery_package_image',
              ),
            ),
          ),
        ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: MediaQuery.sizeOf(context).width - 32,
          ),
          child: SelectableText(
            SecureCommunicationExchangeCodec.encodePublicIdentityToken(
              identity,
            ),
            key: const ValueKey('secure_communication_identity_token'),
          ),
        ),
      ],
    ),
  );
}
