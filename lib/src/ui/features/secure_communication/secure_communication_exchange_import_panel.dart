import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/communication_artifacts.dart';
import 'secure_communication_section.dart';

final class SecureCommunicationExchangeImportPanel extends StatelessWidget {
  const SecureCommunicationExchangeImportPanel({
    required this.payload,
    required this.enabled,
    required this.onImport,
    super.key,
  });

  final SecureCommunicationExchangePayload payload;
  final bool enabled;
  final VoidCallback onImport;

  @override
  Widget build(BuildContext context) {
    final kind = switch (payload.kind) {
      SecureCommunicationExchangeKind.artifact =>
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.exchange_import_panel.communication_ciphertext_or_invitation',
        ),
      SecureCommunicationExchangeKind.contactCard =>
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.exchange_import_panel.contact_card',
        ),
      SecureCommunicationExchangeKind.identityRecovery =>
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.exchange_import_panel.identity_recovery_package',
        ),
      SecureCommunicationExchangeKind.publicIdentity =>
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.exchange_import_panel.public_identity_keys',
        ),
    };
    return SecureCommunicationSection(
      title: AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.exchange_import_panel.steganography_payload_ready_to_import',
      ),
      subtitle: AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.artifact_size_summary',
        params: {'kind': kind, 'bytes': payload.bytes.length},
      ),
      reveal: true,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (payload.kind == SecureCommunicationExchangeKind.artifact)
            Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.exchange_import_panel.prepare_your_identity_and_select_the_matching',
              ),
            ),
          FilledButton.icon(
            key: const ValueKey('secure_communication_exchange_import'),
            onPressed: enabled ? onImport : null,
            icon: const Icon(Icons.input_outlined),
            label: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.exchange_import_panel.import',
              ),
            ),
          ),
        ],
      ),
    );
  }
}
