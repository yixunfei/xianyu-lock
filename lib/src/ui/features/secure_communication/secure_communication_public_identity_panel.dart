import '../../../i18n/app_i18n.dart';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../features/secure_communication/application/secure_communication_exchange.dart';
import '../../../features/secure_communication/infrastructure/secure_communication_input_codec.dart';
import 'secure_communication_section.dart';

/// Public tokens are comparison hints; they never modify a native admission.
final class SecureCommunicationPublicIdentityPanel extends StatelessWidget {
  const SecureCommunicationPublicIdentityPanel({
    required this.identity,
    this.peer,
    super.key,
  });

  final SecureCommunicationPublicIdentity identity;
  final SecureCommunicationDurablePairingFacts? peer;

  @override
  Widget build(BuildContext context) {
    final candidate = peer;
    final matches =
        candidate != null &&
        listEquals(identity.rootPublicKey, candidate.rootPublicKey) &&
        listEquals(
          identity.mlsLeafSignaturePublicKey,
          candidate.mlsLeafSignaturePublicKey,
        );
    final comparison = candidate == null
        ? (AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_identity_panel.no_peer_invitation_or_conversation_to_compare',
          ))
        : matches
        ? (AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_identity_panel.matches_the_current_peer_public_keys',
          ))
        : (AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_identity_panel.does_not_match_the_current_peer_public',
          ));
    return SecureCommunicationSection(
      key: const ValueKey('secure_communication_imported_identity'),
      title: AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.public_identity_panel.received_public_identity',
      ),
      subtitle: AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.public_identity_panel.for_key_comparison_only_pairing_still_requires',
      ),
      reveal: true,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            comparison,
            key: const ValueKey('secure_communication_identity_comparison'),
          ),
          const SizedBox(height: 8),
          SelectableText(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.public_identity_panel.key_details',
              params: {
                'root': SecureCommunicationEncodedInputCodec.groupedHex(
                  identity.rootPublicKey,
                ),
                'mls': SecureCommunicationEncodedInputCodec.groupedHex(
                  identity.mlsLeafSignaturePublicKey,
                ),
              },
            ),
          ),
        ],
      ),
    );
  }
}
