import 'package:flutter/material.dart';

import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../i18n/app_i18n.dart';
import 'secure_communication_destination.dart';

String secureCommunicationTransportLabel(
  AppI18n i18n,
  SecureTransportKind kind,
) {
  final name = kind == SecureTransportKind.publicCarrier
      ? 'public_carrier'
      : kind.name;
  return i18n.t('toolbox.crypto.secure_communication.transport.$name');
}

/// Shortcuts expose the current configuration without mixing setup into send.
final class SecureCommunicationContextBar extends StatelessWidget {
  const SecureCommunicationContextBar({
    required this.profile,
    required this.transport,
    super.key,
  });

  final SecureCommunicationProfile profile;
  final SecureTransportKind transport;

  @override
  Widget build(BuildContext context) {
    final navigation = SecureCommunicationNavigation.maybeOf(context)!;
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final mode = profile == SecureCommunicationProfile.strictV1
        ? 'strict'
        : profile == SecureCommunicationProfile.balancedV1
        ? 'balanced'
        : 'ephemeral';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Wrap(
        spacing: 12,
        runSpacing: 4,
        children: [
          TextButton.icon(
            key: const ValueKey('communication_security_shortcut'),
            onPressed: () =>
                navigation.onSelected(SecureCommunicationDestination.security),
            icon: const Icon(Icons.shield_outlined, size: 18),
            label: Text(
              '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.context_bar.profile')} · ${i18n.t('toolbox.crypto.secure_communication.profile.$mode')}',
            ),
          ),
          if (!profile.isSoftwareEphemeral)
            TextButton.icon(
              key: const ValueKey('communication_channel_shortcut'),
              onPressed: () => navigation.onSelected(
                SecureCommunicationDestination.channels,
              ),
              icon: const Icon(Icons.settings_ethernet, size: 18),
              label: Text(
                '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.context_bar.channel')} · ${secureCommunicationTransportLabel(i18n, transport)}',
              ),
            ),
          if (profile.isSoftwareEphemeral &&
              navigation.selected !=
                  SecureCommunicationDestination.conversation)
            TextButton.icon(
              onPressed: () => navigation.onSelected(
                SecureCommunicationDestination.conversation,
              ),
              icon: const Icon(Icons.forum_outlined, size: 18),
              label: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.context_bar.open_temporary_conversation',
                ),
              ),
            ),
        ],
      ),
    );
  }
}
