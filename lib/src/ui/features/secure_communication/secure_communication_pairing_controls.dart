import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import 'secure_communication_destination.dart';
import 'secure_communication_section.dart';

enum SecureCommunicationPairingAction {
  identity,
  restoreIdentity,
  restore,
  pair,
  restorePair,
  resetPair,
  invitation,
  confirm,
  exportRecovery,
  importRecovery,
}

final class SecureCommunicationPairingControls extends StatelessWidget {
  const SecureCommunicationPairingControls({
    required this.enabledActions,
    required this.onAction,
    this.identityReady = false,
    super.key,
  });
  final bool identityReady;
  final Set<SecureCommunicationPairingAction> enabledActions;
  final ValueChanged<SecureCommunicationPairingAction> onAction;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _group(
          context,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_controls.1_prepare_this_device',
          ),
          {
            SecureCommunicationPairingAction.identity,
            SecureCommunicationPairingAction.restoreIdentity,
            SecureCommunicationPairingAction.restore,
          },
          SecureCommunicationDestination.pairing,
          fold: true,
          reveal: !identityReady,
        ),
        _group(
          context,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_controls.2_establish_a_trusted_session',
          ),
          {
            SecureCommunicationPairingAction.pair,
            SecureCommunicationPairingAction.invitation,
            SecureCommunicationPairingAction.confirm,
          },
          SecureCommunicationDestination.pairing,
        ),
        _group(
          context,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_controls.pairing_recovery',
          ),
          {
            SecureCommunicationPairingAction.restorePair,
            SecureCommunicationPairingAction.resetPair,
          },
          SecureCommunicationDestination.pairing,
          fold: true,
        ),
        _group(
          context,
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_controls.identity_backup',
          ),
          {
            SecureCommunicationPairingAction.exportRecovery,
            SecureCommunicationPairingAction.importRecovery,
          },
          SecureCommunicationDestination.history,
        ),
      ],
    );
  }

  Widget _group(
    BuildContext context,
    String title,
    Set<SecureCommunicationPairingAction> actions,
    SecureCommunicationDestination destination, {
    bool fold = false,
    bool reveal = false,
  }) {
    final buttons = Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        for (final action in actions)
          OutlinedButton.icon(
            key: ValueKey('secure_durable_${_details(action).key}'),
            onPressed: enabledActions.contains(action)
                ? () => onAction(action)
                : null,
            icon: Icon(_details(action).icon, size: 18),
            label: Text(
              AppI18n(Localizations.localeOf(context).languageCode)
                  .t(_details(action).labelKey),
            ),
          ),
      ],
    );
    return SecureCommunicationDestinationView(
      destinations: {destination},
      child: fold
          ? SecureCommunicationSection(
              title: title,
              reveal: reveal,
              child: buttons,
            )
          : Padding(
              padding: const EdgeInsets.symmetric(vertical: 12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: Theme.of(context).textTheme.titleSmall),
                  const SizedBox(height: 8),
                  buttons,
                ],
              ),
            ),
    );
  }

  ({String key, String labelKey, IconData icon}) _details(
    SecureCommunicationPairingAction action,
  ) => switch (action) {
    SecureCommunicationPairingAction.identity => (
      key: 'identity',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_identity',
      icon: Icons.person_add_outlined,
    ),
    SecureCommunicationPairingAction.restoreIdentity => (
      key: 'restore_identity',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_restore_identity',
      icon: Icons.person_outline,
    ),
    SecureCommunicationPairingAction.restore => (
      key: 'restore',
      labelKey:
          'toolbox.crypto.secure_communication.pairing_controls.action_restore',
      icon: Icons.restore,
    ),
    SecureCommunicationPairingAction.pair => (
      key: 'pair',
      labelKey:
          'toolbox.crypto.secure_communication.pairing_controls.action_pair',
      icon: Icons.link,
    ),
    SecureCommunicationPairingAction.restorePair => (
      key: 'restore_pair',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_restore_pair',
      icon: Icons.restore_outlined,
    ),
    SecureCommunicationPairingAction.resetPair => (
      key: 'reset_pair',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_reset_pair',
      icon: Icons.playlist_add,
    ),
    SecureCommunicationPairingAction.invitation => (
      key: 'invitation',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_invitation',
      icon: Icons.qr_code,
    ),
    SecureCommunicationPairingAction.confirm => (
      key: 'confirm',
      labelKey:
          'toolbox.crypto.secure_communication.pairing_controls.action_confirm',
      icon: Icons.verified_user_outlined,
    ),
    SecureCommunicationPairingAction.exportRecovery => (
      key: 'export_recovery',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_export_recovery',
      icon: Icons.upload_file_outlined,
    ),
    SecureCommunicationPairingAction.importRecovery => (
      key: 'import_recovery',
      labelKey: 'toolbox.crypto.secure_communication.pairing_controls.action_import_recovery',
      icon: Icons.download_outlined,
    ),
  };
}
