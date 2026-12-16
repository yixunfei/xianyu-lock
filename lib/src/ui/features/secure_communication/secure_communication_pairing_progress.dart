import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

final class SecureCommunicationPairingProgress extends StatelessWidget {
  const SecureCommunicationPairingProgress({
    required this.identityReady,
    required this.pairingStarted,
    required this.localInvitationReady,
    required this.peerInvitationReady,
    required this.paired,
    required this.recoveryRequired,
    required this.role,
    required this.phase,
    required this.epoch,
    super.key,
  });
  final bool identityReady;
  final bool pairingStarted;
  final bool localInvitationReady;
  final bool peerInvitationReady;
  final bool paired;
  final bool recoveryRequired;
  final int role;
  final int phase;
  final int epoch;

  @override
  Widget build(BuildContext context) {
    final status = !identityReady
        ? AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_progress.awaiting_identity',
          )
        : recoveryRequired
        ? AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_progress.recovering_command',
          )
        : !pairingStarted
        ? AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_progress.identity_ready',
          )
        : !localInvitationReady && !paired
        ? AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_progress.recovering_invitation',
          )
        : !peerInvitationReady && !paired
        ? AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_progress.invitation_ready',
          )
        : !paired
        ? AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.pairing_progress.compare_code',
          )
        : switch (phase) {
            0 || 1 =>
              role == 1
                  ? AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.pairing_progress.welcome_pending',
                    )
                  : AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.pairing_progress.awaiting_peer_welcome',
                    ),
            2 => AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.pairing_progress.awaiting_ack',
            ),
            3 => AppI18n(
              Localizations.localeOf(context).languageCode,
            ).t('toolbox.crypto.secure_communication.pairing_progress.active'),
            4 || 5 => AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.pairing_progress.update_pending',
            ),
            _ => AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.pairing_progress.inspection_required',
            ),
          };
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (pairingStarted)
            Text(
              role == 1
                  ? AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.pairing_progress.initiator_role',
                    )
                  : AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.pairing_progress.recipient_role',
                    ),
            ),
          Text(status, key: const ValueKey('communication_pairing_status')),
          if (epoch > 0)
            Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.pairing_progress.generation',
                params: {'value1': epoch},
              ),
            ),
          if (pairingStarted && !paired)
            Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.pairing_progress.expiry_hint',
              ),
            ),
        ],
      ),
    );
  }
}
