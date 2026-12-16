import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/domain/online_card_service.dart';
import '../../../services/secure_communication_public_return_send.dart';

Future<bool> showPublicReturnRecoveryDialog(
  BuildContext context, {
  required PublicReturnSendRecoveryState state,
  required OnlineCardService service,
}) async =>
    await showDialog<bool>(
      context: context,
      builder: (dialog) {
        final i18n = AppI18n(Localizations.localeOf(dialog).languageCode);
        return AlertDialog(
          title: Text(
            i18n.t(
              'toolbox.crypto.secure_communication.return_recovery_dialog.title',
            ),
          ),
          content: Text(publicReturnRecoveryMessage(state, i18n: i18n)),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: Text(
                i18n.t(
                  'toolbox.crypto.secure_communication.return_recovery_dialog.close',
                ),
              ),
            ),
            if (state == PublicReturnSendRecoveryState.retryable)
              FilledButton(
                key: const ValueKey('public_return_retry_confirm'),
                onPressed: () => Navigator.pop(dialog, true),
                child: Text(
                  i18n.t(
                    'toolbox.crypto.secure_communication.return_recovery_dialog.retry',
                    params: {'value1': service.endpoint.authority},
                  ),
                ),
              ),
          ],
        );
      },
    ) ??
    false;

String publicReturnRecoveryMessage(
  PublicReturnSendRecoveryState state, {
  required AppI18n i18n,
}) {
  return switch (state) {
    PublicReturnSendRecoveryState.notSent => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.not_sent',
    ),
    PublicReturnSendRecoveryState.retryable => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.retryable',
    ),
    PublicReturnSendRecoveryState.accepted => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.accepted',
    ),
    PublicReturnSendRecoveryState.uncertain => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.uncertain',
    ),
    PublicReturnSendRecoveryState.cardMismatch => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.card_mismatch',
    ),
    PublicReturnSendRecoveryState.expired => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.expired',
    ),
    PublicReturnSendRecoveryState.exhausted => i18n.t(
      'toolbox.crypto.secure_communication.return_recovery_dialog.exhausted',
    ),
  };
}
