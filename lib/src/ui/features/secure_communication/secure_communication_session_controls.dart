import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import 'secure_communication_destination.dart';
import 'secure_communication_section.dart';

enum SecureCommunicationSessionAction {
  bootstrap,
  recover,
  inspect,
  send,
  commit,
  outbox,
  snapshot,
}

final class SecureCommunicationSessionControls extends StatelessWidget {
  const SecureCommunicationSessionControls({
    required this.enabled,
    required this.recoveryRequired,
    required this.canRecover,
    required this.role,
    required this.phase,
    required this.epoch,
    required this.coordinatesEpoch,
    required this.onAction,
    super.key,
  });

  final bool enabled;
  final bool recoveryRequired;
  final bool canRecover;
  final int role;
  final int phase;
  final int epoch;
  final bool coordinatesEpoch;
  final ValueChanged<SecureCommunicationSessionAction> onAction;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _group(context, SecureCommunicationDestination.conversation, {
          SecureCommunicationSessionAction.bootstrap,
          SecureCommunicationSessionAction.inspect,
          SecureCommunicationSessionAction.send,
          SecureCommunicationSessionAction.commit,
        }),
        SecureCommunicationDestinationView(
          destinations: {SecureCommunicationDestination.history},
          child: SecureCommunicationSection(
            title: AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.session_controls.more_conversation_actions',
            ),
            subtitle: recoveryRequired
                ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.session_controls.original_command_recovery_required',
                  ))
                : (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.session_controls.outbox_recovery_and_snapshots',
                  )),
            reveal: recoveryRequired,
            child: _actionButtons(context, {
              SecureCommunicationSessionAction.recover,
              SecureCommunicationSessionAction.outbox,
              SecureCommunicationSessionAction.snapshot,
            }),
          ),
        ),
      ],
    );
  }

  Widget _group(
    BuildContext context,
    SecureCommunicationDestination destination,
    Set<SecureCommunicationSessionAction> actions,
  ) => SecureCommunicationDestinationView(
    destinations: {destination},
    child: Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            destination == SecureCommunicationDestination.history
                ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.session_controls.conversation_recovery',
                  ))
                : (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.session_controls.message_session_actions',
                  )),
            style: Theme.of(context).textTheme.titleSmall,
          ),
          const SizedBox(height: 8),
          Text(
            recoveryRequired
                ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.session_controls.original_command_recovery_required_5',
                  ))
                : AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.session_controls.key_generation',
                    params: {'epoch': epoch},
                  ),
          ),
          const SizedBox(height: 8),
          _actionButtons(context, actions),
        ],
      ),
    ),
  );

  Widget _actionButtons(
    BuildContext context,
    Set<SecureCommunicationSessionAction> actions,
  ) => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      for (final action in actions)
        action == SecureCommunicationSessionAction.send
            ? FilledButton.icon(
                key: ValueKey('secure_durable_${action.name}'),
                onPressed: _allows(action) ? () => onAction(action) : null,
                icon: Icon(_icon(action), size: 18),
                label: Text(_label(action, context)),
              )
            : OutlinedButton.icon(
                key: ValueKey('secure_durable_${action.name}'),
                onPressed: _allows(action) ? () => onAction(action) : null,
                icon: Icon(_icon(action), size: 18),
                label: Text(_label(action, context)),
              ),
    ],
  );

  bool _allows(SecureCommunicationSessionAction action) {
    if (!enabled) return false;
    return switch (action) {
      SecureCommunicationSessionAction.bootstrap =>
        !recoveryRequired && role == 1 && (phase == 0 || phase == 1),
      SecureCommunicationSessionAction.recover => canRecover,
      SecureCommunicationSessionAction.inspect ||
      SecureCommunicationSessionAction.outbox => true,
      SecureCommunicationSessionAction.send => !recoveryRequired && phase == 3,
      SecureCommunicationSessionAction.commit =>
        !recoveryRequired && phase == 3 && coordinatesEpoch,
      SecureCommunicationSessionAction.snapshot => !recoveryRequired,
    };
  }

  String _label(
    SecureCommunicationSessionAction action,
    BuildContext context,
  ) => switch (action) {
    SecureCommunicationSessionAction.bootstrap => 'Welcome',
    SecureCommunicationSessionAction.recover =>
      recoveryRequired
          ? (AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.session_controls.recover_command',
            ))
          : (AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.session_controls.recover_last_result',
            )),
    SecureCommunicationSessionAction.inspect =>
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.session_controls.check_session_state',
      ),
    SecureCommunicationSessionAction.send =>
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.session_controls.compose_and_encrypt',
      ),
    SecureCommunicationSessionAction.commit =>
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.session_controls.update_session_keys',
      ),
    SecureCommunicationSessionAction.outbox =>
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.session_controls.read_exact_outbox',
      ),
    SecureCommunicationSessionAction.snapshot =>
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.session_controls.export_recovery_token',
      ),
  };

  IconData _icon(SecureCommunicationSessionAction action) => switch (action) {
    SecureCommunicationSessionAction.bootstrap => Icons.handshake_outlined,
    SecureCommunicationSessionAction.recover => Icons.restore_page_outlined,
    SecureCommunicationSessionAction.inspect => Icons.refresh,
    SecureCommunicationSessionAction.send => Icons.send_outlined,
    SecureCommunicationSessionAction.commit => Icons.key_outlined,
    SecureCommunicationSessionAction.outbox => Icons.outbox_outlined,
    SecureCommunicationSessionAction.snapshot => Icons.save_outlined,
  };
}
