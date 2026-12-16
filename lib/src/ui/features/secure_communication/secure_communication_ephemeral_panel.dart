import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/software_ephemeral_session.dart';
import '../../../features/secure_communication/application/software_ephemeral_peer.dart';
import 'secure_communication_ephemeral_controls.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';

/// UI boundary for software_ephemeral_v1.
///
/// Native authenticated pairing and memory-only direct communication.
final class SecureCommunicationEphemeralPanel extends StatelessWidget {
  const SecureCommunicationEphemeralPanel({
    required this.workflow,
    required this.runtimeAdmitted,
    required this.riskAcknowledged,
    required this.onAcknowledge,
    required this.onClosed,
    this.peer,
    super.key,
  });

  final SoftwareEphemeralSessionWorkflow workflow;
  final SoftwareEphemeralPeer? peer;
  final bool runtimeAdmitted;
  final bool riskAcknowledged;
  final VoidCallback onAcknowledge;
  final VoidCallback onClosed;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final active = peer?.active ?? workflow.active;
    final providerAvailable = workflow.gatewaySupported;
    return ToolboxSurfaceCard(
      shadowOpacity: 0,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.title',
                  ),
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
              Icon(
                active ? Icons.lock_open_rounded : Icons.timer_outlined,
                color: active
                    ? theme.colorScheme.primary
                    : theme.colorScheme.onSurfaceVariant,
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_panel.risk_notice',
            ),
            style: theme.textTheme.bodySmall,
          ),
          const SizedBox(height: 10),
          _StatusLine(
            label: AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_panel.runtime_admission',
            ),
            value: runtimeAdmitted
                ? AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.available',
                  )
                : AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.unavailable',
                  ),
            color: runtimeAdmitted
                ? theme.colorScheme.primary
                : theme.colorScheme.error,
          ),
          _StatusLine(
            label: AppI18n(
              Localizations.localeOf(context).languageCode,
            ).t('toolbox.crypto.secure_communication.ephemeral_panel.provider'),
            value: providerAvailable
                ? AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.provider_available',
                  )
                : AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.provider_unavailable',
                  ),
            color: providerAvailable
                ? theme.colorScheme.primary
                : theme.colorScheme.error,
          ),
          _StatusLine(
            label: AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_panel.risk_acknowledgement',
            ),
            value: riskAcknowledged
                ? AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.confirmed',
                  )
                : AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.pending',
                  ),
            color: riskAcknowledged
                ? theme.colorScheme.tertiary
                : theme.colorScheme.error,
          ),
          _StatusLine(
            label: AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_panel.session_state',
            ),
            value: active
                ? AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.active',
                  )
                : AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.not_started',
                  ),
            color: active
                ? theme.colorScheme.primary
                : theme.colorScheme.onSurfaceVariant,
          ),
          const SizedBox(height: 10),
          if (peer != null)
            SecureCommunicationEphemeralControls(
              peer: peer!,
              admitted: runtimeAdmitted,
            ),
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              if (!riskAcknowledged)
                OutlinedButton.icon(
                  key: const ValueKey<String>('secure_ephemeral_acknowledge'),
                  onPressed: runtimeAdmitted ? onAcknowledge : null,
                  icon: const Icon(Icons.warning_amber_rounded),
                  label: Text(
                    AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.ephemeral_panel.acknowledge',
                    ),
                  ),
                ),
              OutlinedButton.icon(
                key: const ValueKey<String>('secure_ephemeral_close'),
                onPressed: active || riskAcknowledged ? onClosed : null,
                icon: const Icon(Icons.delete_outline_rounded),
                label: Text(
                  AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.ephemeral_panel.close',
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

final class _StatusLine extends StatelessWidget {
  const _StatusLine({
    required this.label,
    required this.value,
    required this.color,
  });

  final String label;
  final String value;
  final Color color;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 2),
    child: Row(
      children: <Widget>[
        Expanded(child: Text(label)),
        Text(
          value,
          style: Theme.of(context).textTheme.bodySmall
              ?.copyWith(color: color, fontWeight: FontWeight.w700),
        ),
      ],
    ),
  );
}
