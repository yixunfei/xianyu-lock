import 'package:flutter/material.dart';

import 'secure_communication_context_bar.dart';

import '../../../features/secure_communication/application/workspace_models.dart';
import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../features/secure_communication/domain/persistence_capability_models.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../i18n/app_i18n.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';

final class SecureCommunicationWorkspacePanel extends StatelessWidget {
  const SecureCommunicationWorkspacePanel({
    required this.i18n,
    required this.profile,
    required this.selectedTransport,
    required this.explicitTransportChoice,
    required this.mlsProviderAvailable,
    this.softwareEphemeralProviderAvailable = false,
    required this.persistenceCapabilities,
    required this.protectedSurfaceAvailable,
    required this.runtimeAdmissionAvailable,
    required this.capabilitiesRefreshing,
    required this.onRefreshCapabilities,
    required this.onTransportChanged,
    this.onSend,
    this.showLegacyMetrics = true,
    this.channelCapabilities = const [],
    super.key,
  });

  final AppI18n i18n;
  final SecureCommunicationProfile profile;
  final SecureTransportKind selectedTransport;
  final bool explicitTransportChoice;
  final bool mlsProviderAvailable;
  final bool softwareEphemeralProviderAvailable;
  final SecurePersistenceCapabilities persistenceCapabilities;
  final bool protectedSurfaceAvailable;
  final bool runtimeAdmissionAvailable;
  final bool capabilitiesRefreshing;
  final VoidCallback onRefreshCapabilities;
  final ValueChanged<SecureTransportKind> onTransportChanged;
  final VoidCallback? onSend;
  final bool showLegacyMetrics;
  final List<SecureTransportCapability> channelCapabilities;

  @override
  Widget build(BuildContext context) {
    final snapshot = _snapshot();
    final theme = Theme.of(context);
    return ToolboxSurfaceCard(
      shadowOpacity: 0,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            showLegacyMetrics
                ? i18n.t('toolbox.crypto.secure_communication.workspace')
                : (AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.workspace_panel.transport_selection',
                  )),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 10),
          _WorkspaceTransportChooser(
            i18n: i18n,
            selectedTransport: selectedTransport,
            onChanged: onTransportChanged,
            transportLabel: _transportLabel,
            refreshing: capabilitiesRefreshing,
            onRefresh: onRefreshCapabilities,
          ),
          if (showLegacyMetrics) ...[
            const SizedBox(height: 12),
            _WorkspaceMetrics(i18n: i18n, snapshot: snapshot),
            const SizedBox(height: 10),
            FilledButton.icon(
              key: const ValueKey<String>('secure_communication_send'),
              onPressed: snapshot.canSend ? onSend : null,
              icon: const Icon(Icons.send_outlined),
              label: Text(i18n.t('toolbox.crypto.secure_communication.send')),
            ),
          ],
        ],
      ),
    );
  }

  SecureCommunicationWorkspaceSnapshot _snapshot() =>
      SecureCommunicationWorkspaceSnapshot(
        conversations: const <ConversationSummary>[],
        queue: const <SecureQueueEntry>[],
        capabilities: channelCapabilities,
        selectedTransport: selectedTransport,
        explicitTransportChoice: explicitTransportChoice,
        profile: profile,
        mlsProviderAvailable: mlsProviderAvailable,
        softwareEphemeralProviderAvailable: softwareEphemeralProviderAvailable,
        persistenceCapabilities: persistenceCapabilities,
        protectedSurfaceAvailable: protectedSurfaceAvailable,
        runtimeAdmissionAvailable: runtimeAdmissionAvailable,
      );

  String _transportLabel(SecureTransportKind kind) =>
      secureCommunicationTransportLabel(i18n, kind);
}

final class _WorkspaceTransportChooser extends StatelessWidget {
  const _WorkspaceTransportChooser({
    required this.i18n,
    required this.selectedTransport,
    required this.onChanged,
    required this.transportLabel,
    required this.refreshing,
    required this.onRefresh,
  });

  final AppI18n i18n;
  final SecureTransportKind selectedTransport;
  final ValueChanged<SecureTransportKind> onChanged;
  final String Function(SecureTransportKind) transportLabel;
  final bool refreshing;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: DropdownButtonFormField<SecureTransportKind>(
            initialValue: selectedTransport,
            isExpanded: true,
            decoration: InputDecoration(
              labelText: i18n.t(
                'toolbox.crypto.secure_communication.transport_choice',
              ),
              border: const OutlineInputBorder(),
            ),
            items: <DropdownMenuItem<SecureTransportKind>>[
              for (final kind in <SecureTransportKind>[
                SecureTransportKind.automatic,
                SecureTransportKind.direct,
                SecureTransportKind.lan,
                SecureTransportKind.ble,
                SecureTransportKind.relay,
                SecureTransportKind.mailbox,
                SecureTransportKind.publicCarrier,
                SecureTransportKind.airGap,
              ])
                DropdownMenuItem<SecureTransportKind>(
                  value: kind,
                  child: Text(transportLabel(kind)),
                ),
            ],
            onChanged: (kind) {
              if (kind != null) {
                onChanged(kind);
              }
            },
          ),
        ),
        const SizedBox(width: 10),
        IconButton(
          key: const ValueKey<String>(
            'secure_communication_refresh_capabilities',
          ),
          tooltip: i18n.t(
            'toolbox.crypto.secure_communication.refresh_capabilities',
          ),
          onPressed: refreshing ? null : onRefresh,
          icon: SizedBox.square(
            dimension: 24,
            child: refreshing
                ? const Padding(
                    padding: EdgeInsets.all(3),
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.refresh_rounded),
          ),
        ),
      ],
    );
  }
}

final class _WorkspaceMetrics extends StatelessWidget {
  const _WorkspaceMetrics({required this.i18n, required this.snapshot});

  final AppI18n i18n;
  final SecureCommunicationWorkspaceSnapshot snapshot;

  @override
  Widget build(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        SizedBox(
          width: 145,
          child: _WorkspaceMetric(
            icon: Icons.forum_outlined,
            label: i18n.t('toolbox.crypto.secure_communication.conversations'),
            value: '${snapshot.conversations.length}',
          ),
        ),
        SizedBox(
          width: 145,
          child: _WorkspaceMetric(
            icon: Icons.outbox_outlined,
            label: i18n.t('toolbox.crypto.secure_communication.queue'),
            value: '${snapshot.queue.length}',
          ),
        ),
        SizedBox(
          width: 145,
          child: _WorkspaceMetric(
            icon: Icons.lock_outline_rounded,
            label: i18n.t('toolbox.crypto.secure_communication.send_state'),
            value: snapshot.canSend
                ? i18n.t('toolbox.crypto.secure_communication.available')
                : i18n.t('toolbox.crypto.secure_communication.unavailable'),
          ),
        ),
      ],
    );
  }
}

final class _WorkspaceMetric extends StatelessWidget {
  const _WorkspaceMetric({
    required this.icon,
    required this.label,
    required this.value,
  });

  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(right: 8),
      child: Row(
        children: <Widget>[
          Icon(icon, size: 18, color: theme.colorScheme.onSurfaceVariant),
          const SizedBox(width: 6),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodySmall,
                ),
                Text(
                  value,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
