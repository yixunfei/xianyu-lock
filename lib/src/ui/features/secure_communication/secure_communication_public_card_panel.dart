import '../../../i18n/app_i18n.dart';

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/public_contact_card_catalog.dart';
import '../../../features/secure_communication/application/public_contact_card_ingress.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_public_card_pairing.dart';

/// Collapsed discovery controls. Session confirmation remains in pairing UI.
final class SecureCommunicationPublicCardPanel extends StatelessWidget {
  const SecureCommunicationPublicCardPanel({
    super.key,
    required this.enabled,
    required this.canStartPairing,
    required this.local,
    required this.imported,
    required this.onRead,
    required this.onPublish,
    required this.onRotate,
    required this.onExport,
    this.onExportToSteganography,
    required this.onImport,
    required this.onSelectLocal,
    required this.onSelectPeer,
    this.onCopySensitive,
    this.onReceiveLocal,
    this.onSendPeer,
    this.onRecoverPeer,
    this.pendingPeerEntryId,
    this.pendingLocalEntryId,
  });
  final bool enabled, canStartPairing;
  final DurablePublicContactCard? local;
  final PublicContactCardPreview? imported;
  final VoidCallback onRead, onPublish, onRotate, onExport, onImport;
  final VoidCallback? onExportToSteganography;
  final ValueChanged<DurablePublicContactCardEntry> onSelectLocal;
  final ValueChanged<PublicContactCardIngressEntry> onSelectPeer;
  final Future<void> Function(BuildContext context, String text)?
  onCopySensitive;
  final ValueChanged<DurablePublicContactCardEntry>? onReceiveLocal;
  final ValueChanged<PublicContactCardIngressEntry>? onSendPeer;
  final ValueChanged<PublicContactCardIngressEntry>? onRecoverPeer;
  final Uint8List? pendingPeerEntryId;
  final Uint8List? pendingLocalEntryId;

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return Card(
      child: ExpansionTile(
        key: const PageStorageKey('secure-communication-public-cards'),
        leading: const Icon(Icons.contact_page_outlined),
        title: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.public_card_panel.public_contact_cards',
          ),
        ),
        subtitle: Text(
          local == null
              ? i18n.t(
                  'toolbox.crypto.secure_communication.public_card_panel.public_discovery_and_one_time_pairing_entries',
                )
              : i18n.t(
                  'toolbox.crypto.secure_communication.public_card_panel.value1_one_time_entries_available',
                  params: {'value1': local!.availableEntries},
                ),
        ),
        childrenPadding: const EdgeInsets.all(16),
        children: [
          Align(
            alignment: Alignment.centerRight,
            child: IconButton(
              tooltip: i18n.t(
                'toolbox.crypto.secure_communication.public_card_panel.public_contact_card_guide',
              ),
              icon: const Icon(Icons.help_outline),
              onPressed: () => _guide(context),
            ),
          ),
          Text(
            i18n.t(
              'toolbox.crypto.secure_communication.public_card_panel.cards_may_be_shared_publicly_each_entry',
            ),
          ),
          const SizedBox(height: 12),
          _cardActions(context, i18n),
          if (local != null) _localEntries(context),
          if (imported != null) _peerEntries(context),
        ],
      ),
    );
  }

  Widget _cardActions(BuildContext context, AppI18n i18n) => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      OutlinedButton(
        onPressed: enabled ? onRead : null,
        child: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.public_card_panel.read_local_card',
          ),
        ),
      ),
      OutlinedButton(
        onPressed: enabled && local == null ? onPublish : null,
        child: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.public_card_panel.create_card',
          ),
        ),
      ),
      OutlinedButton(
        onPressed: enabled && local != null ? onExport : null,
        child: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.public_card_panel.export_card',
          ),
        ),
      ),
      if (onExportToSteganography != null)
        OutlinedButton.icon(
          key: const ValueKey('secure_public_card_to_steganography'),
          onPressed: enabled && local != null ? onExportToSteganography : null,
          icon: const Icon(Icons.image_outlined),
          label: Text(
            i18n.t(
              'toolbox.crypto.secure_communication.public_card_panel.share_in_image_steganography',
            ),
          ),
        ),
      OutlinedButton(
        onPressed: enabled ? onImport : null,
        child: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.public_card_panel.import_peer_card',
          ),
        ),
      ),
      OutlinedButton(
        onPressed: enabled && local != null ? () => _rotate(context) : null,
        child: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.public_card_panel.rotate_card',
          ),
        ),
      ),
    ],
  );

  Widget _localEntries(BuildContext context) => ExpansionTile(
    key: const PageStorageKey('secure-communication-public-card-local-entries'),
    title: Text(
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.public_card_panel.my_one_time_entries',
      ),
    ),
    subtitle: Text(
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.public_card_panel.recipient_selects_the_entry_chosen_by_the',
      ),
    ),
    children: [
      for (var i = 0; i < local!.entries.length; i++) _localEntry(context, i),
    ],
  );

  Widget _localEntry(BuildContext context, int index) {
    final entry = local!.entries[index];
    final usable = enabled && canStartPairing && entry.available;
    final continuing =
        entry.reason == PublicContactCardBurnReason.reserved &&
        pendingLocalEntryId != null &&
        base64Url.encode(pendingLocalEntryId!) ==
            base64Url.encode(entry.binding.entryId);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('${index + 1} · ${_id(entry.binding.entryId)}'),
                    Text(_status(context, entry.reason)),
                  ],
                ),
              ),
              IconButton(
                tooltip: AppI18n(Localizations.localeOf(context).languageCode)
                    .t(
                      'toolbox.crypto.secure_communication.public_card_panel.copy_public_entry_route',
                    ),
                icon: const Icon(Icons.copy_outlined),
                onPressed: onCopySensitive == null
                    ? null
                    : () => onCopySensitive!(
                        context,
                        base64Url
                            .encode(entry.binding.routeTag)
                            .replaceAll('=', ''),
                      ),
              ),
            ],
          ),
          Wrap(
            spacing: 4,
            runSpacing: 4,
            children: [
              if (onReceiveLocal != null)
                TextButton(
                  key: ValueKey('public_card_fetch_$index'),
                  onPressed: usable || (enabled && continuing)
                      ? () => onReceiveLocal!(entry)
                      : null,
                  child: Text(
                    continuing
                        ? AppI18n(Localizations.localeOf(context).languageCode)
                              .t(
                                'toolbox.crypto.secure_communication.public_card_panel.continue_return_invitation',
                              )
                        : AppI18n(Localizations.localeOf(context).languageCode)
                              .t(
                                'toolbox.crypto.secure_communication.public_card_panel.fetch_return_invitation',
                              ),
                  ),
                ),
              TextButton(
                onPressed: usable ? () => onSelectLocal(entry) : null,
                child: Text(
                  AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.public_card_panel.use_as_recipient',
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _peerEntries(BuildContext context) => ExpansionTile(
    initiallyExpanded: true,
    title: Text(
      AppI18n(Localizations.localeOf(context).languageCode).t(
        'toolbox.crypto.secure_communication.public_card_panel.imported_peer_card',
      ),
    ),
    subtitle: Text(_id(imported!.cardId)),
    children: [
      for (var i = 0; i < imported!.entries.length; i++) _peerEntry(context, i),
    ],
  );

  Widget _peerEntry(BuildContext context, int index) {
    final entry = imported!.entries[index];
    final continuing =
        pendingPeerEntryId != null &&
        base64Url.encode(pendingPeerEntryId!) ==
            base64Url.encode(entry.entryId);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('${index + 1} · ${_id(entry.entryId)}'),
          Wrap(
            spacing: 4,
            runSpacing: 4,
            children: [
              TextButton(
                onPressed: enabled && canStartPairing
                    ? () => onSelectPeer(entry)
                    : null,
                child: Text(
                  AppI18n(Localizations.localeOf(context).languageCode).t(
                    'toolbox.crypto.secure_communication.public_card_panel.start_pairing',
                  ),
                ),
              ),
              if (onSendPeer != null)
                TextButton(
                  key: ValueKey('public_card_send_$index'),
                  onPressed: enabled && (canStartPairing || continuing)
                      ? () => onSendPeer!(entry)
                      : null,
                  child: Text(
                    AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.public_card_panel.send_return_invitation',
                    ),
                  ),
                ),
              if (onRecoverPeer != null && continuing)
                TextButton(
                  key: ValueKey('public_card_recover_$index'),
                  onPressed: enabled ? () => onRecoverPeer!(entry) : null,
                  child: Text(
                    AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.public_card_panel.return_invitation_recovery',
                    ),
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }

  String _id(List<int> value) =>
      base64Url.encode(value).replaceAll('=', '').substring(0, 10);

  String _status(BuildContext context, PublicContactCardBurnReason? value) =>
      switch (value) {
        null => AppI18n(
          Localizations.localeOf(context).languageCode,
        ).t('toolbox.crypto.secure_communication.available'),
        PublicContactCardBurnReason.reserved =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_card_panel.reserved_continue_the_original_pairing',
          ),
        PublicContactCardBurnReason.accepted =>
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_card_panel.conversation_established',
          ),
        _ => AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.public_card_panel.permanently_retired',
        ),
      };

  Future<void> _rotate(BuildContext context) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_card_panel.rotate_public_contact_card',
          ),
        ),
        content: Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.public_card_panel.unused_entries_and_pending_pairings_on_the',
          ),
        ),
        actions: [
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(dialog, false),
            child: Text(
              AppI18n(Localizations.localeOf(context).languageCode)
                  .t('toolbox.crypto.public_space.cancel'),
            ),
          ),
          TextButton(
            style: TextButton.styleFrom(
              foregroundColor: Theme.of(dialog).colorScheme.error,
            ),
            onPressed: () => Navigator.pop(dialog, true),
            child: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.public_card_panel.rotate',
              ),
            ),
          ),
        ],
      ),
    );
    if (confirm == true) onRotate();
  }

  void _guide(BuildContext context) => showDialog<void>(
    context: context,
    builder: (dialog) => AlertDialog(
      title: Text(
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.public_card_panel.public_card_pairing_guide',
        ),
      ),
      content: SizedBox(
        width: 600,
        child: SingleChildScrollView(
          child: Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.public_card_panel.1_the_recipient_configures_an_https_inbox',
            ),
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialog),
          child: Text(
            AppI18n(Localizations.localeOf(context).languageCode)
                .t('toolbox.crypto.common.close'),
          ),
        ),
      ],
    ),
  );
}
