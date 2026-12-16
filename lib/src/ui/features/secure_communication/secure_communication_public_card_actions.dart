import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;

import '../../../features/secure_communication/application/durable_identity_ports.dart';
import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../features/secure_communication/infrastructure/transport/online_card_client.dart';
import 'secure_communication_online_service_dialog.dart';
import '../../../features/secure_communication/application/public_contact_card_catalog.dart';
import '../../../features/secure_communication/application/public_contact_card_ingress.dart';
import '../../../features/secure_communication/application/communication_operation_result.dart';
import '../../../features/secure_communication/domain/pending_pairing_setup.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native_public_cards.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_public_card_pairing.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/secure_communication_channel_session.dart';
import 'secure_communication_durable_state.dart';
import 'secure_communication_pairing_actions.dart';

/// Public discovery feeds the same native user-confirmed pairing ceremony.
/// A public entry never constitutes peer trust or permission to send MLS.
mixin SecureCommunicationPublicCardActions<T extends StatefulWidget>
    on
        SecureCommunicationDurableState<T>,
        SecureCommunicationPairingActions<T> {
  DurablePublicContactCard? publicCard;
  PublicContactCardPreview? importedPublicCard;
  NativePublicContactCardCatalog? _publicCatalog;
  SecureCommunicationDurableIdentityHandle? _publicCatalogIdentity;
  SecureCommunicationChannelSession get publicCardChannels;

  String get publicCardDatabasePath =>
      path.join(storageRoot!, 'public-cards.db');

  NativePublicContactCardCatalog get publicCardCatalog {
    final owner = identity!;
    if (_publicCatalog == null || !identical(_publicCatalogIdentity, owner)) {
      _publicCatalogIdentity = owner;
      _publicCatalog = NativePublicContactCardCatalog(
        identity: owner,
        databasePath: publicCardDatabasePath,
      );
    }
    return _publicCatalog!;
  }

  @override
  PublicContactCardCatalogGateway? get publicContactCardCatalogForReset =>
      publicCardCatalog;

  Future<void> readPublicCard() async {
    await requireAvailable();
    if (!await File(publicCardDatabasePath)
        .exists()
        .timeout(const Duration(seconds: 5))) {
      publicCard = null;
      return;
    }
    final owner = identity;
    final card = await publicCardCatalog.read().timeout(
      const Duration(seconds: 15),
    );
    await requireAvailable();
    if (!identical(owner, identity)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    publicCard = card;
  }

  Future<void> publishPublicCard({bool rotate = false}) async {
    await requireAvailable();
    final owner = identity;
    if (!mounted) throw CommunicationOperationIssue.cancelled;
    final service = await showOnlineCardServiceDialog(
      context,
      initial: rotate ? publicCard?.service : null,
    );
    if (service == null) return;
    await requireAvailable();
    if (!identical(owner, identity)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final probe = OnlineCardClient(service);
    try {
      await probe.verifyService();
    } finally {
      await probe.close();
    }
    await requireAvailable();
    if (!identical(owner, identity)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final card = await publicCardCatalog
        .publish(
          currentSlot: slot(),
          expiresAtSlot: slot() + 24 * 60,
          entryCount: 4,
          rotate: rotate,
          service: service,
        )
        .timeout(const Duration(seconds: 30));
    await requireAvailable();
    if (!identical(owner, identity)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    publicCard = card;
    await _provisionOnlineCard(card);
  }

  Future<void> _provisionOnlineCard(DurablePublicContactCard card) async {
    final service = card.service;
    if (service == null) throw StateError('Online card service required.');
    final owner = identity;
    final client = OnlineCardClient(
      service,
      receiverToken: card.receiverToken,
      expiresAtSlot: card.expiresAtSlot,
    );
    try {
      await client.provision(card);
      await requireAvailable();
      if (!identical(owner, identity) || !identical(publicCard, card)) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
    } finally {
      await client.close();
    }
  }

  Future<void> exportPublicCard() async {
    final card = await preparePublicCardExport();
    final saved = await artifacts.saveExactCopy(
      card.signedBytes,
      title: communicationText(
        'public_card_actions.export_public_contact_card',
      ),
      kind: 'public-contact-card',
    );
    if (saved.outcome != ToolboxPickerSaveOutcome.committed) {
      throw StateError('Contact card was not saved.');
    }
    await requireAvailable();
  }

  Future<DurablePublicContactCard> preparePublicCardExport() async {
    await readPublicCard();
    final card = publicCard;
    if (card == null) throw StateError('Publish a contact card first.');
    await _provisionOnlineCard(card);
    return card;
  }

  Future<void> importPublicCard() async {
    await requireAvailable();
    final bytes = await artifacts.pick();
    if (bytes == null) return;
    await importPublicCardBytes(bytes);
  }

  Future<void> importPublicCardBytes(Uint8List bytes) async {
    await requireLocalPreparation();
    final owner = identity;
    final card = await const NativePublicContactCardPairing().inspect(
      bytes,
      slot(),
    );
    await requireLocalPreparation();
    if (!identical(owner, identity)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    importedPublicCard = card;
  }

  void requireNewPublicPairing() {
    if (generation != null ||
        sessionKey != null ||
        pairingSetupStore.read(identity: identity!, slot: slot()) != null) {
      throw StateError(
        'Finish the current pairing setup before selecting a public entry.',
      );
    }
  }

  Future<void> selectPeerPublicEntry(
    PublicContactCardIngressEntry entry,
  ) async {
    await requireAvailable();
    requireNewPublicPairing();
    final card = importedPublicCard;
    if (card == null ||
        !card.entries.any((value) => _sameId(value.entryId, entry.entryId))) {
      throw StateError('Contact card entry does not match the imported card.');
    }
    final transient = await const NativePublicContactCardPairing().importEntry(
      signedBytes: card.signedBytes,
      entryId: entry.entryId,
      slot: slot(),
    );
    try {
      await requireAvailable();
      final bound = pairing.bindInvitation(
        identity: identity!,
        invitation: transient,
        direction: SecureCommunicationDurableInvitationDirection.peer,
        currentSlot: slot(),
      );
      try {
        savePendingPairing(
          peer: bound,
          initialGeneration: entry.entryId,
          initialRole: 1,
          publicCardSender: true,
        );
      } on Object {
        bound.dispose();
        rethrow;
      }
      peerInvitation = bound;
      await createLocalInvitation();
    } finally {
      transient.dispose();
    }
  }

  Future<void> selectLocalPublicEntry(
    DurablePublicContactCardEntry entry,
  ) async {
    await requireAvailable();
    requireNewPublicPairing();
    final card = publicCard;
    if (card == null ||
        !entry.available ||
        !card.entries.any(
          (value) => _sameId(value.binding.entryId, entry.binding.entryId),
        )) {
      throw StateError('This local public entry is not available.');
    }
    final reserved = await publicCardCatalog
        .reserve(
          cardId: card.cardId,
          entryId: entry.binding.entryId,
          currentSlot: slot(),
        )
        .timeout(const Duration(seconds: 15));
    publicCard = reserved.card;
    if (reserved.result != PublicContactCardReservationResult.reserved) {
      throw StateError('This entry was already reserved or retired.');
    }
    await adoptReservedPublicEntry(reserved.card, entry.binding);
  }

  Future<void> adoptReservedPublicEntry(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
  ) async {
    await requireAvailable();
    requireNewPublicPairing();
    final selected = card.entries.singleWhere(
      (value) => _sameId(value.binding.entryId, entry.entryId),
    );
    if (selected.reason != PublicContactCardBurnReason.reserved) {
      throw StateError('Public entry has no native reservation.');
    }
    publicCard = card;
    final setup = SecureCommunicationPendingPairingSetup(
      revision: 1,
      generation: entry.entryId,
      role: 2,
      publicCardRecipient: true,
    );
    pairingSetupStore.save(identity: identity!, slot: slot(), value: setup);
    pendingSetup = setup;
    generation = setup.generation;
    role = 2;
    await createLocalInvitation();
  }

  @override
  Future<void> createLocalInvitation() async {
    if (pendingSetup?.publicCardRecipient != true) {
      return super.createLocalInvitation();
    }
    await readPublicCard();
    final card = publicCard;
    final entries = card?.entries
        .where((entry) => _sameId(entry.binding.entryId, generation!))
        .toList();
    if (card == null ||
        entries == null ||
        entries.length != 1 ||
        entries.single.reason != PublicContactCardBurnReason.reserved) {
      throw StateError(
        'The reserved public contact entry cannot be recovered.',
      );
    }
    final transient = await const NativePublicContactCardPairing().importEntry(
      signedBytes: card.signedBytes,
      entryId: generation!,
      slot: slot(),
    );
    try {
      await requireAvailable();
      final bound = pairing.bindInvitation(
        identity: identity!,
        invitation: transient,
        direction: SecureCommunicationDurableInvitationDirection.local,
        currentSlot: slot(),
      );
      try {
        savePendingPairing(local: bound);
      } on Object {
        bound.dispose();
        rethrow;
      }
      localInvitation?.dispose();
      localInvitation = bound;
    } finally {
      transient.dispose();
    }
  }

  @override
  String databasePathFor(Uint8List value) {
    final saved = identity == null
        ? null
        : pairingSetupStore.read(identity: identity!, slot: slot());
    if (saved?.publicCardRecipient == true &&
        _sameId(saved!.generation, value)) {
      return publicCardDatabasePath;
    }
    return super.databasePathFor(value);
  }

  static bool _sameId(Uint8List a, Uint8List b) =>
      base64Url.encode(a) == base64Url.encode(b);
}
