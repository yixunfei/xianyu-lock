import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../features/secure_communication/application/transport_ports.dart';
import '../../../features/secure_communication/domain/communication_artifact.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_online_return.dart';
import '../../../features/secure_communication/infrastructure/transport/online_card_client.dart';
import '../../../features/secure_communication/infrastructure/transport/online_return_transport.dart';
import 'secure_communication_online_service_dialog.dart';
import '../../../features/secure_communication/application/public_contact_card_catalog.dart';
import '../../../features/secure_communication/application/public_contact_card_ingress.dart';
import '../../../features/secure_communication/application/public_card_invitation_dispatch.dart';
import '../../../features/secure_communication/application/communication_operation_result.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_public_card_pairing.dart';
import '../../../services/secure_communication_channel_session.dart';
import 'secure_communication_durable_state.dart';
import 'secure_communication_pairing_actions.dart';

import 'secure_communication_public_card_actions.dart';
import '../../../services/secure_communication_public_return_send.dart';
import 'secure_communication_return_recovery_dialog.dart';

/// Online return transport and native envelope exchange for public entries.
mixin SecureCommunicationOnlineReturnActions<T extends StatefulWidget>
    on
        SecureCommunicationDurableState<T>,
        SecureCommunicationPairingActions<T>,
        SecureCommunicationPublicCardActions<T> {
  Future<void> sendPeerPublicInvitation(
    PublicContactCardIngressEntry entry,
  ) async {
    await requireAvailable();
    final card = importedPublicCard;
    final owner = identity;
    if (card == null) throw CommunicationOperationIssue.importedCardRequired;
    if (!card.entries.any(
      (value) =>
          _sameId(value.entryId, entry.entryId) &&
          _sameId(value.routeTag, entry.routeTag) &&
          _sameId(value.keyPackageReference, entry.keyPackageReference),
    )) {
      throw CommunicationOperationIssue.returnCardMismatch;
    }
    if (!mounted || !await confirmOnlineReturn(context, card.service)) return;
    await requireAvailable();
    if (!identical(owner, identity) || !identical(card, importedPublicCard)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    if (generation == null) await selectPeerPublicEntry(entry);
    Future<void> revalidatePairing() async {
      await requireAvailable();
      if (!identical(identity, owner) ||
          !identical(importedPublicCard, card) ||
          role != 1 ||
          sessionKey != null ||
          generation == null ||
          !_sameId(generation!, entry.entryId)) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
    }

    await revalidatePairing();
    await _requireUnsentReturn(entry.entryId);
    await revalidatePairing();
    if (outgoing == null) await exportInvitation();
    await revalidatePairing();
    final artifact = outgoing;
    if (artifact == null ||
        artifact.bytes.length < 8 ||
        ascii.decode(artifact.bytes.take(8).toList(), allowInvalid: true) !=
            'CVTORI01') {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    Future<void> revalidateOwner() async {
      await revalidatePairing();
      if (!identical(outgoing, artifact)) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
    }

    await revalidateOwner();
    if (!mounted) throw CommunicationOperationIssue.cancelled;
    await _dispatchOnlineReturn(card, entry, artifact, revalidateOwner);
  }

  @override
  Future<void> exportInvitation() async {
    if (pendingSetup?.publicCardSender != true) {
      return super.exportInvitation();
    }
    final card = importedPublicCard;
    final entry = generation;
    if (card == null ||
        role != 1 ||
        entry == null ||
        !card.entries.any((value) => _sameId(value.entryId, entry))) {
      throw CommunicationOperationIssue.recoveryRequired;
    }
    await requireAvailable();
    if (!hasCurrentInvitation || sessionKey != null) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final owner = identity;
    final invitation = localInvitation!;
    await _requireUnsentReturn(entry);
    await requireAvailable();
    if (!identical(owner, identity) ||
        !identical(localInvitation, invitation) ||
        !identical(generation, entry) ||
        !identical(importedPublicCard, card)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final sealed = await const NativeOnlineReturn().seal(
      invitation: invitation,
      card: card.signedBytes,
      entry: entry,
      slot: slot(),
    );
    await requireAvailable();
    if (!identical(owner, identity) ||
        !identical(localInvitation, invitation) ||
        !identical(generation, entry) ||
        !identical(importedPublicCard, card) ||
        sessionKey != null) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    setOutgoing(
      SecureCommunicationArtifact(
        kind: 'invitation',
        generation: entry,
        senderRole: 1,
        slot: slot(),
        bytes: sealed,
      ),
    );
    completion = CommunicationOperationCompletion.generated;
  }

  Future<void> _requireUnsentReturn(Uint8List entry) async {
    final records = await publicCardChannels.listSendRecords().timeout(
      const Duration(seconds: 5),
    );
    if (records.any((record) {
      final sent = SecureCommunicationArtifact.decode(record.capsule);
      return sent.kind == 'invitation' && _sameId(sent.generation, entry);
    })) {
      throw const PublicReturnSendAlreadyRecorded();
    }
  }

  Future<void> _dispatchOnlineReturn(
    PublicContactCardPreview card,
    PublicContactCardIngressEntry entry,
    SecureCommunicationArtifact artifact,
    Future<void> Function() revalidateOwner,
  ) async {
    final adapter = OnlineReturnTransport(
      OnlineCardClient(card.service, expiresAtSlot: entry.expiresAtSlot),
      entry.routeTag,
      OpaqueDeliveryCapsule.ofEncodedArtifact(artifact),
    );
    try {
      await const PublicCardInvitationDispatch().send(
        entry: entry,
        artifact: artifact,
        configuredRoute: entry.routeTag,
        configuredBytes: artifact.encode().length,
        currentSlot: slot,
        revalidate: revalidateOwner,
        configure: () => publicCardChannels.configureOnlineReturn(adapter),
        sendRecorded: (artifact) async {
          await publicCardChannels.send(
            artifact: artifact,
            logicalOperationId:
                SecureCommunicationPublicReturnSend.newLogicalOperationId(
                  card.signedBytes,
                ),
            selection: const SecureTransportSelection(
              kind: SecureTransportKind.mailbox,
              explicitUserChoice: true,
            ),
          );
        },
      );
      completion = CommunicationOperationCompletion.transportQueued;
    } finally {
      await adapter.close();
    }
  }

  Future<void> recoverPeerPublicInvitation(
    PublicContactCardIngressEntry entry,
  ) async {
    final card = importedPublicCard;
    final owner = identity;
    if (card == null) throw CommunicationOperationIssue.sessionMismatch;
    Future<void> revalidate() async {
      await requireAvailable();
      final saved = pairingSetupStore.read(identity: identity!, slot: slot());
      if (!identical(identity, owner) ||
          !identical(importedPublicCard, card) ||
          role != 1 ||
          sessionKey != null ||
          generation == null ||
          pendingSetup?.publicCardSender != true ||
          saved?.publicCardSender != true ||
          !_sameId(generation!, entry.entryId) ||
          !_sameId(saved!.generation, entry.entryId) ||
          !card.entries.any(
            (value) =>
                _sameId(value.entryId, entry.entryId) &&
                _sameId(value.routeTag, entry.routeTag) &&
                _sameId(value.keyPackageReference, entry.keyPackageReference),
          )) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
    }

    await revalidate();
    final recovery = SecureCommunicationPublicReturnSend(publicCardChannels);
    final record = await recovery.find(entry);
    await revalidate();
    if (!mounted) throw CommunicationOperationIssue.cancelled;
    final confirmed = await showPublicReturnRecoveryDialog(
      context,
      state: recovery.state(
        record: record,
        signedCard: card.signedBytes,
        entry: entry,
        currentSlot: slot(),
      ),
      service: card.service,
    );
    if (!confirmed || record == null) return;
    await recovery.retry(
      selected: record,
      signedCard: card.signedBytes,
      service: card.service,
      entry: entry,
      currentSlot: slot,
      revalidate: revalidate,
    );
    completion = CommunicationOperationCompletion.transportQueued;
  }

  Future<void> receiveLocalPublicEntry(
    DurablePublicContactCardEntry entry,
  ) async {
    await requireAvailable();
    final continuing = entry.reason == PublicContactCardBurnReason.reserved;
    if (continuing) {
      _requireReservedPairing(entry);
      if (!hasCurrentInvitation) await createLocalInvitation();
    } else {
      requireNewPublicPairing();
    }
    final card = publicCard;
    final owner = identity;
    if (card == null || (!entry.available && !continuing) || !mounted) {
      throw StateError('No available public entry.');
    }
    if (card.service == null || card.receiverToken == null) {
      throw StateError('Online card service unavailable.');
    }
    await requireAvailable();
    if (continuing) {
      _requireReservedPairing(entry);
    } else {
      requireNewPublicPairing();
    }
    if (!identical(identity, owner)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    await publicCardChannels.stagePublicCardInvitation(
      card: card,
      entry: entry.binding,
      currentSlot: slot(),
      readCurrentSlot: slot,
      resumeReserved: continuing,
      revalidatePairing: () async {
        if (!identical(identity, owner)) {
          throw CommunicationOperationIssue.sessionMismatch;
        }
        if (continuing || generation != null) {
          _requireReservedPairing(entry);
        } else {
          requireNewPublicPairing();
        }
      },
      catalog: publicCardCatalog,
      preparePairing: continuing
          ? (restored, binding) async {
              await requireAvailable();
              if (!identical(identity, owner)) {
                throw CommunicationOperationIssue.sessionMismatch;
              }
              _requireReservedPairing(entry);
              publicCard = restored;
            }
          : adoptReservedPublicEntry,
      connect: (binding) async => OnlineCardClient(
        card.service!,
        receiverToken: card.receiverToken,
        expiresAtSlot: entry.binding.expiresAtSlot,
      ),
    );
  }

  void _requireReservedPairing(DurablePublicContactCardEntry entry) {
    final saved = pairingSetupStore.read(identity: identity!, slot: slot());
    if (sessionKey != null ||
        role != 2 ||
        hasCurrentPeerInvitation ||
        pendingSetup?.publicCardRecipient != true ||
        saved?.publicCardRecipient != true ||
        saved!.role != 2 ||
        saved.hasPeerInvitation ||
        generation == null ||
        !_sameId(saved.generation, entry.binding.entryId) ||
        !_sameId(generation!, entry.binding.entryId)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
  }

  @override
  Future<void> importInvitation(SecureCommunicationArtifact artifact) async {
    if (pendingSetup?.publicCardRecipient != true) {
      return super.importInvitation(artifact);
    }
    await requireAvailable();
    if (sessionKey != null ||
        hasCurrentPeerInvitation ||
        generation == null ||
        artifact.senderRole != 1 ||
        !_sameId(generation!, artifact.generation)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final owner = identity!;
    final setup = pendingSetup;
    final imported = await const NativeOnlineReturn().open(
      identity: owner,
      databasePath: publicCardDatabasePath,
      entry: artifact.generation,
      sealed: artifact.bytes,
      slot: slot(),
    );
    try {
      await requireAvailable();
      if (!identical(identity, owner) ||
          !identical(pendingSetup, setup) ||
          sessionKey != null) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
      final bound = pairing.bindInvitation(
        identity: owner,
        invitation: imported,
        direction: SecureCommunicationDurableInvitationDirection.peer,
        currentSlot: slot(),
      );
      try {
        savePendingPairing(peer: bound);
      } on Object {
        bound.dispose();
        rethrow;
      }
      peerInvitation = bound;
    } finally {
      imported.dispose();
    }
  }

  static bool _sameId(Uint8List a, Uint8List b) =>
      base64Url.encode(a) == base64Url.encode(b);
}
