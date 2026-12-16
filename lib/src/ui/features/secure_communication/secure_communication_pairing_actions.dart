import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;

import '../../../features/secure_communication/application/durable_job_ports.dart';
import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../features/secure_communication/application/durable_session_use_cases.dart';
import '../../../features/secure_communication/application/identity_use_cases.dart';
import '../../../features/secure_communication/application/public_contact_card_catalog.dart';
import '../../../features/secure_communication/application/public_contact_card_ingress.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_diagnostics.dart';
import '../../../features/secure_communication/domain/pending_pairing_setup.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_invitation_exchange.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_pairing_ceremony.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../../features/secure_communication/communication_artifacts.dart';

import 'secure_communication_durable_state.dart';

mixin SecureCommunicationPairingActions<T extends StatefulWidget>
    on SecureCommunicationDurableState<T> {
  PublicContactCardCatalogGateway? get publicContactCardCatalogForReset => null;

  Future<void> openIdentity({required bool create}) async {
    await requireLocalPreparation();
    final support = await supportDirectory().timeout(
      const Duration(seconds: 5),
    );
    await requireLocalPreparation();
    storageRoot = path.join(support.path, 'secure-communication');
    final directory = path.join(storageRoot!, 'identity');
    if (create) {
      await Directory(storageRoot!).create(recursive: true);
      await requireLocalPreparation();
      identity = workflow.identities.create(
        directoryPath: directory,
        notBeforeSlot: slot(),
        notAfterSlot: slot() + 365 * 24 * 60,
      );
      ownsIdentity = true;
    } else {
      await workflow.restore(
        identityDirectory: directory,
        currentSlot: slot(),
        existingIdentity: identity,
      );
      identity = workflow.restoredIdentity;
      if (workflow.sessionKeys.isNotEmpty) {
        await activateSession(workflow.sessionKeys.first);
      }
    }
  }

  Future<void> recoverLocalIdentity() async {
    await requireLocalPreparation();
    final support = await supportDirectory().timeout(
      const Duration(seconds: 5),
    );
    await requireLocalPreparation();
    storageRoot = path.join(support.path, 'secure-communication');
    identity = workflow.identities.recover(
      directoryPath: path.join(storageRoot!, 'identity'),
    );
    ownsIdentity = true;
  }

  Future<void> startPairing() async {
    await requireAvailable();
    if (identity == null || generation != null) {
      throw StateError('Identity or pairing state invalid.');
    }
    if (pairingSetupStore.read(identity: identity!, slot: slot()) != null) {
      throw CommunicationOperationIssue.pendingPairingExists;
    }
    final random = Random.secure();
    final setup = SecureCommunicationPendingPairingSetup(
      revision: 1,
      generation: Uint8List.fromList(
        List.generate(16, (_) => random.nextInt(256)),
      ),
      role: 1,
    );
    pairingSetupStore.save(identity: identity!, slot: slot(), value: setup);
    pendingSetup = setup;
    generation = setup.generation;
    role = setup.role;
    await createLocalInvitation();
  }

  void savePendingPairing({
    SecureCommunicationDurableInvitationHandle? local,
    SecureCommunicationDurableInvitationHandle? peer,
    SecureCommunicationDurableAdmissionHandle? trusted,
    Uint8List? initialGeneration,
    int? initialRole,
    bool publicCardSender = false,
  }) {
    if (pendingSetup != null && !hasCurrentPairing) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final value = SecureCommunicationPendingPairingSetup(
      revision: (pendingSetup?.revision ?? 0) + 1,
      generation: generation ?? initialGeneration!,
      role: generation == null ? initialRole! : role,
      localInvitation: (local ?? localInvitation)?.facts.invitationId,
      peerInvitation: (peer ?? peerInvitation)?.facts.invitationId,
      admission: (trusted ?? admission)?.facts.admissionId,
      publicCardRecipient: pendingSetup?.publicCardRecipient ?? false,
      publicCardSender: pendingSetup?.publicCardSender ?? publicCardSender,
    );
    pairingSetupStore.save(identity: identity!, slot: slot(), value: value);
    pendingSetup = value;
    generation = value.generation;
    role = value.role;
  }

  Future<void> resetPairing() async {
    await requireAvailable();
    final store = pairingSetupStore;
    final saved = store.read(identity: identity!, slot: slot());
    if (saved == null && sessionKey == null && generation == null) return;
    if (!await confirmPairingReset(saved)) {
      throw CommunicationOperationIssue.cancelled;
    }
    if (saved != null) {
      await requireAvailable();
      if (saved.publicCardRecipient &&
          !await _retireReservedPublicCard(saved.generation)) {
        throw CommunicationOperationIssue.publicEntryRetirementFailed;
      }
      store.clear(identity: identity!, slot: slot(), expected: saved);
      forgetUnattachedPairingView(saved.generation);
    }
    if (sessionKey != null) saveCurrentView();
    releasePairingHandles();
    pendingSetup = null;
    generation = null;
    sessionKey = null;
    setOutgoing(null);
    phase = 0;
    epoch = 0;
    await applyAdmittedTransports();
  }

  Future<bool> _retireReservedPublicCard(Uint8List generation) async {
    final catalog = publicContactCardCatalogForReset;
    // Rotation or a previous successful reset may already have removed the
    // entry. Reset is idempotent in that case.
    if (catalog == null) return true;
    final DurablePublicContactCard? card;
    try {
      card = await catalog.read();
    } on Object {
      // Clearing local setup does not re-enable a reserved or retired entry.
      // An unavailable catalog must not permanently block local cancellation.
      return true;
    }
    if (card == null) return true;
    try {
      final entry = card.entries.where(
        (value) =>
            base64Url.encode(value.binding.entryId) ==
            base64Url.encode(generation),
      );
      if (entry.length == 1 &&
          entry.single.reason == PublicContactCardBurnReason.reserved) {
        await catalog.reject(
          cardId: card.cardId,
          entryId: entry.single.binding.entryId,
          reason: PublicContactCardBurnReason.consumptionRejected,
        );
      }
      return entry.length <= 1;
    } on Object {
      // A known current reservation must be durably retired before clearing.
      return false;
    }
  }

  Future<bool> confirmPairingReset(
    SecureCommunicationPendingPairingSetup? saved,
  ) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(
            saved == null
                ? communicationText(
                    'pairing_actions.leave_this_conversation_view',
                  )
                : communicationText('pairing_actions.end_pending_pairing'),
          ),
          content: Text(
            saved == null
                ? communicationText(
                    'pairing_actions.the_conversation_remains_available_in_the_conversation',
                  )
                : saved.publicCardRecipient
                ? communicationText(
                    'pairing_actions.the_pending_invitation_exchange_will_end_established',
                  )
                : communicationText(
                    'pairing_actions.the_pending_invitation_exchange_will_end_established_4',
                  ),
          ),
          actions: [
            TextButton(
              autofocus: true,
              onPressed: () => Navigator.pop(context, false),
              child: Text(
                communicationI18n.t('toolbox.crypto.public_space.cancel'),
              ),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(context).colorScheme.error,
                foregroundColor: Theme.of(context).colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(context, true),
              child: Text(
                saved == null
                    ? communicationText('pairing_actions.leave_view')
                    : communicationText('pairing_actions.end_pairing_setup'),
              ),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> restorePendingPairing() async {
    await requireAvailable();
    final saved = pairingSetupStore.read(identity: identity!, slot: slot());
    if (saved == null) {
      throw CommunicationOperationIssue.noPendingPairing;
    }
    final key = base64Url.encode(saved.generation);
    if (workflow.sessionKeys.contains(key)) {
      workflow.validatePairingBinding(
        key,
        admissionId: saved.admission,
        role: SecureCommunicationDurableJobRole.fromNative(saved.role),
      );
      await activateSession(key);
      return;
    }
    SecureCommunicationDurableInvitationHandle? local;
    SecureCommunicationDurableInvitationHandle? peer;
    SecureCommunicationDurableAdmissionHandle? trusted;
    String? restoredKey;
    try {
      if (saved.hasLocalInvitation) {
        local = pairing.recoverInvitation(
          identity: identity!,
          invitationId: saved.localInvitation,
          currentSlot: slot(),
        );
      }
      if (saved.hasPeerInvitation) {
        peer = pairing.recoverInvitation(
          identity: identity!,
          invitationId: saved.peerInvitation,
          currentSlot: slot(),
        );
      }
      if (saved.hasAdmission) {
        trusted = pairing.recoverAdmission(
          identity: identity!,
          admissionId: saved.admission,
          currentSlot: slot(),
        );
      }
      await requireAvailable();
      if (trusted != null) {
        restoredKey = await workflow.attach(
          SecureCommunicationDurableSessionBinding(
            localIdentity: identity!,
            admission: trusted,
            databasePath: databasePathFor(saved.generation),
            conversationGeneration: saved.generation,
            role: SecureCommunicationDurableJobRole.fromNative(saved.role),
          ),
        );
      }
    } on Object {
      local?.dispose();
      peer?.dispose();
      trusted?.dispose();
      rethrow;
    }
    saveCurrentView();
    releasePairingHandles();
    localInvitation = local;
    peerInvitation = peer;
    admission = trusted;
    generation = saved.generation;
    role = saved.role;
    pendingSetup = saved;
    sessionKey = restoredKey;
    restoreCurrentView();
    await applyAdmittedTransports();
    if (trusted == null && local == null) {
      await createLocalInvitation();
    }
  }

  Future<void> createLocalInvitation() async {
    await requireAvailable();
    final published = await workflow.sessions.publishRecipientKeyPackage(
      localIdentity: identity!,
      databasePath: databasePath,
      conversationGeneration: generation!,
      currentSlot: slot(),
      initialEpoch: 1,
    );
    try {
      await requireAvailable();
      final invitation = CreateInvitationUseCase(native)(
        identity: identity!,
        keyPackageReference: published.keyPackageReference,
        keyPackage: published.output,
        createdSlot: slot(),
        expiresSlot: slot() + 60,
        capabilities: 0,
      );
      try {
        final bound = pairing.bindInvitation(
          identity: identity!,
          invitation: invitation,
          direction: SecureCommunicationDurableInvitationDirection.local,
          currentSlot: slot(),
        );
        try {
          savePendingPairing(local: bound);
        } on Object {
          bound.dispose();
          rethrow;
        }
        localPrivate?.dispose();
        localInvitation?.dispose();
        localPrivate = invitation;
        localInvitation = bound;
      } on Object {
        invitation.dispose();
        rethrow;
      }
    } finally {
      published.dispose();
    }
  }

  Future<void> exportInvitation() async {
    SecureCommunicationDiagnostics.record(
      CommunicationDiagnosticEvent.invitationSealStarted,
    );
    await requireAvailable();
    if (!hasCurrentInvitation) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final owner = identity;
    final invitation = localInvitation!;
    final invitationGeneration = generation!;
    final invitationRole = role;
    Future<void> revalidateExport() async {
      await requireAvailable();
      if (!identical(identity, owner) ||
          !identical(localInvitation, invitation) ||
          !identical(generation, invitationGeneration) ||
          role != invitationRole ||
          sessionKey != null) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
    }

    // Replacing the key invalidates the prior exported envelope in this view.
    setOutgoing(null);
    final sealed = await SecureCommunicationInvitationExchange().sealStored(
      invitation: invitation,
      slot: slot(),
    );
    SecureCommunicationDiagnostics.record(
      CommunicationDiagnosticEvent.invitationSealed,
    );
    try {
      await revalidateExport();
      final shown = await secrets.revealCommunicationMessage(
        sealed.exchangeKey,
        ToolboxSecureSecretReveal(
          title: communicationText(
            'pairing_actions.one_time_invitation_unlock_key',
          ),
          dismissLabel: communicationI18n.t('toolbox.crypto.common.close'),
          maximumDuration: const Duration(seconds: 60),
        ),
      );
      SecureCommunicationDiagnostics.record(
        CommunicationDiagnosticEvent.invitationDisplayReturned,
        code: shown.status.index,
      );
      await revalidateExport();
      if (!shown.completed) {
        throw StateError('Protected key display unavailable.');
      }
      setOutgoing(
        SecureCommunicationArtifact(
          kind: 'invitation',
          generation: invitationGeneration,
          senderRole: invitationRole,
          slot: slot(),
          bytes: sealed.bytes,
        ),
      );
      completion = CommunicationOperationCompletion.generated;
    } finally {
      sealed.exchangeKey.dispose();
    }
  }

  @override
  Future<void> importInvitation(SecureCommunicationArtifact artifact) async {
    if (sessionKey != null ||
        hasCurrentPeerInvitation ||
        (generation != null &&
            (base64Url.encode(generation!) !=
                    base64Url.encode(artifact.generation) ||
                artifact.senderRole == role))) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    if (generation == null &&
        pairingSetupStore.read(identity: identity!, slot: slot()) != null) {
      throw CommunicationOperationIssue.pendingPairingExists;
    }
    final exchangeKey = await prompt(
      communicationText(
        'pairing_actions.one_time_invitation_unlock_key_64_lowercase',
      ),
    );
    if (exchangeKey == null) throw CommunicationOperationIssue.cancelled;
    PrivateInvitationHandle? imported;
    try {
      imported = await SecureCommunicationInvitationExchange().open(
        sealed: artifact.bytes,
        exchangeKey: exchangeKey,
        slot: slot(),
      );
      await requireAvailable();
      final bound = pairing.bindInvitation(
        identity: identity!,
        invitation: imported,
        direction: SecureCommunicationDurableInvitationDirection.peer,
        currentSlot: slot(),
      );
      try {
        savePendingPairing(
          peer: bound,
          initialGeneration: artifact.generation,
          initialRole: artifact.senderRole == 1 ? 2 : 1,
        );
      } on Object {
        bound.dispose();
        rethrow;
      }
      peerInvitation = bound;
      if (localInvitation == null) await createLocalInvitation();
    } finally {
      imported?.dispose();
      exchangeKey.dispose();
    }
  }

  Future<void> confirmPairing() async {
    await requireAvailable();
    if (!hasCurrentInvitation ||
        !hasCurrentPeerInvitation ||
        sessionKey != null) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    final confirmation =
        await SecureCommunicationPlatformPairingCeremony(
          pairing,
          revalidate: requireAvailable,
          coordinator: secrets.promptInteractionCoordinator!,
        ).confirm(
          localInvitation: localInvitation!,
          peerInvitation: peerInvitation!,
          currentSlot: slot,
        );
    try {
      await requireAvailable();
      final trusted = pairing.admitPeer(
        invitation: peerInvitation!,
        trustMethod: SecureCommunicationPairingTrustMethod.safetyCodeConfirmed,
        confirmation: confirmation,
        currentSlot: slot(),
      );
      try {
        savePendingPairing(trusted: trusted);
      } on Object {
        trusted.dispose();
        rethrow;
      }
      admission = trusted;
      sessionKey = await workflow.attach(
        SecureCommunicationDurableSessionBinding(
          localIdentity: identity!,
          admission: admission!,
          databasePath: databasePath,
          conversationGeneration: generation!,
          role: SecureCommunicationDurableJobRole.fromNative(role),
        ),
      );
      await applyAdmittedTransports();
    } finally {
      confirmation.dispose();
    }
  }
}
