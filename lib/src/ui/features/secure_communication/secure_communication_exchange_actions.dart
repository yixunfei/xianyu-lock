import 'package:flutter/material.dart';

import '../../../features/secure_communication/communication_artifacts.dart';
import 'secure_communication_durable_state.dart';
import 'secure_communication_public_card_actions.dart';
import 'secure_communication_recovery_actions.dart';
import 'secure_communication_tool_handoff.dart';

/// Routes recognized payloads through their existing validation and import path.
mixin SecureCommunicationExchangeActions<T extends StatefulWidget>
    on
        SecureCommunicationDurableState<T>,
        SecureCommunicationPublicCardActions<T>,
        SecureCommunicationRecoveryActions<T> {
  @override
  Future<void> receiveExchangePayload(
    SecureCommunicationExchangePayload payload,
  ) async {
    switch (payload.kind) {
      case SecureCommunicationExchangeKind.artifact:
        await receiver.accept(payload.artifact);
      case SecureCommunicationExchangeKind.contactCard:
        await importPublicCardBytes(payload.bytes);
      case SecureCommunicationExchangeKind.identityRecovery:
        await importPortableIdentityRecovery(encodedFile: payload.bytes);
      case SecureCommunicationExchangeKind.publicIdentity:
        await requireLocalPreparation();
        importedPublicIdentity = payload.publicIdentity;
    }
  }

  Future<void> receiveFromImageSteganography() async {
    await requireLocalPreparation();
    if (!mounted) throw CommunicationOperationIssue.cancelled;
    final payload = await openCommunicationExchangeTool(
      context,
      steganography: true,
    );
    if (payload != null) await receiveExchangePayload(payload);
  }

  Future<void> receiveFromTextSteganography() async {
    await requireLocalPreparation();
    if (!mounted) throw CommunicationOperationIssue.cancelled;
    final payload = await openCommunicationTextSteganographyTool(context);
    if (payload != null) await receiveExchangePayload(payload);
  }
}
