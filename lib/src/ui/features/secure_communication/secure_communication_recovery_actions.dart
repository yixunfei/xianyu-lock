import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import '../../../features/secure_communication/application/durable_identity_ports.dart';
import '../../../features/secure_communication/application/identity_recovery_codec.dart';
import '../../../features/secure_communication/application/identity_recovery_ports.dart';
import '../../../features/secure_communication/application/secure_communication_exchange.dart';
import '../../../features/secure_communication/application/protected_identity_recovery.dart';
import '../../../features/secure_communication/application/communication_operation_result.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_protected_identity_recovery.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_secure_secret.dart';

import 'secure_communication_durable_state.dart';
import 'secure_communication_tool_handoff.dart';

/// Portable identity recovery actions for the durable panel.
///
/// Export produces a versioned file that never contains the recovery key; the
/// key is generated, shown and destroyed natively. Import refuses to
/// run while an identity or session exists, and adopts the imported handle
/// only after the local-preparation admission is revalidated. Old pairings,
/// pending setup and durable sessions are cleared on adoption and are never
/// reused against the imported identity.
mixin SecureCommunicationRecoveryActions<T extends StatefulWidget>
    on SecureCommunicationDurableState<T> {
  SecureCommunicationProtectedIdentityRecoveryGateway get protectedRecovery =>
      const SecureCommunicationNativeProtectedIdentityRecovery();

  Future<void> exportPortableIdentityRecovery() =>
      _exportPortableRecovery((artifact) async {
        final saved = await artifacts.saveIdentityRecoveryArtifact(
          artifact,
          title: communicationText(
            'recovery_actions.save_identity_recovery_package',
          ),
        );
        if (saved.outcome != ToolboxPickerSaveOutcome.committed) {
          throw CommunicationOperationIssue.cancelled;
        }
        completion = CommunicationOperationCompletion.exported;
      });

  Future<void> exportPortableIdentityRecoveryToSteganography() =>
      _exportPortableRecovery((artifact) async {
        if (!mounted) throw CommunicationOperationIssue.cancelled;
        final returned = await openCommunicationExchangeTool(
          context,
          steganography: true,
          outgoing: SecureCommunicationExchangePayload.identityRecovery(
            IdentityRecoveryFileCodec.encode(artifact),
          ),
        );
        if (returned != null) await receiveExchangePayload(returned);
      });

  Future<void> _exportPortableRecovery(
    Future<void> Function(IdentityRecoveryArtifact) save,
  ) async {
    await requireAvailable();
    final owner = identity;
    final workflowOwner = workflow;
    if (owner == null || !workflowOwner.canExportIdentityRecovery) {
      throw StateError(
        'Complete or recover pending operations before exporting identity recovery.',
      );
    }
    Future<void> revalidateOwner() async {
      await requireAvailable();
      if (!identical(owner, identity) ||
          !identical(workflowOwner, workflow) ||
          !workflowOwner.canExportIdentityRecovery) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
    }

    await SecureCommunicationProtectedIdentityRecovery(
      protectedRecovery,
    ).export(
      identity: owner,
      revalidate: revalidateOwner,
      showKey: (key) async => (await secrets.revealCommunicationMessage(
        (key as NativeIdentityRecoveryKey).credential,
        ToolboxSecureSecretReveal(
          title: communicationText(
            'recovery_actions.identity_recovery_key_store_separately',
          ),
          dismissLabel: communicationText('recovery_actions.recorded_close'),
          maximumDuration: const Duration(seconds: 60),
        ),
      )).completed,
      saveArtifact: save,
    );
  }

  Future<void> importPortableIdentityRecovery({Uint8List? encodedFile}) async {
    final owner = workflow;
    await requireLocalPreparation();
    if (!identical(owner, workflow) ||
        identity != null ||
        owner.sessionKeys.isNotEmpty) {
      throw StateError('Close the current identity before importing another.');
    }
    final artifact = encodedFile == null
        ? await artifacts.pickIdentityRecoveryArtifact()
        : IdentityRecoveryFileCodec.decode(encodedFile);
    if (artifact == null) throw CommunicationOperationIssue.cancelled;
    await requireLocalPreparation();
    final prompted = await secrets.promptCredential(
      ToolboxSecureSecretPrompt(
        title: communicationText(
          'recovery_actions.recovery_key_64_lowercase_hex_digits',
        ),
        message: communicationText(
          'recovery_actions.enter_the_separately_saved_recovery_key_in',
        ),
        confirmLabel: communicationI18n.t('toolbox.crypto.shamir.mode_recover'),
        cancelLabel: communicationI18n.t('toolbox.crypto.public_space.cancel'),
        invalidLabel: communicationText(
          'recovery_actions.invalid_recovery_key',
        ),
        maximumUtf8Bytes: 64,
      ),
    );
    final key = prompted.credential;
    if (key == null) throw CommunicationOperationIssue.cancelled;
    SecureCommunicationDurableIdentityHandle? imported;
    try {
      final support = await supportDirectory().timeout(
        const Duration(seconds: 5),
      );
      await requireLocalPreparation();
      if (!identical(owner, workflow) ||
          identity != null ||
          owner.sessionKeys.isNotEmpty) {
        throw StateError('Identity changed during recovery selection.');
      }
      storageRoot ??= path.join(support.path, 'secure-communication');
      final recovered = await protectedRecovery.importProtected(
        directoryPath: path.join(storageRoot!, 'identity'),
        recoveryKey: NativeIdentityRecoveryKey(key),
        artifact: artifact,
      );
      imported = recovered;
      await requireLocalPreparation();
      if (!identical(owner, workflow) ||
          identity != null ||
          owner.sessionKeys.isNotEmpty) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
      await owner.restore(
        identityDirectory: path.join(storageRoot!, 'identity'),
        currentSlot: slot(),
        existingIdentity: recovered,
      );
      identity = recovered;
      ownsIdentity = true;
      imported = null;
      releasePairingHandles();
      pendingSetup = null;
      generation = null;
      sessionKey = null;
      phase = 0;
      epoch = 0;
      setOutgoing(null);
    } finally {
      imported?.dispose();
      key.dispose();
    }
  }
}
