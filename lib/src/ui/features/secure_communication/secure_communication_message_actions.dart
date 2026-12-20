import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/durable_job_ports.dart';
import '../../../features/secure_communication/application/durable_workflow_controller.dart';
import '../../../features/secure_communication/application/protected_message_ports.dart';
import '../../../features/secure_communication/domain/message_models.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_protected_surface.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../../features/secure_communication/communication_artifacts.dart';
import 'secure_communication_artifact_io.dart';
import 'secure_communication_outbox_history.dart';
import '../../../features/secure_communication/domain/outbox_history.dart';

import 'secure_communication_durable_state.dart';
import 'secure_communication_attachment_workspace.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_attachments.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_diagnostics.dart';

mixin SecureCommunicationMessageActions<T extends StatefulWidget>
    on SecureCommunicationDurableState<T> {
  Future<void> importArtifact() async {
    final bytes = await artifacts.pick();
    if (bytes == null) throw CommunicationOperationIssue.cancelled;
    await receiveExchangePayload(
      SecureCommunicationExchangeCodec.decode(bytes),
    );
  }

  @override
  CommunicationArtifactReceiver get receiver => CommunicationArtifactReceiver(
    revalidate: requireAvailable,
    receive: receiveArtifact,
    target: () => CommunicationArtifactTarget(
      generation: generation,
      role: role,
      hasSession: sessionKey != null,
      hasPeerInvitation: hasCurrentPeerInvitation,
      recoveryRequired:
          sessionKey != null && workflow.requiresRecovery(sessionKey!),
    ),
  );

  Future<void> pasteArtifact() async {
    final text = await toolboxSecureClipboardClient.readOrdinary();
    if (text == null) throw const FormatException('No clipboard text.');
    await receiveExchangePayload(
      SecureCommunicationExchangeCodec.decodeText(text),
    );
  }

  @override
  Future<void> receiveArtifact(
    SecureCommunicationArtifact artifact, {
    VoidCallback? beforeDispatch,
  }) async {
    SecureCommunicationDiagnostics.record(
      CommunicationDiagnosticEvent.artifactReceived,
      code: SecureCommunicationArtifact.kinds.toList().indexOf(artifact.kind),
    );
    if (artifact.kind == 'invitation') {
      beforeDispatch?.call();
      await importInvitation(artifact);
      return;
    }
    if (artifact.kind == 'snapshot') {
      final key = sessionKey!;
      final owner = workflow;
      await _requireResultSession(key, owner);
      beforeDispatch?.call();
      final restored = await owner.restoreSnapshot(
        sessionKey: key,
        currentSlot: slot(),
        recoveryToken: artifact.bytes,
      );
      try {
        await _requireResultSession(key, owner);
        phase = restored.sessionPhase;
        epoch = restored.epoch;
      } finally {
        restored.dispose();
      }
      return;
    }
    final operation = _receiveOperation(artifact.kind);
    final current = slot();
    await _executeSessionOperation(
      operation,
      currentSlot: current,
      updateSlot:
          operation == SecureCommunicationDurableJobOperation.recipientJoin ||
              operation ==
                  SecureCommunicationDurableJobOperation.commitReceive ||
              operation ==
                  SecureCommunicationDurableJobOperation.updateRequestReceive
          ? current
          : 0,
      wire: artifact.bytes,
      beforeDispatch: beforeDispatch,
    );
  }

  Future<void> saveOutgoingArtifact() async {
    final artifact = outgoing!;
    final result = await artifacts.save(
      artifact,
      title: communicationText('export_controls.export_communication_file'),
    );
    await _settleFileExport(result);
    if (identical(outgoing, artifact)) outgoingTransferred = true;
  }

  Future<void> exportOriginalCiphertext(Uint8List bytes) async {
    await requireAvailable();
    final artifact = SecureCommunicationArtifact.decode(bytes);
    if (artifact.kind == 'updateRequest') {
      throw StateError(
        'Epoch update requests cannot be exported from history.',
      );
    }
    final result = await artifacts.saveExactCopy(
      bytes,
      title: communicationText('send_history.export_original_ciphertext'),
      kind: artifact.kind,
    );
    await _settleFileExport(result);
  }

  Future<void> _settleFileExport(ToolboxPickerSaveResult result) async {
    await requireAvailable();
    switch (result.outcome) {
      case ToolboxPickerSaveOutcome.committed:
        completion = CommunicationOperationCompletion.exported;
        return;
      case ToolboxPickerSaveOutcome.cancelledBeforeCommit:
        throw SecureCommunicationArtifactSaveFailure.cancelled;
      case ToolboxPickerSaveOutcome.indeterminate:
        throw SecureCommunicationArtifactSaveFailure.indeterminate;
    }
  }

  Future<void> bootstrap() => _executeSessionOperation(
    SecureCommunicationDurableJobOperation.initiatorBootstrap,
    initialEpoch: 1,
  );

  Future<void> commit() {
    final current = slot();
    return _executeSessionOperation(
      SecureCommunicationDurableJobOperation.commitPrepare,
      currentSlot: current,
      updateSlot: current,
    );
  }

  Future<void> send() async {
    final key = sessionKey!;
    final owner = workflow;
    if (!await ensureCurrentEpoch()) return;
    final credential = await prompt(
      communicationText('outbox_history.message'),
      message: true,
    );
    if (credential == null) throw CommunicationOperationIssue.cancelled;
    final source =
        SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
          credential,
        );
    try {
      await _requireResultSession(key, owner);
      await _executeSessionOperation(
        SecureCommunicationDurableJobOperation.applicationSend,
        plaintext: source,
      );
    } finally {
      source.dispose();
    }
  }

  Future<void> recoverCommand() async {
    final key = sessionKey!;
    final owner = workflow;
    await _requireResultSession(key, owner);
    final operation = owner.lastOperationForSession(key);
    final result = await owner.recoverCommand(
      sessionKey: key,
      currentSlot: slot(),
    );
    await acceptResult(
      result,
      recoveredOperation: operation,
      expectedSessionKey: key,
      expectedWorkflow: owner,
    );
  }

  Future<void> _executeSessionOperation(
    SecureCommunicationDurableJobOperation operation, {
    Uint8List? wire,
    NativePlaintextSourceHandle? plaintext,
    int initialEpoch = 0,
    int updateSlot = 0,
    int? currentSlot,
    VoidCallback? beforeDispatch,
  }) async {
    final key = sessionKey!;
    final owner = workflow;
    await _requireResultSession(key, owner);
    final result = await owner.execute(
      sessionKey: key,
      beforeDispatch: beforeDispatch,
      operation: operation,
      currentSlot: currentSlot ?? slot(),
      wire: wire,
      plaintext: plaintext,
      initialEpoch: initialEpoch,
      updateSlot: updateSlot,
    );
    await acceptResult(
      result,
      expectedSessionKey: key,
      expectedWorkflow: owner,
    );
  }

  Future<void> sendAttachmentManifest(
    SecureCommunicationNativeProtectedMessage source,
  ) async {
    if (!await ensureCurrentEpoch()) {
      throw CommunicationOperationIssue.epochUpdatePending;
    }
    await _executeSessionOperation(
      SecureCommunicationDurableJobOperation.applicationSend,
      plaintext: source,
    );
  }

  /// A due epoch produces a transferable update before asking for plaintext.
  /// Retrying a pending request recovers its exact ciphertext and ratchet state.
  Future<bool> ensureCurrentEpoch() async {
    final key = sessionKey!;
    final owner = workflow;
    await _requireResultSession(key, owner);
    if (owner.requiresRecovery(key)) {
      throw CommunicationOperationIssue.recoveryRequired;
    }
    final current = slot();
    final snapshot = await owner.exportSnapshot(
      sessionKey: key,
      currentSlot: current,
    );
    try {
      await _requireResultSession(key, owner);
      phase = snapshot.sessionPhase;
      epoch = snapshot.epoch;
      if (phase != 3) return false;
      if (!snapshot.has(SecureCommunicationDurableJobResultFlag.updateDue)) {
        return true;
      }
    } finally {
      snapshot.dispose();
    }
    if (owner.lastOperationForSession(key) ==
        SecureCommunicationDurableJobOperation.updateRequestSend) {
      await recoverCommand();
    } else {
      final operation = owner.localCoordinatesEpoch(key, epoch)
          ? SecureCommunicationDurableJobOperation.commitPrepare
          : SecureCommunicationDurableJobOperation.updateRequestSend;
      await _executeSessionOperation(
        operation,
        currentSlot: current,
        updateSlot:
            operation == SecureCommunicationDurableJobOperation.commitPrepare
            ? current
            : 0,
      );
    }
    completion = CommunicationOperationCompletion.generated;
    return false;
  }

  Future<void> prepareScheduledUpdate() async {
    // Do not replace an outbound artifact that still needs to be transferred.
    if (sessionKey != null &&
        (outgoing == null || outgoingTransferred) &&
        !workflow.requiresRecovery(sessionKey!)) {
      await ensureCurrentEpoch();
    }
  }

  Future<void> acceptResult(
    SecureCommunicationDurableJobResult result, {
    SecureCommunicationDurableJobOperation? recoveredOperation,
    String? expectedSessionKey,
    SecureCommunicationDurableWorkflowController? expectedWorkflow,
    bool inboxResult = false,
  }) async {
    final key = expectedSessionKey ?? sessionKey!;
    final owner = expectedWorkflow ?? workflow;
    final operation = recoveredOperation ?? result.operation;
    var adopted = false;
    try {
      await _requireResultSession(key, owner);
      final origin = result.sendOrigin;
      if ((origin != null) != result.output.isNotEmpty ||
          (origin != null && origin.operation != operation.nativeId)) {
        throw const FormatException('Business result origin unavailable.');
      }
      final nextOutgoing = origin != null
          ? SecureCommunicationArtifact(
              kind: origin.kind,
              generation: generation!,
              senderRole: role,
              slot: origin.slot,
              bytes: result.output,
              nativeOrigin: origin,
            )
          : null;
      if (result.hasProtectedMessage) {
        final message = result.takeProtectedMessage();
        try {
          if (message is SecureCommunicationNativeProtectedMessage &&
              SecureCommunicationAttachment.isManifest(message)) {
            await SecureCommunicationAttachmentWorkspace(
              storageRoot!,
              key,
            ).receive(message, result.primaryObjectId);
          } else {
            await protectedSurface.show(
              message: message,
              maximumDuration: const Duration(seconds: 60),
            );
          }
        } finally {
          message.dispose();
        }
      }
      await _requireResultSession(key, owner);
      final snapshot = await owner.exportSnapshot(
        sessionKey: key,
        currentSlot: slot(),
      );
      try {
        await _requireResultSession(key, owner);
        phase = snapshot.sessionPhase;
        epoch = snapshot.epoch;
        if (nextOutgoing != null) {
          setOutgoing(nextOutgoing);
          completion = CommunicationOperationCompletion.generated;
        } else if ((operation ==
                    SecureCommunicationDurableJobOperation
                        .initiatorBootstrapAck &&
                outgoing?.kind == 'bootstrap') ||
            (operation == SecureCommunicationDurableJobOperation.commitAck &&
                outgoing?.kind == 'commit')) {
          setOutgoing(null);
        }
      } finally {
        snapshot.dispose();
      }
      if (!inboxResult) {
        owner.markResultAdopted(key);
        adopted = true;
        if (operation ==
            SecureCommunicationDurableJobOperation.applicationReceive) {
          try {
            await prepareScheduledUpdate();
          } on Object {
            // Epoch maintenance is deferred to the next send. The received
            // result is already adopted and must not be reported as failed.
          }
        }
      }
    } on Object {
      // A failure after adoption belongs to the optional scheduled update, not
      // to the already-consumed result. That update owns its own barrier.
      if (!adopted &&
          mounted &&
          identical(workflow, owner) &&
          owner.sessionKeys.contains(key)) {
        owner.requireResultRecovery(key);
      }
      rethrow;
    } finally {
      result.dispose();
    }
  }

  Future<void> _requireResultSession(
    String key,
    SecureCommunicationDurableWorkflowController owner,
  ) async {
    await requireAvailable();
    if (!mounted || !identical(workflow, owner) || sessionKey != key) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
  }

  ProtectedMessageSurfacePort get protectedSurface =>
      SecureCommunicationProtectedSurface(
        runtimeCapabilityAvailable: () => available,
        title: communicationText('outbox_history.message'),
        dismissLabel: communicationI18n.t('toolbox.crypto.common.close'),
        secureSecretService: secrets,
      );

  Future<void> exportSnapshot() async {
    final key = sessionKey!;
    final owner = workflow;
    await _requireResultSession(key, owner);
    final result = await owner.exportSnapshot(
      sessionKey: key,
      currentSlot: slot(),
    );
    try {
      await _requireResultSession(key, owner);
      setOutgoing(
        SecureCommunicationArtifact(
          kind: 'snapshot',
          generation: generation!,
          senderRole: role,
          slot: slot(),
          bytes: result.output,
        ),
      );
      completion = CommunicationOperationCompletion.generated;
    } finally {
      result.dispose();
    }
  }

  Future<void> inspectSession() async {
    final key = sessionKey!;
    final owner = workflow;
    await _requireResultSession(key, owner);
    final result = await owner.exportSnapshot(
      sessionKey: key,
      currentSlot: slot(),
    );
    try {
      await _requireResultSession(key, owner);
      phase = result.sessionPhase;
      epoch = result.epoch;
    } finally {
      result.dispose();
    }
    await prepareScheduledUpdate();
  }

  Future<void> readOutbox() async {
    final key = sessionKey!;
    await _requireOutboxSession(key);
    if (!mounted) return;
    final selected = await showDialog<SecureCommunicationOutboxEntry>(
      context: context,
      builder: (context) => SecureCommunicationOutboxHistoryDialog(
        load: (before) async {
          await _requireOutboxSession(key);
          final page = await workflow.listOutbox(
            sessionKey: key,
            currentSlot: slot(),
            before: before,
          );
          await _requireOutboxSession(key);
          return page;
        },
      ),
    );
    if (selected == null) throw CommunicationOperationIssue.cancelled;
    await _requireOutboxSession(key);
    final result = await workflow.readOutbox(
      sessionKey: key,
      currentSlot: slot(),
      sequence: selected.sequence,
    );
    try {
      await _requireOutboxSession(key);
      final origin = result.sendOrigin;
      if (origin == null || !selected.matches(origin, result.output)) {
        throw const FormatException(
          'Outbox selection does not match its native origin.',
        );
      }
      if (origin.kind == 'updateRequest') {
        throw StateError(
          'Epoch update requests cannot be re-sent from history.',
        );
      }
      setOutgoing(
        SecureCommunicationArtifact(
          kind: origin.kind,
          generation: generation!,
          senderRole: role,
          slot: origin.slot,
          bytes: result.output,
          nativeOrigin: origin,
        ),
      );
      completion = CommunicationOperationCompletion.generated;
    } finally {
      result.dispose();
    }
  }

  Future<void> _requireOutboxSession(String key) async {
    await requireAvailable();
    if (!mounted || sessionKey != key) {
      throw StateError('Outbox session changed.');
    }
  }
}

SecureCommunicationDurableJobOperation _receiveOperation(String kind) =>
    switch (kind) {
      'bootstrap' => SecureCommunicationDurableJobOperation.recipientJoin,
      'bootstrapAck' =>
        SecureCommunicationDurableJobOperation.initiatorBootstrapAck,
      'message' => SecureCommunicationDurableJobOperation.applicationReceive,
      'commit' => SecureCommunicationDurableJobOperation.commitReceive,
      'commitAck' => SecureCommunicationDurableJobOperation.commitAck,
      'updateRequest' =>
        SecureCommunicationDurableJobOperation.updateRequestReceive,
      _ => throw const FormatException('Unsupported artifact.'),
    };
