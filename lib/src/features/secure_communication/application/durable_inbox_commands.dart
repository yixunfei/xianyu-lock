import 'dart:convert';

import '../domain/communication_artifact.dart';
import '../domain/inbox_command.dart';
import 'durable_job_ports.dart';
import 'durable_workflow_controller.dart';
import 'inbox_command_port.dart';

/// Adapts durable inbox commands to the product's result presentation lifecycle.
final class SecureCommunicationDurableInboxCommands
    implements
        SecureCommunicationInboxCommandPort,
        SecureCommunicationInboxConsumptionPort {
  const SecureCommunicationDurableInboxCommands({
    required this.workflow,
    required this.sessionKey,
    required this.currentSlot,
    required this.revalidate,
    required this.acceptResult,
    this.afterConsumed,
  });
  final SecureCommunicationDurableWorkflowController workflow;
  final String Function() sessionKey;
  final int Function() currentSlot;
  final Future<void> Function() revalidate;
  final Future<void> Function()? afterConsumed;
  final Future<void> Function(
    SecureCommunicationDurableJobResult,
    SecureCommunicationDurableJobOperation,
  )
  acceptResult;

  @override
  Future<SecureCommunicationInboxCommand> prepare(
    SecureCommunicationArtifact artifact,
  ) async {
    await revalidate();
    return workflow.prepareInboxCommand(
      sessionKey: sessionKey(),
      artifact: artifact,
    );
  }

  @override
  Future<void> receive(
    SecureCommunicationArtifact artifact,
    SecureCommunicationInboxCommand command,
  ) async {
    await revalidate();
    if (!command.matches(artifact)) throw StateError('Inbox input changed.');
    final operation = SecureCommunicationDurableJobOperation.fromNative(
      command.operation,
    );
    final slot = currentSlot();
    final result = await workflow.execute(
      sessionKey: sessionKey(),
      operation: operation,
      currentSlot: slot,
      updateSlot: const [3, 8, 17].contains(command.operation) ? slot : 0,
      wire: artifact.bytes,
      inboxCommand: command,
    );
    await _accept(result, operation, command);
  }

  @override
  Future<void> recover(
    SecureCommunicationArtifact artifact,
    SecureCommunicationInboxCommand command,
  ) async {
    await revalidate();
    final result = await workflow.recoverInboxCommand(
      sessionKey: sessionKey(),
      currentSlot: currentSlot(),
      artifact: artifact,
      command: command,
    );
    await _accept(
      result,
      SecureCommunicationDurableJobOperation.fromNative(command.operation),
      command,
    );
  }

  @override
  Future<void> consumed(SecureCommunicationInboxCommand command) async {
    await revalidate();
    final key = sessionKey();
    if (key != base64Url.encode(command.generation)) {
      throw StateError('Inbox session changed.');
    }
    workflow.markResultAdopted(key, commandId: command.id);
    try {
      await afterConsumed?.call();
    } on Object {
      // The inbox result is already adopted and durable. A failed optional
      // epoch update is retried before the next send and must not turn this
      // completed reception into an uncertain inbox command.
    }
  }

  Future<void> _accept(
    SecureCommunicationDurableJobResult result,
    SecureCommunicationDurableJobOperation operation,
    SecureCommunicationInboxCommand command,
  ) async {
    try {
      await revalidate();
      if (sessionKey() != base64Url.encode(command.generation)) {
        throw StateError('Inbox session changed.');
      }
      await acceptResult(result, operation);
    } finally {
      result.dispose();
    }
  }
}
