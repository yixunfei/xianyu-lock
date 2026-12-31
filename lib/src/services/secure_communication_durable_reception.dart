import 'dart:async';
import 'dart:typed_data';

import '../features/secure_communication/application/communication_operation_result.dart';
import '../features/secure_communication/application/inbox_store.dart';
import '../features/secure_communication/application/inbox_command_port.dart';
import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/domain/communication_artifact.dart';
import '../features/secure_communication/domain/inbox_record.dart';
import '../features/secure_communication/domain/inbox_catalog.dart';
import 'secure_communication_channel_task.dart';

/// Persists the original command binding before protocol execution.
final class SecureCommunicationDurableReception {
  SecureCommunicationDurableReception({
    required this.store,
    required this.receive,
    required this.prepare,
    required this.isCurrent,
    required this.onVerifying,
    this.onProcessingAbandoned,
    this.commands,
  });
  final SecureCommunicationInboxStore? store;
  final SecureCommunicationInboxCommandPort? commands;
  final Future<void> Function(SecureCommunicationArtifact) receive;
  final Future<void> Function(SecureCommunicationArtifact)? prepare;
  final bool Function() isCurrent;
  final void Function() onVerifying;
  final void Function()? onProcessingAbandoned;
  SecureCommunicationInboxRecord? _record;
  SecureCommunicationInboxRecord? get record => _record;
  bool get pending => _record != null;
  bool get uncertain =>
      _record?.status == SecureCommunicationInboxStatus.processing;
  static const storageBudget = Duration(seconds: 5);
  static const processingBudget = Duration(seconds: 180);

  SecureCommunicationInboxStore get _store =>
      store ?? (throw StateError('Authenticated inbox unavailable.'));

  Future<void> restore(SecureCommunicationChannelTask task) async {
    final records = await _store.list().timeout(storageBudget);
    task.check(isCurrent());
    final active = records.where((r) => r.active).toList();
    if (active.length > 1) {
      throw CommunicationOperationIssue.multiplePendingInbox;
    }
    _record = active.singleOrNull;
  }

  Future<void> retain(
    Uint8List bytes,
    SecureCommunicationChannelTask task,
  ) async {
    task.check(isCurrent());
    final record = SecureCommunicationInboxRecord.pending(bytes);
    await _write(record);
    _record = record;
    task.check(isCurrent());
  }

  Future<void> verify(SecureCommunicationChannelTask task) async {
    final selected = _record ?? (throw StateError('No pending inbox object.'));
    await restore(task);
    final record = _record;
    if (record == null ||
        record.id != selected.id ||
        record.status != selected.status) {
      throw StateError('Inbox changed; inspect the restored object.');
    }
    if (!record.canContinue) throw CommunicationOperationIssue.recoveryRequired;
    final artifact = SecureCommunicationArtifact.decode(record.capsule!);
    task.check(isCurrent());
    await prepare?.call(artifact).timeout(storageBudget);
    final command = artifact.kind == 'invitation'
        ? null
        : await (commands ??
                  (throw StateError('Inbox command recovery unavailable.')))
              .prepare(artifact)
              .timeout(storageBudget);
    task.check(isCurrent());
    onVerifying();
    task.abort = null;
    task.check(isCurrent());
    final processing = record.settle(
      SecureCommunicationInboxStatus.processing,
      command: command,
    );
    // Keep the conservative state even if publication returns an uncertain error.
    _record = processing;
    await _write(processing);
    task.check(isCurrent());
    task.committed = true;
    await _complete(
      processing,
      task,
      () => command == null
          ? receive(artifact)
          : commands!.receive(artifact, command),
    );
  }

  Future<void> recover(SecureCommunicationChannelTask task) async {
    final selected = _record ?? (throw StateError('No pending inbox object.'));
    await restore(task);
    final record = _record;
    if (record == null ||
        record.id != selected.id ||
        record.status != SecureCommunicationInboxStatus.processing ||
        record.command == null) {
      throw CommunicationOperationIssue.recoveryRequired;
    }
    final port = commands ?? (throw StateError('Inbox recovery unavailable.'));
    final artifact = SecureCommunicationArtifact.decode(record.capsule!);
    task.check(isCurrent());
    onVerifying();
    task.abort = null;
    task.check(isCurrent());
    task.committed = true;
    await _complete(
      record,
      task,
      () => port.recover(artifact, record.command!),
    );
  }

  Future<void> compact(SecureCommunicationChannelTask task) async {
    task.check(isCurrent());
    await _store.compact().timeout(storageBudget);
    await restore(task);
  }

  Future<void> _complete(
    SecureCommunicationInboxRecord processing,
    SecureCommunicationChannelTask task,
    Future<void> Function() action,
  ) async {
    try {
      await action().timeout(
        processingBudget,
        onTimeout: () {
          onProcessingAbandoned?.call();
          throw const SecureTransportIndeterminateException();
        },
      );
      task.check(isCurrent());
      await _write(processing.settle(SecureCommunicationInboxStatus.completed));
      task.check(isCurrent());
      _record = null;
      final port = commands;
      if (port is SecureCommunicationInboxConsumptionPort &&
          processing.command != null) {
        await (port as SecureCommunicationInboxConsumptionPort)
            .consumed(processing.command!)
            .timeout(
              processingBudget,
              onTimeout: () {
                onProcessingAbandoned?.call();
                throw const SecureTransportIndeterminateException();
              },
            );
      }
    } on SecureTransportIndeterminateException {
      rethrow;
    } on Object {
      // A late callback never clears the barrier or becomes a fresh receive.
      throw CommunicationOperationIssue.recoveryRequired;
    }
  }

  Future<void> discard(SecureCommunicationChannelTask task) async {
    final selected = _record ?? (throw StateError('No pending inbox object.'));
    await restore(task);
    final record = _record;
    if (record == null ||
        record.id != selected.id ||
        record.status != selected.status) {
      throw StateError('Inbox changed; inspect the restored object.');
    }
    task.check(isCurrent());
    await _write(record.settle(SecureCommunicationInboxStatus.discarded));
    _record = null;
    task.check(isCurrent());
  }

  Future<void> _write(SecureCommunicationInboxRecord record) async {
    try {
      await _store.write(record).timeout(storageBudget);
    } on InboxAlreadyProcessed {
      throw CommunicationOperationIssue.inboxAlreadyProcessed;
    } on SecureCommunicationInboxCapacityException {
      throw CommunicationOperationIssue.inboxCapacity;
    } on Object {
      throw const SecureTransportIndeterminateException();
    }
  }

  void dispose() => _record = null;
}
