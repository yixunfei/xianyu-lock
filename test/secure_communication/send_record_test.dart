import 'file_send_record_store.dart';

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'channel_session_support.dart';

void main() {
  _serializationTests();
  _barrierTests();
}

void _serializationTests() {
  test('send record round trips exact capsule and digest', () {
    final capsule = OpaqueDeliveryCapsule(channelArtifact().encode());
    final record = SecureCommunicationSendRecord(
      logicalOperationId: 'logical-1',
      attemptId: 'attempt-1',
      selection: channelMailboxSelection,
      capsule: capsule,
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.utc(2026, 1, 1),
    );
    final restored = SecureCommunicationSendRecord.fromJson(record.toJson());
    expect(restored.logicalOperationId, record.logicalOperationId);
    expect(restored.capsule, orderedEquals(capsule.bytes));
    expect(restored.capsuleDigest, orderedEquals(record.capsuleDigest));
  });

  test(
    'send record preserves ordered attempt history across retry settlement',
    () {
      final first = SecureCommunicationSendRecord(
        logicalOperationId: 'logical-history',
        attemptId: 'attempt-1',
        selection: channelMailboxSelection,
        capsule: OpaqueDeliveryCapsule(channelArtifact().encode()),
        status: SecureCommunicationSendRecordStatus.failed,
        updatedAt: DateTime.utc(2026, 1, 1),
      );
      final second = first.beginRetry(
        attemptId: 'attempt-2',
        selection: channelMailboxSelection,
        updatedAt: DateTime.utc(2026, 1, 2),
      );
      final restored = SecureCommunicationSendRecord.fromJson(second.toJson());
      expect(restored.attempts, hasLength(2));
      expect(restored.attempts.map((value) => value.attemptId), [
        'attempt-1',
        'attempt-2',
      ]);
      expect(
        restored.attempts.last.status,
        SecureCommunicationSendRecordStatus.pending,
      );
    },
  );
  test('file store persists and replaces a logical operation', () async {
    final directory = await Directory.systemTemp.createTemp('cvt-send-record-');
    addTearDown(() => directory.delete(recursive: true));
    final store = FileSecureCommunicationSendRecordStore(
      '${directory.path}/records.json',
    );
    final capsule = OpaqueDeliveryCapsule(channelArtifact().encode());
    final pending = SecureCommunicationSendRecord(
      logicalOperationId: 'logical-1',
      attemptId: 'attempt-1',
      selection: channelMailboxSelection,
      capsule: capsule,
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.now().toUtc(),
    );
    await store.write(pending);
    final failed = pending.settle(SecureCommunicationSendRecordStatus.failed);
    await store.write(failed);
    expect(
      (await store.list()).single.status,
      SecureCommunicationSendRecordStatus.failed,
    );
  });
}

void _barrierTests() {
  test('uncertain record cannot be claimed by a new attempt', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final pending = SecureCommunicationSendRecord(
      logicalOperationId: 'logical-snapshot',
      attemptId: 'attempt-1',
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.airGap,
        explicitUserChoice: true,
      ),
      capsule: OpaqueDeliveryCapsule(
        channelArtifact(kind: 'snapshot').encode(),
      ),
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.now().toUtc(),
    );
    await store.write(pending);
    final next = SecureCommunicationSendRecord(
      logicalOperationId: pending.logicalOperationId,
      attemptId: 'attempt-2',
      selection: pending.selection,
      capsule: OpaqueDeliveryCapsule(pending.capsule),
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.now().toUtc(),
    );
    await expectLater(
      store.write(next),
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
  });

  test('accepted record is also a resend barrier', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final pending = SecureCommunicationSendRecord(
      logicalOperationId: 'logical-accepted',
      attemptId: 'attempt-1',
      selection: channelMailboxSelection,
      capsule: OpaqueDeliveryCapsule(channelArtifact().encode()),
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.now().toUtc(),
    );
    await store.write(pending);
    final receipt = TransportDispatchReceipt(
      operationId: 'op-1',
      transport: SecureTransportKind.mailbox,
      accepted: true,
      capsuleDigest: pending.capsuleDigest,
      capsuleLength: pending.capsuleLength,
    );
    final bound = pending.bindTransport(receipt.operationId);
    await store.write(bound);
    await store.write(
      bound.settle(
        SecureCommunicationSendRecordStatus.accepted,
        receipt: receipt,
      ),
    );
    final retry = SecureCommunicationSendRecord(
      logicalOperationId: pending.logicalOperationId,
      attemptId: 'attempt-2',
      selection: channelMailboxSelection,
      capsule: OpaqueDeliveryCapsule(pending.capsule),
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.now().toUtc(),
    );
    await expectLater(
      store.write(retry),
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
  });
}
