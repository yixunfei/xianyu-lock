import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'channel_session_support.dart';
import 'file_send_record_store.dart';
import 'send_record_support.dart';
import 'send_origin_support.dart';

void main() {
  _dispatchTests();
  _failureTests();
  _recoveryTests();
}

void _dispatchTests() {
  test(
    'target sees durable transport binding before any file side effect',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final target = _Target(
        beforeWrite: (id, bytes) async {
          final record = (await store.list()).single;
          expect(record.status, SecureCommunicationSendRecordStatus.pending);
          expect(record.transportOperationId, id);
          expect(record.capsule, bytes);
        },
      );
      await session.send(
        artifact: channelArtifact(),
        selection: channelFileSelection,
        fileTarget: target,
      );
      final accepted = (await store.list()).single;
      expect(accepted.receipt!.operationId, accepted.transportOperationId);
      expect(target.writes, 1);
      final reopened = channelSession(sendRecordStore: store);
      addTearDown(reopened.dispose);
      await expectLater(
        reopened.send(
          artifact: channelArtifact(),
          selection: channelFileSelection,
          fileTarget: target,
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      expect(target.writes, 1);
    },
  );
  test(
    'cancellation while transport binding is pending never reaches the target',
    () async {
      final gate = Completer<void>();
      final reached = Completer<void>();
      final store = _FaultStore(
        InMemorySecureCommunicationSendRecordStore(),
        before: (record) async {
          if (record.status == SecureCommunicationSendRecordStatus.pending &&
              record.transportOperationId != null) {
            reached.complete();
            await gate.future;
          }
        },
      );
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final target = _Target();
      final failure = expectLater(
        session.send(
          artifact: channelArtifact(),
          selection: channelFileSelection,
          fileTarget: target,
        ),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await reached.future.timeout(const Duration(seconds: 2));
      await session.cancel();
      gate.complete();
      await failure;
      expect(target.writes, 0);
      expect((await store.list()).single.canRetry, isTrue);
    },
  );
}

void _failureTests() {
  for (final boundary in [
    'claim',
    'binding',
    'receipt',
    'all-terminal',
    'after-receipt',
  ]) {
    test(
      '$boundary persistence failure cannot produce an unrecorded delivery or resend',
      () async {
        final inner = InMemorySecureCommunicationSendRecordStore();
        final store = _FaultStore(
          inner,
          before: (record) async {
            final pending =
                record.status == SecureCommunicationSendRecordStatus.pending;
            if ((boundary == 'claim' &&
                    pending &&
                    record.transportOperationId == null) ||
                (boundary == 'binding' &&
                    pending &&
                    record.transportOperationId != null) ||
                (boundary == 'receipt' && record.receipt != null) ||
                (boundary == 'all-terminal' && !pending)) {
              throw const FileSystemException('Injected full storage');
            }
          },
          after: (record) async {
            if (boundary == 'after-receipt' && record.receipt != null) {
              throw const FileSystemException('Injected completion loss');
            }
          },
        );
        final session = channelSession(sendRecordStore: store);
        addTearDown(session.dispose);
        final target = _Target();
        final dispatched = !['claim', 'binding'].contains(boundary);
        await expectLater(
          session.send(
            artifact: channelArtifact(),
            selection: channelFileSelection,
            fileTarget: target,
          ),
          dispatched
              ? throwsA(isA<SecureTransportIndeterminateException>())
              : throwsA(isA<FileSystemException>()),
        );
        expect(target.writes, dispatched ? 1 : 0);
        if (dispatched) {
          final retained = (await inner.list()).single;
          expect(retained.canRetry, isFalse);
          expect(retained.transportOperationId, isNotNull);
          final reopened = channelSession(sendRecordStore: inner);
          addTearDown(reopened.dispose);
          await expectLater(
            reopened.send(
              artifact: channelArtifact(),
              selection: channelFileSelection,
              fileTarget: target,
            ),
            throwsA(isA<SecureCommunicationDuplicateSendException>()),
          );
          expect(target.writes, 1);
        }
      },
    );
  }
}

void _recoveryTests() {
  test('reopened failed record retries original noncanonical bytes with a new attempt', () async {
    final directory = await Directory.systemTemp.createTemp('cvt-exact-retry-');
    addTearDown(() => directory.delete(recursive: true));
    final file = '${directory.path}/sends.json';
    final store = FileSecureCommunicationSendRecordStore(file);
    final bytes = Uint8List.fromList(
      utf8.encode(' ${utf8.decode(channelArtifact().encode())}\n'),
    );
    final origin = originFixture(wire: channelArtifact().bytes);
    final original = recordFixture(
      capsule: OpaqueDeliveryCapsule(bytes),
      origin: origin,
    );
    await store.write(original);
    await store.write(
      original.settle(SecureCommunicationSendRecordStatus.failed),
    );
    final session = channelSession(
      sendRecordStore: FileSecureCommunicationSendRecordStore(file),
    );
    addTearDown(session.dispose);
    final target = _Target();
    await session.resumeSend(
      original.logicalOperationId,
      selection: channelFileSelection,
      fileTarget: target,
    );
    expect(target.bytes, bytes);
    final restored = (await FileSecureCommunicationSendRecordStore(
      file,
    ).list()).single;
    expect(restored.logicalOperationId, original.logicalOperationId);
    expect(restored.attemptId, isNot(original.attemptId));
    expect(restored.attemptNumber, 2);
    expect(restored.nativeOrigin!.bytes, origin.bytes);
    expect(restored.status, SecureCommunicationSendRecordStatus.accepted);
    expect(
      restored.receipt!.status,
      SecureTransportReceiptStatus.transportAccepted,
    );
    expect(restored.receipt!.operationId, restored.transportOperationId);
    expect(restored.canRetry, isFalse);
  });
  test(
    'two page sessions sharing storage cannot deliver the same envelope twice',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final first = channelSession(sendRecordStore: store);
      final second = channelSession(sendRecordStore: store);
      addTearDown(first.dispose);
      addTearDown(second.dispose);
      final target = _Target();
      final sending = first.send(
        artifact: channelArtifact(),
        selection: channelFileSelection,
        fileTarget: target,
      );
      await expectLater(
        second.send(
          artifact: channelArtifact(),
          selection: channelFileSelection,
          fileTarget: target,
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      await sending;
      expect(target.writes, 1);
    },
  );
}

final class _Target implements SecureFileDeliveryTarget {
  _Target({this.beforeWrite});
  final Future<void> Function(String, Uint8List)? beforeWrite;
  int writes = 0;
  Uint8List? bytes;
  @override
  Future<void> writeExact(
    Uint8List value,
    String id, {
    required void Function(int) onProgress,
  }) async {
    await beforeWrite?.call(id, value);
    writes++;
    bytes = Uint8List.fromList(value);
    onProgress(value.length);
  }

  @override
  Future<void> cancelWrite(String id) async {}
}

final class _FaultStore implements SecureCommunicationSendRecordStore {
  _FaultStore(this.inner, {this.before, this.after});
  final SecureCommunicationSendRecordStore inner;
  final Future<void> Function(SecureCommunicationSendRecord)? before;
  final Future<void> Function(SecureCommunicationSendRecord)? after;
  @override
  Future<List<SecureCommunicationSendRecord>> list() => inner.list();
  @override
  Future<SecureCommunicationSendRecord?> read(String id) => inner.read(id);
  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    await before?.call(record);
    await inner.write(record);
    await after?.call(record);
  }
}
