import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_channel_status.dart';

import 'authorized_relay_support.dart';
import 'channel_session_support.dart';
import 'file_send_record_store.dart';
import 'send_record_support.dart';
import 'send_origin_support.dart';

void main() {
  _lengthTests();
  _relayExpiryTest();
  _dispatchTests();
  _claimAcknowledgementTests();
  _unsafeClaimTests();
  _failureTests();
  _recoveryTests();
}

void _lengthTests() {
  for (final kind in [
    SecureTransportKind.mailbox,
    SecureTransportKind.relay,
    SecureTransportKind.automatic,
  ]) {
    test('$kind rejects bad lengths before claiming a send record', () async {
      var writes = 0;
      var injectFailure = true;
      final store = _FaultStore(
        InMemorySecureCommunicationSendRecordStore(),
        before: (_) async {
          if (++writes == 2 && injectFailure) {
            throw const FileSystemException('Injected settlement failure');
          }
        },
      );
      final client = ChannelMailboxClient();
      final session = channelSession(client: client, sendRecordStore: store);
      addTearDown(session.dispose);
      final artifact = channelArtifact();
      final length = artifact.encode().length;
      final selection = SecureTransportSelection(
        kind: kind,
        explicitUserChoice: kind != SecureTransportKind.automatic,
      );
      final viaRelay = kind != SecureTransportKind.mailbox;
      final expectedKind = viaRelay
          ? SecureTransportKind.relay
          : SecureTransportKind.mailbox;
      final fixtures = <RelayClientFixture>[];
      Future<void> configure(int bytes) async {
        if (!viaRelay) {
          await session.configureMailbox(channelSettings(objectBytes: bytes));
          return;
        }
        final fixture = RelayClientFixture(objectBytes: bytes);
        addTearDown(fixture.client.close);
        fixtures.add(fixture);
        await session.bindAdmittedTransports(
          directAdapter: null,
          relayAdapter: await fixture.connect(),
        );
      }

      for (final delta in [-1, 1]) {
        await configure(length + delta);
        await expectLater(
          session.send(artifact: artifact, selection: selection),
          throwsA(
            isA<SecureTransportLengthMismatch>()
                .having((e) => e.kind, 'actual route', expectedKind)
                .having(
                  (e) => communicationChannelError(e, i18n: AppI18n('zh')),
                  'localized message',
                  viaRelay ? '密文长度不符，请核对中继的对象长度' : '密文长度不符，请核对密文邮箱的对象长度',
                ),
          ),
        );
        expect(writes, 0);
        expect(await store.list(), isEmpty);
        expect(session.requiresReopen, isFalse);
        expect(client.puts, 0);
        for (final fixture in fixtures) {
          expect(fixture.requests.map((r) => r.method), ['HEAD']);
        }
      }
      injectFailure = false;
      await configure(length);
      expect(
        (await session.send(artifact: artifact, selection: selection)).accepted,
        isTrue,
      );
      expect(
        (await store.list()).single.status,
        SecureCommunicationSendRecordStatus.accepted,
      );
      expect(
        viaRelay ? fixtures.last.stored : client.stored,
        artifact.encode(),
      );
    });
  }
  test('a remote mailbox response error keeps the request diagnostic', () {
    final text = communicationChannelError(
      const SecureMailboxException(SecureMailboxFailureCode.invalidResponse),
      i18n: AppI18n('zh'),
    );
    expect(text, contains('证书'));
  });
}

void _relayExpiryTest() {
  test(
    'relay authorization is rechecked after the pending record is written',
    () async {
      final artifact = channelArtifact();
      final fixture = RelayClientFixture(objectBytes: artifact.encode().length);
      addTearDown(fixture.client.close);
      final store = _FaultStore(
        InMemorySecureCommunicationSendRecordStore(),
        after: (_) async => fixture.current = false,
      );
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      await session.bindAdmittedTransports(
        directAdapter: null,
        relayAdapter: await fixture.connect(),
      );
      await expectLater(
        session.send(
          artifact: artifact,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsA(CommunicationOperationIssue.transportUnavailable),
      );
      expect(fixture.requests.map((r) => r.method), ['HEAD']);
      final record = (await store.list()).single;
      expect(record.transportOperationId, isNull);
      expect(record.canRetry, isTrue);
    },
  );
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

void _claimAcknowledgementTests() {
  for (final onDisk in [false, true]) {
    for (final retry in [false, true]) {
      test(
        'lost claim acknowledgement is retryable (disk=$onDisk, retry=$retry)',
        () async {
          final directory = await Directory.systemTemp.createTemp('cvt-claim-');
          addTearDown(() => directory.delete(recursive: true));
          final file = '${directory.path}/sends.json';
          final memory = InMemorySecureCommunicationSendRecordStore();
          SecureCommunicationSendRecordStore open() =>
              onDisk ? FileSecureCommunicationSendRecordStore(file) : memory;
          final initial = recordFixture();
          if (retry) {
            await open().write(initial);
            await open().write(
              initial.settle(SecureCommunicationSendRecordStatus.failed),
            );
          }
          var lost = false;
          final faulty = _FaultStore(
            open(),
            after: (record) async {
              if (!lost &&
                  record.status ==
                      SecureCommunicationSendRecordStatus.pending &&
                  record.transportOperationId == null) {
                lost = true;
                throw const FileSystemException('Lost claim acknowledgement');
              }
            },
          );
          final client = ChannelMailboxClient();
          final session = channelSession(
            client: client,
            sendRecordStore: faulty,
          );
          addTearDown(session.dispose);
          await session.configureMailbox(channelSettings());
          await expectLater(
            retry
                ? session.resumeSend(
                    initial.logicalOperationId,
                    selection: channelMailboxSelection,
                  )
                : session.send(
                    artifact: channelArtifact(),
                    selection: channelMailboxSelection,
                  ),
            throwsA(isA<FileSystemException>()),
          );
          expect(lost, isTrue);
          expect(client.puts, 0);
          expect(session.requiresReopen, isFalse);
          final failed = (await open().list()).single;
          expect(failed.transportOperationId, isNull);
          expect(failed.canRetry, isTrue);
          expect(failed.attemptNumber, retry ? 2 : 1);
          expect(
            failed.attempts.every(
              (a) => a.status == SecureCommunicationSendRecordStatus.failed,
            ),
            isTrue,
          );

          final reopened = channelSession(
            client: client,
            sendRecordStore: open(),
          );
          addTearDown(reopened.dispose);
          await reopened.configureMailbox(channelSettings());
          await expectLater(
            reopened.send(
              artifact: channelArtifact(),
              selection: channelMailboxSelection,
            ),
            throwsA(isA<SecureCommunicationDuplicateSendException>()),
          );
          expect(client.puts, 0);
          await reopened.resumeSend(
            failed.logicalOperationId,
            expectedAttemptId: failed.attemptId,
            selection: channelMailboxSelection,
          );
          expect(client.puts, 1);
          expect(client.stored, orderedEquals(failed.capsule));
          final accepted = (await open().list()).single;
          expect(accepted.attemptNumber, failed.attemptNumber + 1);
          expect(accepted.status, SecureCommunicationSendRecordStatus.accepted);
        },
      );
    }
  }
}

void _unsafeClaimTests() {
  for (final fault in ['bound', 'other-attempt', 'unreadable']) {
    test('lost claim acknowledgement fails closed on $fault', () async {
      final inner = InMemorySecureCommunicationSendRecordStore();
      final store = _FaultStore(
        inner,
        after: (record) async {
          if (fault == 'bound') {
            await inner.write(record.bindTransport('transport-other'));
          } else if (fault == 'other-attempt') {
            final failed = record.settle(
              SecureCommunicationSendRecordStatus.failed,
            );
            await inner.write(failed);
            await inner.write(
              failed.beginRetry(
                attemptId: 'other-attempt',
                selection: record.selection,
                updatedAt: DateTime.now().toUtc(),
              ),
            );
          }
          throw const FileSystemException('Lost claim acknowledgement');
        },
        failRead: fault == 'unreadable',
      );
      final client = ChannelMailboxClient();
      final session = channelSession(client: client, sendRecordStore: store);
      addTearDown(session.dispose);
      await session.configureMailbox(channelSettings());
      await expectLater(
        session.send(
          artifact: channelArtifact(),
          selection: channelMailboxSelection,
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect(client.puts, 0);
      expect(session.requiresReopen, isTrue);
      final retained = (await inner.list()).single;
      expect(retained.status, SecureCommunicationSendRecordStatus.pending);
      expect(retained.canRetry, isFalse);
    });
  }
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
  _FaultStore(this.inner, {this.before, this.after, this.failRead = false});
  final bool failRead;
  final SecureCommunicationSendRecordStore inner;
  final Future<void> Function(SecureCommunicationSendRecord)? before;
  final Future<void> Function(SecureCommunicationSendRecord)? after;
  @override
  Future<List<SecureCommunicationSendRecord>> list() => inner.list();
  @override
  Future<SecureCommunicationSendRecord?> read(String id) async {
    if (failRead) throw const FileSystemException('Read unavailable');
    return inner.read(id);
  }

  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    await before?.call(record);
    await inner.write(record);
    await after?.call(record);
  }
}
