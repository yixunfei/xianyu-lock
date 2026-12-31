import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/send_catalog_port.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_native_send_record_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_store_queue.dart';

import 'channel_session_support.dart';
import 'send_record_support.dart';

void main() {
  _snapshotTests();
  _storeTests();
  _publicationTests();
  _channelTests();
  _queueTests();
}

void _snapshotTests() {
  test('snapshot owns immutable bytes and rejects inconsistent bounds', () {
    final source = Uint8List.fromList([1]);
    final snapshot = SecureCommunicationStoredCatalog(
      generation: 1,
      bytes: source,
    );
    source[0] = 2;
    expect(snapshot.bytes, [1]);
    expect(() => snapshot.bytes[0] = 3, throwsUnsupportedError);
    for (final pair in [
      (0, [1]),
      (1, <int>[]),
      (-1, [1]),
    ]) {
      expect(
        () => SecureCommunicationStoredCatalog(
          generation: pair.$1,
          bytes: Uint8List.fromList(pair.$2),
        ),
        throwsFormatException,
      );
    }
  });
}

void _storeTests() {
  _archiveTests();
  test(
    'native store reopens terminal receipt and original ciphertext',
    () async {
      final catalog = _Catalog();
      final store = _store(catalog);
      expect(await store.list(), isEmpty);
      final original = recordFixture();
      await store.write(original);
      final bound = original.bindTransport('transport-1');
      await store.write(bound);
      await store.write(
        bound.settle(
          SecureCommunicationSendRecordStatus.accepted,
          receipt: recordReceipt(bound),
        ),
      );
      final restored = (await _store(catalog).list()).single;
      expect(restored.capsule, original.capsule);
      expect(restored.receipt!.operationId, 'transport-1');
      expect(restored.canRetry, isFalse);
      expect(catalog.expected, [0, 3, 6]);
      await expectLater(
        store.write(
          recordFixture(logicalId: 'duplicate', attemptId: 'another'),
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      expect(catalog.writes, 3);
    },
  );
  test('support directory resolves the product catalog location', () async {
    final catalog = _Catalog();
    final root = Directory.systemTemp;
    await NativeSecureCommunicationSendRecordStore.inSupportDirectory(
      () async => root,
      catalog: catalog,
    ).list();
    expect(
      catalog.directory,
      path.join(root.absolute.path, 'secure-communication', 'send-records'),
    );
  });
  test(
    'unavailable and corrupt catalogs cannot be replaced by a fresh write',
    () async {
      final catalog = _Catalog()..readError = StateError('unavailable');
      final store = _store(catalog);
      await expectLater(store.write(recordFixture()), throwsStateError);
      expect(catalog.writes, 0);
      catalog.readError = null;
      catalog.snapshot = SecureCommunicationStoredCatalog(
        generation: 1,
        bytes: utf8.encode('{"invalid":true}'),
      );
      await expectLater(store.write(recordFixture()), throwsFormatException);
      expect(catalog.writes, 0);
    },
  );
}

void _publicationTests() {
  test(
    'stale CAS never retries a replacement against a newer generation',
    () async {
      final catalog = _Catalog();
      catalog.beforeWrite = () async {
        catalog.snapshot = SecureCommunicationStoredCatalog(
          generation: 4,
          bytes: utf8.encode(
            SecureCommunicationSendCatalog.encode([
              recordFixture(logicalId: 'winner', attemptId: 'winner-attempt'),
            ]),
          ),
        );
      };
      await expectLater(
        _store(catalog).write(recordFixture()),
        throwsStateError,
      );
      expect(catalog.writes, 1);
      expect(
        (await _store(catalog).list()).single.logicalOperationId,
        'winner',
      );
    },
  );
  test(
    'indeterminate publication retains the native pending barrier',
    () async {
      final catalog = _Catalog()
        ..afterWrite = () => throw StateError('reply lost');
      await expectLater(
        _store(catalog).write(recordFixture()),
        throwsStateError,
      );
      catalog.afterWrite = null;
      expect((await _store(catalog).list()).single.canRetry, isFalse);
      await expectLater(
        _store(catalog)
            .write(recordFixture(logicalId: 'new', attemptId: 'new-attempt')),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      expect(catalog.writes, 1);
    },
  );
  test(
    'invalid successful generation is rejected as uncertain publication',
    () async {
      final catalog = _Catalog()..returnedGeneration = 0;
      await expectLater(
        _store(catalog).write(recordFixture()),
        throwsStateError,
      );
      expect((await _store(catalog).list()).single.canRetry, isFalse);
    },
  );
  test(
    'two store instances serialize read-modify-CAS without losing records',
    () async {
      final catalog = _Catalog();
      await Future.wait([
        _store(catalog).write(recordFixture()),
        _store(catalog).write(
          recordFixture(
            logicalId: 'second',
            attemptId: 'second-attempt',
            slot: 13,
          ),
        ),
      ]);
      expect(await _store(catalog).list(), hasLength(2));
      expect(catalog.expected, [0, 3]);
    },
  );
}

void _channelTests() {
  for (final boundary in ['claim', 'binding', 'terminal']) {
    test(
      'native $boundary failure preserves dispatch and recovery barriers',
      () async {
        final catalog = _Catalog();
        catalog.beforeWrite = () async {
          if ((boundary == 'claim' && catalog.writes == 1) ||
              (boundary == 'binding' && catalog.writes == 2) ||
              (boundary == 'terminal' && catalog.writes >= 3)) {
            throw StateError('native storage failure');
          }
        };
        final session = channelSession(sendRecordStore: _store(catalog));
        addTearDown(session.dispose);
        final target = _Target();
        await expectLater(
          session.send(
            artifact: channelArtifact(),
            selection: channelFileSelection,
            fileTarget: target,
          ),
          boundary == 'terminal'
              ? throwsA(isA<SecureTransportIndeterminateException>())
              : throwsStateError,
        );
        expect(target.writes, boundary == 'terminal' ? 1 : 0);
        if (boundary == 'terminal') {
          final retained = (await _store(catalog).list()).single;
          expect(retained.canRetry, isFalse);
          expect(retained.transportOperationId, isNotNull);
        }
      },
    );
  }
  test(
    'explicit recovery reuses exact stored bytes through native catalog',
    () async {
      final catalog = _Catalog();
      final bytes = utf8.encode(
        ' ${utf8.decode(channelArtifact().encode())}\n',
      );
      final original = recordFixture(capsule: OpaqueDeliveryCapsule(bytes));
      final store = _store(catalog);
      await store.write(original);
      await store.write(
        original.settle(SecureCommunicationSendRecordStatus.failed),
      );
      final session = channelSession(sendRecordStore: _store(catalog));
      addTearDown(session.dispose);
      final target = _Target();
      await session.resumeSend(
        original.logicalOperationId,
        selection: channelFileSelection,
        fileTarget: target,
      );
      expect(target.bytes, bytes);
      final restored = (await store.list()).single;
      expect(restored.attemptNumber, 2);
      expect(restored.status, SecureCommunicationSendRecordStatus.accepted);
    },
  );
}

void _queueTests() {
  testWidgets(
    'caller timeout retains queue ownership until native IO settles',
    (tester) async {
      final gate = Completer<void>();
      final events = <String>[];
      final first = SecureCommunicationSendStoreQueue.run(
        'late-native-io',
        () async {
          events.add('first');
          await gate.future;
          events.add('settled');
        },
      );
      final timedOut = expectLater(first, throwsA(isA<TimeoutException>()));
      await tester.pump();
      await tester.pump(const Duration(seconds: 5));
      await timedOut;
      final second = SecureCommunicationSendStoreQueue.run(
        'late-native-io',
        () async {
          events.add('second');
        },
      );
      await tester.pump();
      expect(events, ['first']);
      gate.complete();
      await tester.pump();
      await second;
      expect(events, ['first', 'settled', 'second']);
    },
  );
}

NativeSecureCommunicationSendRecordStore _store(_Catalog catalog) =>
    NativeSecureCommunicationSendRecordStore(
      '${Directory.systemTemp.path}/cvt-native-catalog-test',
      catalog: catalog,
    );

final class _Catalog implements SecureCommunicationSendCatalogPort {
  SecureCommunicationStoredCatalog snapshot = SecureCommunicationStoredCatalog(
    generation: 0,
    bytes: Uint8List(0),
  );
  Object? readError;
  Future<void> Function()? beforeWrite;
  void Function()? afterWrite;
  int? returnedGeneration;
  String? directory;
  int writes = 0;
  final expected = <int>[];

  @override
  Future<SecureCommunicationStoredCatalog> read(String directory) async {
    this.directory = directory;
    if (readError != null) throw readError!;
    return snapshot;
  }

  @override
  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  }) async {
    writes++;
    expected.add(expectedGeneration);
    await beforeWrite?.call();
    if (snapshot.generation != expectedGeneration) throw StateError('conflict');
    snapshot = SecureCommunicationStoredCatalog(
      generation: expectedGeneration + 3,
      bytes: bytes,
    );
    afterWrite?.call();
    return returnedGeneration ?? snapshot.generation;
  }
}

final class _Target implements SecureFileDeliveryTarget {
  int writes = 0;
  Uint8List? bytes;
  @override
  Future<void> writeExact(
    Uint8List bytes,
    String id, {
    required void Function(int) onProgress,
  }) async {
    writes++;
    this.bytes = Uint8List.fromList(bytes);
    onProgress(bytes.length);
  }

  @override
  Future<void> cancelWrite(String id) async {}
}

void _archiveTests() {
  test('byte pressure archives only accepted sends before 64 records', () {
    final large = Uint8List(512 * 1024);
    final records = List.generate(18, (i) {
      final pending = recordFixture(
        logicalId: 'large-$i',
        attemptId: 'a-$i',
        slot: i,
        payload: large,
      );
      if (i != 1) return pending;
      final bound = pending.bindTransport('accepted');
      return bound.settle(
        SecureCommunicationSendRecordStatus.accepted,
        receipt: recordReceipt(bound),
      );
    });
    final encoded = SecureCommunicationSendCatalog.encode(records);
    expect(
      utf8.encode(encoded).length,
      lessThanOrEqualTo(SecureCommunicationSendCatalog.maxBytes),
    );
    final restored = SecureCommunicationSendCatalog.decode(encoded);
    expect(restored, hasLength(17));
    expect(
      restored.every(
        (r) => r.status == SecureCommunicationSendRecordStatus.pending,
      ),
      isTrue,
    );
    expect(SendRecordSnapshot.historyOf(restored).single.id, 'large-1');
    expect(
      () => SecureCommunicationSendCatalog.encode([
        ...restored,
        recordFixture(slot: 999, payload: large),
      ]),
      throwsStateError,
    );
  });

  test(
    '65th send survives reopening with pending and archived identities intact',
    () async {
      final catalog = _Catalog();
      final store = _store(catalog);
      await store.write(recordFixture(slot: 1000));
      for (var i = 0; i < 65; i++) {
        final pending = recordFixture(
          logicalId: 'id-$i',
          attemptId: 'a-$i',
          slot: i,
        );
        final bound = pending.bindTransport('t-$i');
        await store.write(pending);
        await store.write(bound);
        await store.write(
          bound.settle(
            SecureCommunicationSendRecordStatus.accepted,
            receipt: recordReceipt(bound),
          ),
        );
      }
      final reopened = _store(catalog);
      expect(
        (await reopened.read('logical-1'))?.status,
        SecureCommunicationSendRecordStatus.pending,
      );
      expect((await reopened.read('id-64'))?.receipt?.operationId, 't-64');
      expect((await reopened.list()).length, 64);
      await expectLater(
        reopened.write(
          recordFixture(logicalId: 'fresh', attemptId: 'other', slot: 0),
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      await reopened.write(
        recordFixture(logicalId: 'fresh', attemptId: 'other', slot: 2000),
      );
    },
  );
}
