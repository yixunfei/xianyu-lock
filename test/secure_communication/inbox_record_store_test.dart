import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/send_catalog_port.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_native_inbox_store.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  _recordCases();
  _storeCases();
  _failureCases();
}

void _recordCases() {
  test('canonical identity retains immutable original JSON bytes', () {
    final encoded = utf8.encode(
      '  ${utf8.decode(channelArtifact().encode())} \n',
    );
    final record = SecureCommunicationInboxRecord.pending(encoded);
    expect(
      record.id,
      SecureCommunicationInboxRecord.pending(channelArtifact().encode()).id,
    );
    encoded[0] = 1;
    expect(record.capsule!.first, 32);
    expect(() => record.capsule![0] = 1, throwsUnsupportedError);
    expect(
      () => record.settle(SecureCommunicationInboxStatus.completed),
      throwsStateError,
    );
    final processing = record.settle(
      SecureCommunicationInboxStatus.processing,
      command: inboxCommand(channelArtifact()),
    );
    expect(
      () => processing.settle(SecureCommunicationInboxStatus.pending),
      throwsStateError,
    );
    final terminal = processing.settle(
      SecureCommunicationInboxStatus.completed,
    );
    expect(terminal.capsule, isNull);
    expect(
      () => terminal.settle(SecureCommunicationInboxStatus.pending),
      throwsStateError,
    );
  });
  test(
    'snapshots, malformed JSON and altered fingerprints fail before storage',
    () {
      expect(
        () => SecureCommunicationInboxRecord.pending(
          channelArtifact(kind: 'snapshot').encode(),
        ),
        throwsFormatException,
      );
      expect(
        () =>
            SecureCommunicationInboxRecord.pending(Uint8List.fromList([1, 2])),
        throwsFormatException,
      );
      final record = SecureCommunicationInboxRecord.pending(
        channelArtifact().encode(),
      );
      expect(
        () => SecureCommunicationInboxRecord(
          id: base64Url.encode(List.filled(32, 0)),
          status: record.status,
          slot: record.slot,
          capsule: record.capsule,
        ),
        throwsFormatException,
      );
      final fields = record.toJson()..['extra'] = true;
      expect(
        () => SecureCommunicationInboxRecord.fromJson(fields),
        throwsFormatException,
      );
    },
  );
}

void _storeCases() {
  test(
    'reopened store preserves pending then processing and terminal tombstone',
    () async {
      final catalog = InboxCatalogFixture();
      final record = SecureCommunicationInboxRecord.pending(
        channelArtifact().encode(),
      );
      await inboxStore(catalog).write(record);
      expect((await inboxStore(catalog).list()).single.capsule, record.capsule);
      final processing = record.settle(
        SecureCommunicationInboxStatus.processing,
        command: inboxCommand(channelArtifact()),
      );
      await inboxStore(catalog).write(processing);
      expect((await inboxStore(catalog).list()).single.canContinue, isFalse);
      await inboxStore(catalog)
          .write(processing.settle(SecureCommunicationInboxStatus.completed));
      final terminal = (await inboxStore(catalog).list()).single;
      expect(terminal.capsule, isNull);
      expect(terminal.id, record.id);
      await expectLater(inboxStore(catalog).write(record), throwsStateError);
      expect(catalog.writes, 3);
    },
  );
  test('discard removes active ciphertext and equivalent remote object cannot restart', () async {
    final store = inboxStore();
    final record = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await store.write(record);
    await store.write(record.settle(SecureCommunicationInboxStatus.discarded));
    final equivalent = SecureCommunicationInboxRecord.pending(
      utf8.encode(' ${utf8.decode(record.capsule!)}'),
    );
    await expectLater(store.write(equivalent), throwsStateError);
    expect((await store.list()).single.capsule, isNull);
  });
  test('support directory uses isolated inbox path', () async {
    final catalog = InboxCatalogFixture();
    await NativeSecureCommunicationInboxStore.inSupportDirectory(
      () async => Directory.systemTemp,
      catalog: catalog,
    ).list();
    expect(
      catalog.directory,
      endsWith('secure-communication${Platform.pathSeparator}inbox-records'),
    );
  });
  test('simultaneous consumers cannot both publish processing', () async {
    final catalog = InboxCatalogFixture();
    final location = '${Directory.systemTemp.path}/cvt-inbox-concurrent';
    final first = inboxStore(catalog, location);
    final second = inboxStore(catalog, location);
    final record = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await first.write(record);
    final processing = record.settle(
      SecureCommunicationInboxStatus.processing,
      command: inboxCommand(channelArtifact()),
    );
    final a = first.write(processing);
    final b = expectLater(second.write(processing), throwsStateError);
    await a;
    await b;
    expect(catalog.writes, 2);
  });
}

void _failureCases() {
  test(
    'corrupt or unavailable reads never initialize replacement catalog',
    () async {
      final catalog = InboxCatalogFixture()
        ..readError = StateError('unavailable');
      final record = SecureCommunicationInboxRecord.pending(
        channelArtifact().encode(),
      );
      await expectLater(inboxStore(catalog).write(record), throwsStateError);
      catalog.readError = null;
      catalog.snapshot = SecureCommunicationStoredCatalog(
        generation: 3,
        bytes: utf8.encode('{"version":1,"records":[{}]}'),
      );
      await expectLater(
        inboxStore(catalog).write(record),
        throwsFormatException,
      );
      expect(catalog.writes, 0);
    },
  );
  test('CAS conflict preserves competing publication without retry', () async {
    final catalog = InboxCatalogFixture();
    catalog.beforeWrite = (_) async {
      catalog.snapshot = SecureCommunicationStoredCatalog(
        generation: 6,
        bytes: utf8.encode('{"version":1,"records":[]}'),
      );
    };
    await expectLater(
      inboxStore(catalog).write(
        SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
      ),
      throwsStateError,
    );
    expect(catalog.writes, 1);
    expect(catalog.snapshot.generation, 6);
  });
  test(
    'lost publication result remains recoverable from native snapshot',
    () async {
      final catalog = InboxCatalogFixture()
        ..afterWrite = (_) => throw StateError('reply lost');
      final record = SecureCommunicationInboxRecord.pending(
        channelArtifact().encode(),
      );
      await expectLater(inboxStore(catalog).write(record), throwsStateError);
      expect((await inboxStore(catalog).list()).single.capsule, record.capsule);
    },
  );
  test('timed out write retains queue until actual I/O settles', () async {
    final catalog = InboxCatalogFixture();
    final gate = Completer<void>();
    catalog.beforeWrite = (_) => gate.future;
    final store = inboxStore(catalog);
    final record = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await expectLater(store.write(record), throwsA(isA<TimeoutException>()));
    var readFinished = false;
    final read = store.list().then((value) {
      readFinished = true;
      return value;
    });
    await Future<void>.delayed(Duration.zero);
    expect(readFinished, isFalse);
    gate.complete();
    expect((await read).single.capsule, record.capsule);
  }, timeout: const Timeout(Duration(seconds: 10)));
}
