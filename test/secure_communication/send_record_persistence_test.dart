import 'file_send_record_store.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';

import 'send_record_support.dart';

void main() {
  late Directory directory;
  late File catalog;
  late FileSecureCommunicationSendRecordStore store;
  setUp(() async {
    directory = await Directory.systemTemp.createTemp('cvt-record-recovery-');
    catalog = File('${directory.path}/sends.json');
    store = FileSecureCommunicationSendRecordStore(catalog.path);
  });
  tearDown(() => directory.delete(recursive: true));
  _corruptionTests(() => catalog, () => store);
  _capacityTests(() => catalog, () => store);
  _byteCapacityTest(() => catalog, () => store);
  _processTests(() => catalog, () => store);
}

void _corruptionTests(
  File Function() file,
  FileSecureCommunicationSendRecordStore Function() store,
) {
  for (final field in [
    'logicalOperationId',
    'attemptId',
    'status',
    'selection',
  ]) {
    test('catalog detects changed $field without resetting records', () async {
      await store().write(recordFixture());
      final json = jsonDecode(await file().readAsString()) as Map;
      (json['records'] as List).single[field] = switch (field) {
        'status' => 'failed',
        'selection' => 'lan',
        _ => 'replaced-id',
      };
      final damaged = jsonEncode(json);
      await file().writeAsString(damaged, flush: true);
      await expectLater(store().list(), throwsFormatException);
      await expectLater(
        store().write(recordFixture(slot: 13)),
        throwsFormatException,
      );
      expect(await file().readAsString(), damaged);
    });
  }
  test(
    'old catalog version fails closed without migration or deletion',
    () async {
      const old = '{"version":1,"records":[]}';
      await file().writeAsString(old, flush: true);
      await expectLater(store().list(), throwsFormatException);
      expect(await file().readAsString(), old);
    },
  );
  test(
    'same-process concurrent writers cannot claim equivalent ciphertext twice',
    () async {
      final first = store().write(recordFixture());
      final second = FileSecureCommunicationSendRecordStore(file().path)
          .write(recordFixture(logicalId: 'logical-2', attemptId: 'attempt-2'));
      await Future.wait([
        first,
        expectLater(
          second,
          throwsA(isA<SecureCommunicationDuplicateSendException>()),
        ),
      ]);
      expect(await store().list(), hasLength(1));
    },
  );
}

void _capacityTests(
  File Function() file,
  FileSecureCommunicationSendRecordStore Function() store,
) {
  test(
    'record capacity never evicts pending barriers and allows settlement',
    () async {
      for (
        var index = 0;
        index < FileSecureCommunicationSendRecordStore.maxRecords;
        index++
      ) {
        await store().write(
          recordFixture(
            logicalId: 'logical-$index',
            attemptId: 'attempt-$index',
            slot: index,
          ),
        );
      }
      final before = await file().readAsBytes();
      await expectLater(
        store().write(
          recordFixture(
            logicalId: 'overflow',
            attemptId: 'overflow',
            slot: 999,
          ),
        ),
        throwsStateError,
      );
      expect(await file().readAsBytes(), before);
      final pending = (await store().list()).first;
      await store().write(
        pending.settle(SecureCommunicationSendRecordStatus.failed),
      );
      expect(
        (await store().read(pending.logicalOperationId))!.canRetry,
        isTrue,
      );
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
  test('oversized on-disk catalog is rejected before decoding', () async {
    final handle = await file().open(mode: FileMode.write);
    try {
      await handle.truncate(
        FileSecureCommunicationSendRecordStore.maxCatalogBytes + 1,
      );
    } finally {
      await handle.close();
    }
    await expectLater(store().list(), throwsFormatException);
  });
}

void _byteCapacityTest(
  File Function() file,
  FileSecureCommunicationSendRecordStore Function() store,
) {
  test(
    'byte capacity rejects another large envelope and retains receipt space',
    () async {
      final payload = Uint8List(524416);
      var admitted = 0;
      for (
        var index = 0;
        index < FileSecureCommunicationSendRecordStore.maxRecords;
        index++
      ) {
        try {
          await store().write(
            recordFixture(
              logicalId: 'large-$index',
              attemptId: 'large-attempt-$index',
              slot: index,
              payload: payload,
            ),
          );
          admitted++;
        } on StateError {
          break;
        }
      }
      expect(admitted, greaterThan(0));
      expect(
        admitted,
        lessThan(FileSecureCommunicationSendRecordStore.maxRecords),
      );
      final records = await store().list();
      expect(records, hasLength(admitted));
      final bound = records.first.bindTransport('large-transport');
      await store().write(bound);
      await store().write(
        bound.settle(
          SecureCommunicationSendRecordStatus.accepted,
          receipt: recordReceipt(bound),
        ),
      );
      expect(
        (await store().read(bound.logicalOperationId))!.receipt,
        isNotNull,
      );
      expect(
        await file().length(),
        lessThanOrEqualTo(
          FileSecureCommunicationSendRecordStore.maxCatalogBytes,
        ),
      );
    },
    timeout: const Timeout(Duration(seconds: 60)),
  );
}

void _processTests(
  File Function() file,
  FileSecureCommunicationSendRecordStore Function() store,
) {
  test(
    'external process lock rejects a writer within the storage budget',
    () async {
      final child = await _Worker.start(['lock', file().path]);
      try {
        expect(await child.line(), 'locked');
        await expectLater(
          store().write(recordFixture()).timeout(const Duration(seconds: 6)),
          throwsA(isA<FileSystemException>()),
        );
        expect(await file().exists(), isFalse);
      } finally {
        await child.stop();
      }
      await store().write(recordFixture());
    },
    timeout: const Timeout(Duration(seconds: 20)),
  );
  test(
    'two real processes competing for equivalent ciphertext produce one claim',
    () async {
      final first = await _Worker.start([
        'claim',
        file().path,
        'logical-1',
        'attempt-1',
      ]);
      final second = await _Worker.start([
        'claim',
        file().path,
        'logical-2',
        'attempt-2',
      ]);
      try {
        expect(await first.line(), 'ready');
        expect(await second.line(), 'ready');
        first.process.stdin.writeln('go');
        second.process.stdin.writeln('go');
        expect(
          await Future.wait([first.line(), second.line()]),
          unorderedEquals(['claimed', 'rejected']),
        );
        expect(await store().list(), hasLength(1));
      } finally {
        await first.stop();
        await second.stop();
      }
    },
    timeout: const Timeout(Duration(seconds: 20)),
  );
  test(
    'killed writer leaves a pending barrier after reopening the catalog',
    () async {
      final child = await _Worker.start([
        'claim',
        file().path,
        'logical-1',
        'attempt-1',
      ]);
      try {
        expect(await child.line(), 'ready');
        child.process.stdin.writeln('go');
        expect(await child.line(), 'claimed');
      } finally {
        await child.stop();
      }
      final reopened = FileSecureCommunicationSendRecordStore(file().path);
      final record = (await reopened.list()).single;
      expect(record.status, SecureCommunicationSendRecordStatus.pending);
      expect(record.canRetry, isFalse);
      await expectLater(
        reopened.write(
          recordFixture(logicalId: 'another', attemptId: 'another'),
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
    },
    timeout: const Timeout(Duration(seconds: 20)),
  );
}

final class _Worker {
  _Worker(this.process)
    : output = StreamIterator(
        process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      ) {
    errors = process.stderr.drain<void>();
  }
  final Process process;
  final StreamIterator<String> output;
  late final Future<void> errors;

  static Future<_Worker> start(List<String> arguments) async => _Worker(
    await Process.start(_dartExecutable(), [
      '--disable-dart-dev',
      '--packages=.dart_tool/package_config.json',
      'test/secure_communication/send_record_process_worker.dart',
      ...arguments,
    ], workingDirectory: Directory.current.path),
  );

  Future<String> line() async {
    if (!await output.moveNext().timeout(const Duration(seconds: 8))) {
      throw StateError('Record worker exited before its checkpoint.');
    }
    return output.current;
  }

  Future<void> stop() async {
    process.kill(ProcessSignal.sigkill);
    await process.exitCode.timeout(const Duration(seconds: 5));
    await output.cancel();
    await errors;
  }
}

String _dartExecutable() {
  var directory = File(Platform.resolvedExecutable).parent;
  while (true) {
    final candidate = File(
      '${directory.path}/dart-sdk/bin/${Platform.isWindows ? 'dart.exe' : 'dart'}',
    );
    if (candidate.existsSync()) return candidate.path;
    final parent = directory.parent;
    if (parent.path == directory.path) {
      throw StateError('Dart SDK runtime not found.');
    }
    directory = parent;
  }
}
