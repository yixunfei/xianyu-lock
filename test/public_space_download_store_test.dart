import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/connectors/filebin_public_space_connector.dart';

import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_file_names.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/saved_outputs_store.dart';

import 'package:crypto/crypto.dart';

import 'package:cipher_vault_toolbox/src/features/public_space/application/public_space_download_ports.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/domain/public_space_download_models.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/domain/public_space_models.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_download_store_io.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

late Directory sandbox;
late Directory temporaryRoot;
late Directory documentsRoot;
late ToolboxPublicSpaceDownloadStore store;

void main() {
  setUp(() async {
    sandbox = await Directory.systemTemp.createTemp('public_space_store_test_');
    temporaryRoot = await Directory(path.join(sandbox.path, 'temporary'))
        .create();
    documentsRoot = await Directory(path.join(sandbox.path, 'documents'))
        .create();
    store = ToolboxPublicSpaceDownloadStore(
      temporaryDirectoryProvider: () async => temporaryRoot,
      documentsDirectoryProvider: () async => documentsRoot,
    );
  });

  tearDown(() async {
    if (await sandbox.exists()) {
      await sandbox.delete(recursive: true);
    }
  });

  test(
    'desktop export uses short sibling names and protects concurrent occupants',
    () async {
      final lease = await store.createTempLease('payload.bin');
      await lease.file.writeAsBytes([1, 2, 3]);
      final target = File(path.join(sandbox.path, "${'a' * 218}.txt"));
      final result = _downloadResult(lease, 3);
      await store.export(
        download: result,
        selectedPath: target.path,
        cancellationToken: ToolboxPublicShareCancellationToken(),
      );
      expect(await target.readAsBytes(), [1, 2, 3]);
      final token = _ConcurrentSave(target);
      await expectLater(
        store.export(
          download: result,
          selectedPath: target.path,
          cancellationToken: token,
        ),
        throwsA(isA<ToolboxPublicSpaceDownloadException>()),
      );
      expect(token.changed, isTrue);
      expect(await target.readAsBytes(), [7, 8, 9, 10]);
      final backup = sandbox.listSync().singleWhere(
        (e) => e.path.contains('.backup.'),
      );
      expect(await File(backup.path).readAsBytes(), [1, 2, 3]);
    },
  );

  _registerLeaseIsolationTest();
  _registerConfirmedCleanupTest();
  _registerStreamingExportTest();
  _registerAtomicReplacementTest();
  _registerChangedSourceTest();
  test('same-length changes preserve the existing destination', () async {
    final lease = await store.createTempLease('changed.bin');
    await lease.file.writeAsBytes([1, 2, 3]);
    final download = _downloadResult(lease, 3);
    await lease.file.writeAsBytes([3, 2, 1]);
    final target = File(path.join(sandbox.path, 'target.bin'));
    await target.writeAsBytes([8]);
    await expectLater(
      store.export(
        download: download,
        selectedPath: target.path,
        cancellationToken: ToolboxPublicShareCancellationToken(),
      ),
      throwsA(isA<ToolboxPublicSpaceDownloadException>()),
    );
    expect(await target.readAsBytes(), [8]);
  });
  _registerMobileNoOverwriteTest();
  _registerMobileNameBudgetTest();
}

class _ConcurrentSave extends ToolboxPublicShareCancellationToken {
  _ConcurrentSave(this.file);
  final File file;
  bool changed = false;
  @override
  void throwIfCancelled() {
    super.throwIfCancelled();
    if (!changed && !file.existsSync()) {
      file.writeAsBytesSync([7, 8, 9, 10]);
      changed = true;
    }
  }
}

void _registerConfirmedCleanupTest() {
  test(
    'confirmed cleanup checks both downloaded file and temporary directory',
    () async {
      final lease = await store.createTempLease('carrier.png');
      final extra = await File(path.join(lease.directory.path, 'retained.blob'))
          .create();
      await expectLater(
        lease.cleanup(requireConfirmed: true),
        throwsA(isA<ToolboxPublicSpaceCleanupException>()),
      );
      expect(await lease.file.exists(), isFalse);
      expect(await extra.exists(), isTrue);
      await extra.delete();
      await lease.cleanup(requireConfirmed: true);
      expect(await lease.directory.exists(), isFalse);
    },
  );
}

void _registerLeaseIsolationTest() {
  test('creates isolated random temporary leases and cleans them', () async {
    final first = await store.createTempLease('payload.bin');
    final second = await store.createTempLease('payload.bin');

    expect(first.directory.path, isNot(second.directory.path));
    expect(first.file.path, isNot(second.file.path));
    expect(await first.file.exists(), isTrue);
    expect(await second.file.exists(), isTrue);
    expect(path.isWithin(temporaryRoot.path, first.file.path), isTrue);
    expect(
      path.basename(first.file.path),
      matches(RegExp(r'^[0-9a-f]{32}\.blob$')),
    );
    expect(path.basename(first.file.path), isNot(contains('payload')));

    await first.cleanup();
    expect(await first.file.exists(), isFalse);
    expect(await first.directory.exists(), isFalse);
    await second.cleanup();
  });
}

void _registerStreamingExportTest() {
  test('streams a temporary download into its final destination', () async {
    final lease = await store.createTempLease('download.bin');
    final bytes = List<int>.generate(1024 * 1024 + 17, (index) => index & 0xff);
    await lease.file.writeAsBytes(bytes, flush: true);
    final result = _downloadResult(lease, bytes.length);
    final selected = File(path.join(sandbox.path, 'selected.bin'));

    final exported = await store.export(
      download: result,
      selectedPath: store.requiresExplicitSavePath ? selected.path : null,
      cancellationToken: ToolboxPublicShareCancellationToken(),
    );

    final output = File(exported.path!);
    expect(await output.readAsBytes(), bytes);
    expect(await output.length(), bytes.length);
    expect(
      store.requiresExplicitSavePath
          ? output.path
          : path.isWithin(documentsRoot.path, output.path),
      store.requiresExplicitSavePath ? selected.absolute.path : isTrue,
    );
    expect(
      output.parent.listSync().where(
        (entry) => entry.path.contains('.pending'),
      ),
      isEmpty,
    );
    await lease.cleanup();
  });
}

void _registerAtomicReplacementTest() {
  test('atomically replaces an explicitly selected regular file', () async {
    if (!store.requiresExplicitSavePath) {
      return;
    }
    final lease = await store.createTempLease('replace.bin');
    await lease.file.writeAsBytes(<int>[4, 5, 6], flush: true);
    final selected = File(path.join(sandbox.path, 'replace.bin'));
    await selected.writeAsBytes(<int>[1, 2, 3], flush: true);

    await store.export(
      download: _downloadResult(lease, 3),
      selectedPath: selected.path,
      cancellationToken: ToolboxPublicShareCancellationToken(),
    );

    expect(await selected.readAsBytes(), <int>[4, 5, 6]);
    expect(
      selected.parent.listSync().where(
        (entry) =>
            entry.path.contains('.pending') || entry.path.contains('.backup'),
      ),
      isEmpty,
    );
    await lease.cleanup();
  });
}

void _registerChangedSourceTest() {
  test('rejects a temporary file whose size changed before export', () async {
    final lease = await store.createTempLease('changed.bin');
    await lease.file.writeAsBytes(<int>[1, 2, 3], flush: true);

    await expectLater(
      store.export(
        download: _downloadResult(lease, 4),
        selectedPath: store.requiresExplicitSavePath
            ? path.join(sandbox.path, 'changed-output.bin')
            : null,
        cancellationToken: ToolboxPublicShareCancellationToken(),
      ),
      throwsA(
        isA<ToolboxPublicSpaceDownloadException>().having(
          (error) => error.kind,
          'kind',
          ToolboxPublicSpaceDownloadFailureKind.storage,
        ),
      ),
    );
    await lease.cleanup();
  });
}

void _registerMobileNameBudgetTest() {
  test(
    'Filebin and mobile output names fit UTF-8 including collision suffixes',
    () async {
      const connector = ToolboxPublicSpaceFilebinConnector();
      String suggested(String name) => connector
          .resolveDownloadTarget(Uri.https('filebin.net', '/bin-id/$name'))!
          .suggestedFileName;
      final boundary = '${'文' * 83}ab.bin';
      final oversized = '${'文' * 84}.bin';
      expect(utf8.encode(boundary), hasLength(255));
      expect(utf8.encode(oversized), hasLength(256));
      expect(suggested(boundary), boundary);
      expect(suggested(oversized), '${'文' * 83}.bin');
      expect(
        ToolboxPublicShareFileNames.numberedDownloadName('明细.文本', 1),
        '明细-1.文本',
      );
      expect(
        ToolboxPublicShareFileNames.numberedDownloadName(boundary, 9999),
        '${'文' * 82}-9999.bin',
      );
      final emoji = '${'😀' * 63}.BIN';
      expect(suggested(emoji), '${'😀' * 62}.BIN');
      final mobile = ToolboxPublicSpaceDownloadStore(
        temporaryDirectoryProvider: () async => temporaryRoot,
        documentsDirectoryProvider: () async => documentsRoot,
        requireExplicitSavePathOverride: false,
      );
      final names = [boundary, boundary, oversized, emoji, emoji];
      final expected = [
        boundary,
        '${'文' * 83}-1.bin',
        '${'文' * 83}.bin',
        '${'😀' * 62}.BIN',
        '${'😀' * 62}-1.BIN',
      ];
      for (var index = 0; index < names.length; index++) {
        final name = names[index];
        final lease = await mobile.createTempLease(name);
        await lease.file.writeAsBytes([index]);
        final result = await mobile.export(
          download: _downloadResult(lease, 1, name: name),
          selectedPath: null,
          cancellationToken: ToolboxPublicShareCancellationToken(),
        );
        expect(result.displayedName, expected[index]);
        expect(
          utf8.encode(result.displayedName).length,
          lessThanOrEqualTo(255),
        );
        await lease.cleanup();
      }
      final outputs = SavedOutputsStore(documents: () async => documentsRoot);
      final listing = await outputs.list(() => true);
      expect(listing.incomplete, isFalse);
      expect(listing.items.map((e) => e.name), unorderedEquals(expected));
      for (final item in listing.items) {
        expect(await outputs.readForBytePicker(item, () => true), [
          expected.indexOf(item.name),
        ]);
      }
    },
  );
}

void _registerMobileNoOverwriteTest() {
  test(
    'download truncation preserves actual extensions and whole characters',
    () {
      for (final suffix in ['.bin', '.BIN', '.txt', '']) {
        final name = ToolboxPublicShareFileNames.safeDownloadName(
          '${'x' * 181}$suffix',
        );
        expect(name, '${'x' * (180 - suffix.length)}$suffix');
      }
      expect(
        ToolboxPublicShareFileNames.safeDownloadName('${'x' * 175}😀.bin'),
        '${'x' * 175}.bin',
      );
    },
  );
  test('reserved source names publish as visible outputs and never expose staging files', () async {
    final mobileStore = ToolboxPublicSpaceDownloadStore(
      temporaryDirectoryProvider: () async => temporaryRoot,
      documentsDirectoryProvider: () async => documentsRoot,
      requireExplicitSavePathOverride: false,
    );
    for (final name in ['.notes.txt', 'report.cvt-pending', 'ok.txt']) {
      final lease = await mobileStore.createTempLease(name);
      await lease.file.writeAsBytes([42]);
      await mobileStore.export(
        download: _downloadResult(lease, 1, name: name),
        selectedPath: null,
        cancellationToken: ToolboxPublicShareCancellationToken(),
      );
      await lease.cleanup();
    }
    final outputs = SavedOutputsStore(documents: () async => documentsRoot);
    final listing = await outputs.list(() => true);
    expect(listing.incomplete, isFalse);
    expect(
      listing.items.map((e) => e.name),
      unorderedEquals(['_notes.txt', 'report_cvt-pending', 'ok.txt']),
    );
    for (final item in listing.items) {
      expect(await outputs.readForBytePicker(item, () => true), [42]);
    }
  });

  test('concurrent mobile exports never overwrite the same name', () async {
    final mobileStore = ToolboxPublicSpaceDownloadStore(
      temporaryDirectoryProvider: () async => temporaryRoot,
      documentsDirectoryProvider: () async => documentsRoot,
      requireExplicitSavePathOverride: false,
    );
    final first = await mobileStore.createTempLease('download.bin');
    final second = await mobileStore.createTempLease('download.bin');
    await first.file.writeAsBytes(<int>[1], flush: true);
    await second.file.writeAsBytes(<int>[2], flush: true);

    final exports = await Future.wait(<Future<ToolboxPublicSpaceExportResult>>[
      mobileStore.export(
        download: _downloadResult(first, 1),
        selectedPath: null,
        cancellationToken: ToolboxPublicShareCancellationToken(),
      ),
      mobileStore.export(
        download: _downloadResult(second, 1),
        selectedPath: null,
        cancellationToken: ToolboxPublicShareCancellationToken(),
      ),
    ]);

    expect(exports.map((result) => result.path).toSet(), hasLength(2));
    final values = <int>{};
    for (final result in exports) {
      values.add((await File(result.path!).readAsBytes()).single);
    }
    expect(values, <int>{1, 2});
    await first.cleanup();
    await second.cleanup();
  });
}

ToolboxPublicSpaceDownloadResult _downloadResult(
  ToolboxPublicSpaceDownloadTempLease lease,
  int sizeBytes, {
  String name = 'download.bin',
}) => ToolboxPublicSpaceDownloadResult(
  connectorId: ToolboxPublicShareProviderId.uguu,
  fileName: name,
  path: lease.file.absolute.path,
  sizeBytes: sizeBytes,
  sha256: sha256.convert(lease.file.readAsBytesSync()).toString(),
);
