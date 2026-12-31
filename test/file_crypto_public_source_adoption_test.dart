import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/file_crypto/infrastructure/file_crypto_temp_files.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_public_source_adoption.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

late Directory sandbox;
late Directory sourceDirectory;
late Directory sessionRoot;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() async {
    sandbox = await Directory.systemTemp.createTemp(
      'cvt_file_crypto_public_source_',
    );
    sourceDirectory = await Directory(path.join(sandbox.path, 'downloads'))
        .create();
    sessionRoot = await Directory(path.join(sandbox.path, 'sessions')).create();
    await configureFileCryptoTempSessionForTesting(
      temporaryDirectoryProvider: () async => sessionRoot,
    );
  });

  tearDown(() async {
    await configureFileCryptoTempSessionForTesting();
    if (await sandbox.exists()) {
      await sandbox.delete(recursive: true);
    }
  });
  test(
    'concurrent callers share a renewed lease after cache eviction',
    () async {
      final old = await fileCryptoTempSession();
      await old.dispose();
      final leases = await Future.wait([
        fileCryptoTempSession(),
        fileCryptoTempSession(),
      ]);
      expect(leases.first, same(leases.last));
      expect(leases.first.directory.path, isNot(old.directory.path));
      expect(
        await File(await leases.first.newOpaqueTarget()).parent.exists(),
        isTrue,
      );
    },
  );
  _registerMainPart1();
  _registerMainPart2();
}

Future<File> _writeSource(String name, int length) async {
  final source = File(path.join(sourceDirectory.path, name));
  final sink = source.openWrite();
  const chunkBytes = 64 * 1024;
  var offset = 0;
  while (offset < length) {
    final count = (length - offset).clamp(0, chunkBytes).toInt();
    sink.add(List<int>.generate(count, (index) => (offset + index) & 0xff));
    offset += count;
  }
  await sink.close();
  return source;
}

Future<ToolboxPublicSpaceDownloadResult> _downloadResult(File source) async {
  final digest = crypto.sha256.convert(await source.readAsBytes()).toString();
  return ToolboxPublicSpaceDownloadResult(
    connectorId: ToolboxPublicShareProviderId.filebin,
    fileName: path.basename(source.path),
    path: source.absolute.path,
    sizeBytes: await source.length(),
    sha256: digest,
  );
}

Future<void> _expectNoAdoptedFiles() async {
  final lease = await fileCryptoTempSession();
  final entries = await lease.directory
      .list(followLinks: false)
      .where((entity) => path.basename(entity.path) != '.lease')
      .toList();
  expect(entries, isEmpty);
}

void _registerMainPart1() {
  test('streams a verified download into an opaque owned source', () async {
    final source = await _writeSource(
      'untrusted-document.exe',
      fileCryptoPublicSourceChunkBytes + 37,
    );
    final result = await adoptFileCryptoPublicDownload(
      download: await _downloadResult(source),
      cancellationToken: ToolboxPublicShareCancellationToken(),
    );

    expect(result.length, await source.length());
    expect(
      path.basename(result.path),
      matches(RegExp(r'^[0-9a-f]{32}\.blob$')),
    );
    expect(await File(result.path).readAsBytes(), await source.readAsBytes());
    expect(path.isWithin(sessionRoot.path, result.path), isTrue);

    await result.dispose();
    expect(await File(result.path).exists(), isFalse);
    expect(await source.exists(), isTrue);
  });

  test(
    'rejects a digest mismatch and removes the partial adopted file',
    () async {
      final source = await _writeSource('wrong-digest.vsc', 8193);
      final download = await _downloadResult(source);

      await expectLater(
        adoptFileCryptoPublicDownload(
          download: ToolboxPublicSpaceDownloadResult(
            connectorId: download.connectorId,
            fileName: download.fileName,
            path: download.path,
            sizeBytes: download.sizeBytes,
            sha256: '0' * 64,
          ),
          cancellationToken: ToolboxPublicShareCancellationToken(),
        ),
        throwsA(
          isA<ToolboxPublicSpaceDownloadException>().having(
            (error) => error.kind,
            'kind',
            ToolboxPublicSpaceDownloadFailureKind.integrityMismatch,
          ),
        ),
      );

      await _expectNoAdoptedFiles();
    },
  );

  test(
    'cancellation after one chunk removes the partial adopted file',
    () async {
      final source = await _writeSource(
        'cancelled.vsc',
        fileCryptoPublicSourceChunkBytes + 1,
      );
      final token = ToolboxPublicShareCancellationToken();

      await expectLater(
        adoptFileCryptoPublicDownload(
          download: await _downloadResult(source),
          cancellationToken: token,
          afterChunkCopiedForTesting: (_) => token.cancel(),
        ),
        throwsA(isA<ToolboxPublicShareCancelledException>()),
      );

      await _expectNoAdoptedFiles();
    },
  );
}

void _registerMainPart2() {
  test(
    'rejects changed source length before creating an adopted file',
    () async {
      final source = await _writeSource('changed.vsc', 128);
      final download = await _downloadResult(source);
      await source.writeAsBytes(<int>[7], mode: FileMode.append, flush: true);

      await expectLater(
        adoptFileCryptoPublicDownload(
          download: download,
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

      await _expectNoAdoptedFiles();
    },
  );

  test('bounds adoption deadlines across the supported envelope range', () {
    expect(
      fileCryptoPublicSourceAdoptionTimeoutForBytes(1),
      const Duration(seconds: 90),
    );
    expect(
      fileCryptoPublicSourceAdoptionTimeoutForBytes(
        ToolboxCryptoService.maxEnvelopeBytes,
      ),
      const Duration(minutes: 10),
    );
    expect(
      () => fileCryptoPublicSourceAdoptionTimeoutForBytes(0),
      throwsArgumentError,
    );
  });
}
