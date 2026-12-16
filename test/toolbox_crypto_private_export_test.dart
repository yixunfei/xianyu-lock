import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('ToolboxCryptoPrivateExport', () {
    late Directory directory;

    setUp(() async {
      directory = await Directory.systemTemp.createTemp(
        'cipher_vault_private_export_',
      );
    });

    tearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });

    test('generates distinct opaque 128-bit lowercase-hex vsc names', () {
      final names = List<String>.generate(
        32,
        (_) => ToolboxCryptoPrivateExport.generateEncryptedFileName(),
      );

      expect(names, everyElement(matches(RegExp(r'^[0-9a-f]{32}\.vsc$'))));
      expect(names.toSet(), hasLength(names.length));
    });

    test('normalizes supported app-owned native file timestamps', () async {
      final file = File(
        '${directory.path}${Platform.pathSeparator}private-export.vsc',
      );
      await file.writeAsBytes(const <int>[1, 2, 3], flush: true);
      await file.setLastAccessed(DateTime.utc(2024, 4, 5, 6, 7, 8));
      await file.setLastModified(DateTime.utc(2024, 4, 5, 6, 7, 8));

      final capability =
          await ToolboxCryptoPrivateExport.normalizeAppOwnedFileTimes(file);
      final stat = await file.stat();

      expect(
        capability,
        Platform.isWindows
            ? ToolboxCryptoFileTimeNormalizationCapability.full
            : ToolboxCryptoFileTimeNormalizationCapability.partial,
      );
      expect(
        stat.modified.toUtc(),
        ToolboxCryptoPrivateExport.normalizedTimestamp,
      );
      expect(
        stat.accessed.toUtc(),
        ToolboxCryptoPrivateExport.normalizedTimestamp,
      );
      if (Platform.isWindows) {
        // Dart maps Windows' creation time to FileStat.changed.
        expect(
          stat.changed.toUtc(),
          ToolboxCryptoPrivateExport.normalizedTimestamp,
        );
      }
    });

    test('reports a stable path-free failure', () async {
      final secretLeaf = 'private-customer-name.vsc';
      final missing = File(
        '${directory.path}${Platform.pathSeparator}$secretLeaf',
      );

      await expectLater(
        ToolboxCryptoPrivateExport.normalizeAppOwnedFileTimes(missing),
        throwsA(
          isA<ToolboxCryptoException>()
              .having(
                (error) => error.message,
                'message',
                'Private export timestamps could not be normalized.',
              )
              .having(
                (error) => error.message,
                'path privacy',
                isNot(contains(secretLeaf)),
              ),
        ),
      );
    });
  });
}
