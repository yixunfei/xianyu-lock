import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  const zeroToken = '00000000000000000000000000000000';

  _registerOrdinaryExportsCannotStarveCanonicalMobilePlaintextCleanup(
    zeroToken,
  );

  _registerCanonicalPendingCleanupMakesBoundedProgressAcrossLaunches(zeroToken);

  _registerMobilePendingNamespaceRejectsMalformedTokensAndNonDirectoryRoots(
    zeroToken,
  );
}

void _registerOrdinaryExportsCannotStarveCanonicalMobilePlaintextCleanup(
  String zeroToken,
) {
  test(
    'ordinary exports cannot starve canonical mobile plaintext cleanup',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'cvt_file_pending_cleanup_',
      );
      addTearDown(() => root.delete(recursive: true));
      for (var index = 0; index < 300; index += 1) {
        await File(path.join(root.path, 'ordinary_$index.bin'))
            .writeAsBytes(<int>[index & 0xff], flush: true);
      }

      final target = File(path.join(root.path, 'final.bin'));
      final first = await fileCryptoMobilePendingFileForTesting(
        target: target,
        token: '01'.padLeft(32, '0'),
      );
      final second = await fileCryptoMobilePendingFileForTesting(
        target: target,
        token: '02'.padLeft(32, '0'),
      );
      await first.writeAsBytes(<int>[1, 2, 3], flush: true);
      await second.writeAsBytes(<int>[4, 5, 6], flush: true);
      final nonCanonical = File(
        path.join(first.parent.path, 'keep-user-content'),
      );
      await nonCanonical.writeAsBytes(<int>[7], flush: true);
      final canonicalDirectory = Directory(
        path.join(first.parent.path, '.cvt-pending-${'03'.padLeft(32, '0')}'),
      );
      await canonicalDirectory.create();

      await cleanupFileCryptoMobileExportPendingForTesting(root);

      expect(await first.exists(), isFalse);
      expect(await second.exists(), isFalse);
      expect(await nonCanonical.exists(), isTrue);
      expect(await canonicalDirectory.exists(), isTrue);
      expect(
        await root
            .list(followLinks: false)
            .where(
              (entity) => path.basename(entity.path).startsWith('ordinary_'),
            )
            .length,
        300,
      );
    },
  );
}

void _registerCanonicalPendingCleanupMakesBoundedProgressAcrossLaunches(
  String zeroToken,
) {
  test(
    'canonical pending cleanup makes bounded progress across launches',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'cvt_file_pending_batches_',
      );
      addTearDown(() => root.delete(recursive: true));
      final target = File(path.join(root.path, 'final.bin'));
      final seed = await fileCryptoMobilePendingFileForTesting(
        target: target,
        token: zeroToken,
      );
      for (var index = 0; index < 257; index += 1) {
        final token = index.toRadixString(16).padLeft(32, '0');
        await File(path.join(seed.parent.path, '.cvt-pending-$token'))
            .writeAsBytes(<int>[index & 0xff]);
      }

      await cleanupFileCryptoMobileExportPendingForTesting(root);
      expect(await _canonicalPendingCount(seed.parent), 1);
      await cleanupFileCryptoMobileExportPendingForTesting(root);
      expect(await _canonicalPendingCount(seed.parent), 0);
    },
  );
}

void _registerMobilePendingNamespaceRejectsMalformedTokensAndNonDirectoryRoots(
  String zeroToken,
) {
  test(
    'mobile pending namespace rejects malformed tokens and non-directory roots',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'cvt_file_pending_namespace_',
      );
      addTearDown(() => root.delete(recursive: true));
      final target = File(path.join(root.path, 'final.bin'));
      expect(
        () =>
            fileCryptoMobilePendingFileForTesting(target: target, token: 'ABC'),
        throwsA(isA<ToolboxCryptoException>()),
      );
      await File(path.join(root.path, '.cvt-pending')).writeAsBytes(<int>[1]);
      expect(
        () => fileCryptoMobilePendingFileForTesting(
          target: target,
          token: zeroToken,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    },
  );
}

Future<int> _canonicalPendingCount(Directory directory) async {
  final pattern = RegExp(r'^\.cvt-pending-[0-9a-f]{32}$');
  var count = 0;
  await for (final entity in directory.list(followLinks: false)) {
    if (entity is File && pattern.hasMatch(path.basename(entity.path))) {
      count += 1;
    }
  }
  return count;
}
