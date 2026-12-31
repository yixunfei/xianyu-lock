import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/file_crypto/infrastructure/file_crypto_temp_files.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'temporary session initialization retries after a transient failure',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_file_crypto_session_retry_',
      );
      var calls = 0;
      await configureFileCryptoTempSessionForTesting(
        temporaryDirectoryProvider: () async {
          calls += 1;
          if (calls == 1) {
            throw const FileSystemException('injected transient failure');
          }
          return directory;
        },
      );
      addTearDown(() async {
        await configureFileCryptoTempSessionForTesting();
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });

      final firstAttempt = fileCryptoTempSession();
      expect(identical(fileCryptoTempSession(), firstAttempt), isTrue);
      await expectLater(firstAttempt, throwsA(isA<FileSystemException>()));
      expect(calls, 1);
      final retry = fileCryptoTempSession();
      expect(identical(fileCryptoTempSession(), retry), isTrue);
      final lease = await retry;

      expect(calls, 2);
      expect(await fileCryptoTempSession(), same(lease));
      expect(lease.isDisposed, isFalse);
      expect(await lease.directory.exists(), isTrue);
    },
  );
}
