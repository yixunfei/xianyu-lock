import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  test(
    'file store forwards ordered cascade to estimate and CVFILE01 writer',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_file_store_cascade_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final source = File(
        '${directory.path}${Platform.pathSeparator}plain.bin',
      );
      final target = File(
        '${directory.path}${Platform.pathSeparator}encrypted.vsc',
      );
      final plain = Uint8List.fromList(
        List<int>.generate(129, (index) => (index * 37 + 3) & 0xff),
      );
      await source.writeAsBytes(plain, flush: true);
      const cascade = <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.sm4,
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.serpent,
      ];
      final expectedLength = ToolboxCryptoFileStreamService()
          .estimateMaximumEnvelopeLength(
            plainLength: plain.length,
            algorithm: ToolboxCryptoAlgorithm.customCascade,
            cascade: cascade,
          );

      final result = await ToolboxCryptoFileStore().encryptFile(
        sourcePath: source.path,
        expectedSourceLength: plain.length,
        targetPath: target.path,
        algorithm: ToolboxCryptoAlgorithm.customCascade,
        cascade: cascade,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'store-forwarded-cascade-123!',
        ),
        fileName: 'plain.bin',
      );
      final prefix = Uint8List.fromList(
        await target.openRead(0, 9).expand((bytes) => bytes).toList(),
      );

      expect(result.crypto.outputBytes, expectedLength);
      expect(await target.length(), expectedLength);
      expect(utf8.decode(prefix.sublist(0, 8)), 'CVFILE01');
      expect(prefix[8], ToolboxCryptoFileStreamService.formatVersion);
      expect(await source.readAsBytes(), plain);

      plain.fillRange(0, plain.length, 0);
      prefix.fillRange(0, prefix.length, 0);
    },
  );
}
