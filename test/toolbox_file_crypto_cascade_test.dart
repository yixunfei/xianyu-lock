import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerFileCryptoMenuExposesEveryAlgorithmAndAllSevenStages();

  _registerSteganographyExposesEveryLocatorSuiteIncludingSM3Cascades();

  _registerMemoryWorkerPreservesOrderedCustomStagesAndWritesExactCVFILE01();

  _registerFileStorePropagatesCustomCascadeIntoEstimateAndStream();
}

void _registerFileCryptoMenuExposesEveryAlgorithmAndAllSevenStages() {
  test('File Crypto menu exposes every algorithm and all seven stages', () {
    final algorithms = fileCryptoAlgorithmOptionsForTesting();
    expect(algorithms, hasLength(ToolboxCryptoAlgorithm.values.length));
    expect(algorithms.first, ToolboxCryptoAlgorithm.xchacha20Poly1305);
    expect(algorithms.toSet(), ToolboxCryptoAlgorithm.values.toSet());
    expect(
      algorithms,
      containsAll(<ToolboxCryptoAlgorithm>[
        ToolboxCryptoAlgorithm.aesXchacha20Poly1305,
        ToolboxCryptoAlgorithm.aesTwofishGcm,
        ToolboxCryptoAlgorithm.aesCamelliaGcm,
        ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm,
        ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm,
        ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm,
        ToolboxCryptoAlgorithm.aesSm4Gcm,
        ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm,
        ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
        ToolboxCryptoAlgorithm
            .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm,
        ToolboxCryptoAlgorithm.customCascade,
      ]),
    );
    expect(
      fileCryptoCascadeChoicesForTesting(),
      orderedEquals(const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.xchacha20,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
        ToolboxCryptoCascadeCipher.sm4,
      ]),
    );
  });
}

void _registerSteganographyExposesEveryLocatorSuiteIncludingSM3Cascades() {
  test('Steganography exposes every locator suite including SM3 cascades', () {
    expect(
      stegoLocatorAlgorithmOptionsForTesting(),
      orderedEquals(ToolboxSteganographyLocatorAlgorithm.values),
    );
  });
}

void _registerMemoryWorkerPreservesOrderedCustomStagesAndWritesExactCVFILE01() {
  test(
    'memory worker preserves ordered custom stages and writes exact CVFILE01',
    () async {
      final plain = Uint8List.fromList(
        List<int>.generate(193, (index) => (index * 47 + 9) & 0xff),
      );
      final snapshot = Uint8List.fromList(plain);
      const cascade = <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.sm4,
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.xchacha20,
        ToolboxCryptoCascadeCipher.serpent,
      ];
      Uint8List? envelope;
      Uint8List? restored;
      try {
        final estimated = ToolboxCryptoFileStreamService()
            .estimateMaximumEnvelopeLength(
              plainLength: plain.length,
              algorithm: ToolboxCryptoAlgorithm.customCascade,
              cascade: cascade,
            );
        envelope = await runFileCryptoMemoryEncryptWorkerForTesting(
          plainBytes: plain,
          algorithm: ToolboxCryptoAlgorithm.customCascade,
          cascade: cascade,
          credential: createAutoDisposedNativeTestCredential(
            'memory-worker-custom-cascade-123!',
          ),
        );

        expect(plain, snapshot, reason: 'the worker must own and wipe a copy');
        expect(envelope, hasLength(estimated));
        expect(utf8.decode(envelope.sublist(0, 8)), 'CVFILE01');
        expect(envelope[8], ToolboxCryptoFileStreamService.formatVersion);

        restored = await ToolboxCryptoFileStreamService()
            .decryptBytesForTesting(
              envelopeBytes: envelope,
              credential: createAutoDisposedNativeTestCredential(
                'memory-worker-custom-cascade-123!',
              ),
            );
        expect(restored, plain);
      } finally {
        plain.fillRange(0, plain.length, 0);
        snapshot.fillRange(0, snapshot.length, 0);
        envelope?.fillRange(0, envelope.length, 0);
        restored?.fillRange(0, restored.length, 0);
      }
    },
  );
}

void _registerFileStorePropagatesCustomCascadeIntoEstimateAndStream() {
  test(
    'file store propagates custom cascade into estimate and stream',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_file_custom_cascade_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final source = File(
        '${directory.path}${Platform.pathSeparator}plain.bin',
      );
      final encrypted = File(
        '${directory.path}${Platform.pathSeparator}encrypted.vsc',
      );
      final restored = File(
        '${directory.path}${Platform.pathSeparator}restored.bin',
      );
      final plain = Uint8List.fromList(
        List<int>.generate(257, (index) => (index * 31 + 5) & 0xff),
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

      final store = ToolboxCryptoFileStore();
      final encryptedResult = await store.encryptFile(
        sourcePath: source.path,
        expectedSourceLength: plain.length,
        targetPath: encrypted.path,
        algorithm: ToolboxCryptoAlgorithm.customCascade,
        cascade: cascade,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential(
          'file-store-custom-cascade-123!',
        ),
        fileName: 'plain.bin',
      );
      final prefix = await encrypted
          .openRead(0, 10)
          .fold<BytesBuilder>(
            BytesBuilder(copy: false),
            (builder, bytes) => builder..add(bytes),
          );
      final prefixBytes = prefix.takeBytes();
      expect(encryptedResult.crypto.outputBytes, expectedLength);
      expect(await encrypted.length(), expectedLength);
      expect(utf8.decode(prefixBytes.sublist(0, 8)), 'CVFILE01');
      expect(prefixBytes[8], ToolboxCryptoFileStreamService.formatVersion);

      await store.decryptFile(
        sourcePath: encrypted.path,
        expectedSourceLength: expectedLength,
        targetPath: restored.path,
        credential: createAutoDisposedNativeTestCredential(
          'file-store-custom-cascade-123!',
        ),
      );
      expect(await restored.readAsBytes(), plain);

      plain.fillRange(0, plain.length, 0);
      prefixBytes.fillRange(0, prefixBytes.length, 0);
    },
  );
}
