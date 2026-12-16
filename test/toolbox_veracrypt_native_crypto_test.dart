import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/creation/veracrypt_create_transaction.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/veracrypt_native/veracrypt_native_crypto_ffi.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  test('native ABI and operating-system random source are available', () {
    expect(VeraCryptNativeCrypto.abiVersion, 1);
    expect(VeraCryptNativeCrypto.isSupported, isTrue);
    final first = VeraCryptNativeCrypto.randomBytes(64);
    final second = VeraCryptNativeCrypto.randomBytes(64);
    expect(first, isNot(equals(second)));
    expect(first.any((byte) => byte != 0), isTrue);
  });

  test(
    'sealed file reads are exact and respect native buffer ownership',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_create_read_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final destination = path.join(directory.path, 'result.hc');
      final transaction = await VeraCryptCreateTransaction.begin(destination);
      addTearDown(transaction.abort);
      final buffer = VeraCryptNativeBuffer(4);
      addTearDown(buffer.dispose);
      buffer.bytes.setAll(0, [11, 22, 33, 44]);
      await transaction.write(buffer);
      await transaction.seal(expectedLength: 4, cancellationToken: null);

      await expectLater(
        transaction.readIntoAt(1, buffer),
        throwsA(isA<CryptoNativeException>()),
      );
      expect(File(destination).existsSync(), isFalse);
      await transaction.readIntoAt(0, buffer);
      expect(buffer.bytes, [11, 22, 33, 44]);
      buffer.dispose();
      await expectLater(transaction.readIntoAt(0, buffer), throwsStateError);
      expect(() => buffer.bytes, throwsStateError);
    },
  );
}
