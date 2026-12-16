import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_veracrypt_service/support.dart';

void main() {
  for (final sectorSize in [1024, 2048, 4096]) {
    test('512-byte XTS units with $sectorSize-byte sectors', () async {
      final credential = veraCryptTestCredential('physical-sector');
      final plaintext = Uint8List.fromList(
        List.generate(16384, (index) => (index * 17 + index ~/ 512) & 255),
      );
      final container = _container(credential, sectorSize, plaintext);
      final service = ToolboxVeraCryptService();
      final session = service
          .openWritableSessionFromBytesForTesting(
            containerBytes: container,
            credential: credential,
            pim: 1,
          )
          .session!;
      addTearDown(session.close);
      expect(session.sectorSize, sectorSize);
      expect(
        session.readDataAreaBytesSync(
          offsetInDataArea: sectorSize - 1,
          length: sectorSize + 2,
        ),
        plaintext.sublist(sectorSize - 1, sectorSize * 2 + 1),
      );
      final probe = service.probeDataAreaBytes(
        containerBytes: container,
        credential: credential,
        pim: 1,
      );
      expect(
        probe.decryptedSha256,
        sha256.convert(plaintext.sublist(0, 4096)).toString(),
      );
      expect(probe.dataUnitStart, 256);
      expect(probe.dataUnitCount, 8);
      await session.writeDataAreaBytes(
        offsetInDataArea: sectorSize - 1,
        bytes: Uint8List.fromList([71, 72, 73]),
      );
      plaintext.setRange(sectorSize - 1, sectorSize + 2, [71, 72, 73]);
      expect(
        await session.readDataAreaBytes(
          offsetInDataArea: 0,
          length: plaintext.length,
        ),
        plaintext,
      );
    });
  }
}

Uint8List _container(
  CryptoNativeCredentialHandle credential,
  int sectorSize,
  Uint8List plaintext,
) {
  final created = CryptoNative.createVeraCryptSession(
    credential: credential,
    keyFilePool: null,
    pim: 1,
    kdfId: 0,
    cipherChainId: 0,
    hiddenVolumeSize: 0,
    volumeSize: plaintext.length,
    encryptedAreaStart: 131072,
    encryptedAreaLength: plaintext.length,
    sectorSize: sectorSize,
  );
  try {
    final bytes = Uint8List(262144 + plaintext.length);
    bytes.setAll(0, created.primaryHeader);
    bytes.setAll(131072 + plaintext.length, created.backupHeader);
    // Encrypt explicit 512-byte units as specified by VeraCrypt Crypto.h;
    // never derive the unit size or numbering from the physical sector size.
    for (var offset = 0; offset < plaintext.length; offset += 512) {
      final unit = Uint8List.fromList(plaintext.sublist(offset, offset + 512));
      created.session.cryptInPlace(
        unit,
        dataUnitStart: 256 + offset ~/ 512,
        encrypt: true,
      );
      bytes.setAll(131072 + offset, unit);
    }
    return bytes;
  } finally {
    created.session.dispose();
  }
}
