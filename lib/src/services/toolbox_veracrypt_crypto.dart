import 'dart:typed_data';

import 'veracrypt_crypto/veracrypt_crc32.dart';
import 'veracrypt_crypto/veracrypt_crypto_constants.dart';

export 'veracrypt_crypto/veracrypt_crypto_models.dart';

/// Public, non-secret VeraCrypt format helpers.
///
/// Password KDF, header encryption/decryption and XTS key handling live behind
/// [CryptoNativeVeraCryptSession]. This facade intentionally exposes only
/// constants, key-file pool construction and CRC operations that do not
/// require credential or volume-key material.
final class ToolboxVeraCryptHeaderCrypto {
  const ToolboxVeraCryptHeaderCrypto();

  static const int headerSize = VeraCryptCryptoConstants.headerSize;
  static const int saltSize = VeraCryptCryptoConstants.saltSize;
  static const int encryptedHeaderOffset =
      VeraCryptCryptoConstants.encryptedHeaderOffset;
  static const int encryptedHeaderSize =
      VeraCryptCryptoConstants.encryptedHeaderSize;
  static const int keyfilePoolSize = VeraCryptCryptoConstants.keyfilePoolSize;
  static const int legacyKeyfilePoolSize =
      VeraCryptCryptoConstants.legacyKeyfilePoolSize;
  static const int maxKeyfileReadBytes =
      VeraCryptCryptoConstants.maxKeyfileReadBytes;
  static const int maxPassphraseBytes =
      VeraCryptCryptoConstants.maxPassphraseBytes;

  static const int magicOffset = VeraCryptCryptoConstants.magicOffset;
  static const int versionOffset = VeraCryptCryptoConstants.versionOffset;
  static const int requiredVersionOffset =
      VeraCryptCryptoConstants.requiredVersionOffset;
  static const int keyAreaCrcOffset = VeraCryptCryptoConstants.keyAreaCrcOffset;
  static const int hiddenVolumeSizeOffset =
      VeraCryptCryptoConstants.hiddenVolumeSizeOffset;
  static const int volumeSizeOffset = VeraCryptCryptoConstants.volumeSizeOffset;
  static const int encryptedAreaStartOffset =
      VeraCryptCryptoConstants.encryptedAreaStartOffset;
  static const int encryptedAreaLengthOffset =
      VeraCryptCryptoConstants.encryptedAreaLengthOffset;
  static const int flagsOffset = VeraCryptCryptoConstants.flagsOffset;
  static const int sectorSizeOffset = VeraCryptCryptoConstants.sectorSizeOffset;
  static const int headerCrcOffset = VeraCryptCryptoConstants.headerCrcOffset;

  static const VeraCryptCrc32 _crc32 = VeraCryptCrc32();

  Uint8List buildKeyfilePool(
    Uint8List bytes, {
    int poolSize = keyfilePoolSize,
  }) {
    if (bytes.isEmpty) {
      throw ArgumentError.value(bytes.length, 'bytes.length');
    }
    if (poolSize != legacyKeyfilePoolSize && poolSize != keyfilePoolSize) {
      throw ArgumentError.value(poolSize, 'poolSize');
    }
    final pool = Uint8List(poolSize);
    final readLength = bytes.length > maxKeyfileReadBytes
        ? maxKeyfileReadBytes
        : bytes.length;
    var crc = 0xffffffff;
    var writePosition = 0;
    for (var index = 0; index < readLength; index += 1) {
      crc = _crc32.update(bytes[index], crc);
      for (final shift in const <int>[24, 16, 8, 0]) {
        pool[writePosition] =
            (pool[writePosition] + ((crc >> shift) & 0xff)) & 0xff;
        writePosition = (writePosition + 1) % poolSize;
      }
    }
    return pool;
  }

  int crc32(Uint8List bytes) => _crc32.compute(bytes);

  int updateCrc32(int byte, int crc) => _crc32.update(byte, crc);
}
