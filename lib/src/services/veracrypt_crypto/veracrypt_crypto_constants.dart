abstract final class VeraCryptCryptoConstants {
  static const int headerSize = 512;
  static const int saltSize = 64;
  static const int encryptedHeaderOffset = 64;
  static const int encryptedHeaderSize = 448;
  static const int masterKeyDataOffset = 256;
  static const int masterKeyDataSize = 256;
  static const int cipherKeySize = 32;
  static const int dataAesXtsKeySize = 64;
  static const int aesXtsKeySize = 64;
  static const int argon2HeaderKeyDataSize = 192;
  static const int maxHeaderKeyMaterialSize = argon2HeaderKeyDataSize;
  static const int keyfilePoolSize = 128;
  static const int legacyKeyfilePoolSize = 64;
  static const int maxKeyfileReadBytes = 1024 * 1024;
  static const int maxPassphraseBytes = 128;

  static const int magicOffset = 64;
  static const int versionOffset = 68;
  static const int requiredVersionOffset = 70;
  static const int keyAreaCrcOffset = 72;
  static const int hiddenVolumeSizeOffset = 92;
  static const int volumeSizeOffset = 100;
  static const int encryptedAreaStartOffset = 108;
  static const int encryptedAreaLengthOffset = 116;
  static const int flagsOffset = 124;
  static const int sectorSizeOffset = 128;
  static const int headerCrcOffset = 252;
}
