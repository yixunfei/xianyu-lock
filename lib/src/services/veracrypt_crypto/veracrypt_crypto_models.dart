import 'dart:typed_data';

import 'veracrypt_crypto_constants.dart';

enum ToolboxVeraCryptKdf {
  pbkdf2Sha512,
  pbkdf2Sha256,
  pbkdf2Whirlpool,
  pbkdf2Blake2s,
  pbkdf2Streebog,
  argon2id,
}

extension ToolboxVeraCryptKdfInfo on ToolboxVeraCryptKdf {
  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptKdf.pbkdf2Sha512 =>
        'toolbox.crypto.veracrypt.kdf.pbkdf2_sha512',
      ToolboxVeraCryptKdf.pbkdf2Sha256 =>
        'toolbox.crypto.veracrypt.kdf.pbkdf2_sha256',
      ToolboxVeraCryptKdf.pbkdf2Whirlpool =>
        'toolbox.crypto.veracrypt.kdf.pbkdf2_whirlpool',
      ToolboxVeraCryptKdf.pbkdf2Blake2s =>
        'toolbox.crypto.veracrypt.kdf.pbkdf2_blake2s',
      ToolboxVeraCryptKdf.pbkdf2Streebog =>
        'toolbox.crypto.veracrypt.kdf.pbkdf2_streebog',
      ToolboxVeraCryptKdf.argon2id => 'toolbox.crypto.veracrypt.kdf.argon2id',
    };
  }

  int iterationsForPim(int pim) {
    return switch (this) {
      ToolboxVeraCryptKdf.argon2id => ToolboxVeraCryptArgon2Params.forPim(
        pim,
      ).iterations,
      _ => pim == 0 ? 500000 : 15000 + pim * 1000,
    };
  }

  int memoryKiBForPim(int pim) {
    return switch (this) {
      ToolboxVeraCryptKdf.argon2id => ToolboxVeraCryptArgon2Params.forPim(
        pim,
      ).memoryKiB,
      _ => 0,
    };
  }
}

class ToolboxVeraCryptArgon2Params {
  const ToolboxVeraCryptArgon2Params({
    required this.iterations,
    required this.memoryKiB,
  });

  factory ToolboxVeraCryptArgon2Params.forPim(int pim) {
    final normalizedPim = pim <= 0 ? 12 : pim;
    final memoryMiB = (64 + (normalizedPim - 1) * 32).clamp(64, 1024).toInt();
    final iterations = normalizedPim <= 31
        ? 3 + ((normalizedPim - 1) ~/ 3)
        : 13 + (normalizedPim - 31);
    return ToolboxVeraCryptArgon2Params(
      iterations: iterations,
      memoryKiB: memoryMiB * 1024,
    );
  }

  final int iterations;
  final int memoryKiB;
}

enum ToolboxVeraCryptCipher { aes, serpent, twofish, camellia, kuznyechik }

extension ToolboxVeraCryptCipherInfo on ToolboxVeraCryptCipher {
  String get id {
    return switch (this) {
      ToolboxVeraCryptCipher.aes => 'aes',
      ToolboxVeraCryptCipher.serpent => 'serpent',
      ToolboxVeraCryptCipher.twofish => 'twofish',
      ToolboxVeraCryptCipher.camellia => 'camellia',
      ToolboxVeraCryptCipher.kuznyechik => 'kuznyechik',
    };
  }
}

enum ToolboxVeraCryptCipherChain {
  aes,
  serpent,
  twofish,
  camellia,
  kuznyechik,
  aesTwofish,
  aesTwofishSerpent,
  serpentAes,
  serpentTwofishAes,
  twofishSerpent,
  camelliaKuznyechik,
  kuznyechikTwofish,
  camelliaSerpent,
  kuznyechikAes,
  kuznyechikSerpentCamellia,
}

extension ToolboxVeraCryptCipherChainInfo on ToolboxVeraCryptCipherChain {
  String get id {
    return switch (this) {
      ToolboxVeraCryptCipherChain.aes => 'aes',
      ToolboxVeraCryptCipherChain.serpent => 'serpent',
      ToolboxVeraCryptCipherChain.twofish => 'twofish',
      ToolboxVeraCryptCipherChain.camellia => 'camellia',
      ToolboxVeraCryptCipherChain.kuznyechik => 'kuznyechik',
      ToolboxVeraCryptCipherChain.aesTwofish => 'aes_twofish',
      ToolboxVeraCryptCipherChain.aesTwofishSerpent => 'aes_twofish_serpent',
      ToolboxVeraCryptCipherChain.serpentAes => 'serpent_aes',
      ToolboxVeraCryptCipherChain.serpentTwofishAes => 'serpent_twofish_aes',
      ToolboxVeraCryptCipherChain.twofishSerpent => 'twofish_serpent',
      ToolboxVeraCryptCipherChain.camelliaKuznyechik => 'camellia_kuznyechik',
      ToolboxVeraCryptCipherChain.kuznyechikTwofish => 'kuznyechik_twofish',
      ToolboxVeraCryptCipherChain.camelliaSerpent => 'camellia_serpent',
      ToolboxVeraCryptCipherChain.kuznyechikAes => 'kuznyechik_aes',
      ToolboxVeraCryptCipherChain.kuznyechikSerpentCamellia =>
        'kuznyechik_serpent_camellia',
    };
  }

  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptCipherChain.aes => 'toolbox.crypto.veracrypt.cipher.aes',
      ToolboxVeraCryptCipherChain.serpent =>
        'toolbox.crypto.veracrypt.cipher.serpent',
      ToolboxVeraCryptCipherChain.twofish =>
        'toolbox.crypto.veracrypt.cipher.twofish',
      ToolboxVeraCryptCipherChain.camellia =>
        'toolbox.crypto.veracrypt.cipher.camellia',
      ToolboxVeraCryptCipherChain.kuznyechik =>
        'toolbox.crypto.veracrypt.cipher.kuznyechik',
      ToolboxVeraCryptCipherChain.aesTwofish =>
        'toolbox.crypto.veracrypt.cipher.aes_twofish',
      ToolboxVeraCryptCipherChain.aesTwofishSerpent =>
        'toolbox.crypto.veracrypt.cipher.aes_twofish_serpent',
      ToolboxVeraCryptCipherChain.serpentAes =>
        'toolbox.crypto.veracrypt.cipher.serpent_aes',
      ToolboxVeraCryptCipherChain.serpentTwofishAes =>
        'toolbox.crypto.veracrypt.cipher.serpent_twofish_aes',
      ToolboxVeraCryptCipherChain.twofishSerpent =>
        'toolbox.crypto.veracrypt.cipher.twofish_serpent',
      ToolboxVeraCryptCipherChain.camelliaKuznyechik =>
        'toolbox.crypto.veracrypt.cipher.camellia_kuznyechik',
      ToolboxVeraCryptCipherChain.kuznyechikTwofish =>
        'toolbox.crypto.veracrypt.cipher.kuznyechik_twofish',
      ToolboxVeraCryptCipherChain.camelliaSerpent =>
        'toolbox.crypto.veracrypt.cipher.camellia_serpent',
      ToolboxVeraCryptCipherChain.kuznyechikAes =>
        'toolbox.crypto.veracrypt.cipher.kuznyechik_aes',
      ToolboxVeraCryptCipherChain.kuznyechikSerpentCamellia =>
        'toolbox.crypto.veracrypt.cipher.kuznyechik_serpent_camellia',
    };
  }

  List<ToolboxVeraCryptCipher> get encryptionOrder {
    return switch (this) {
      ToolboxVeraCryptCipherChain.aes => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.aes,
      ],
      ToolboxVeraCryptCipherChain.serpent => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.serpent,
      ],
      ToolboxVeraCryptCipherChain.twofish => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.twofish,
      ],
      ToolboxVeraCryptCipherChain.camellia => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.camellia,
      ],
      ToolboxVeraCryptCipherChain.kuznyechik => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.kuznyechik,
      ],
      ToolboxVeraCryptCipherChain.aesTwofish => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.twofish,
        ToolboxVeraCryptCipher.aes,
      ],
      ToolboxVeraCryptCipherChain.aesTwofishSerpent =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.serpent,
          ToolboxVeraCryptCipher.twofish,
          ToolboxVeraCryptCipher.aes,
        ],
      ToolboxVeraCryptCipherChain.serpentAes => const <ToolboxVeraCryptCipher>[
        ToolboxVeraCryptCipher.aes,
        ToolboxVeraCryptCipher.serpent,
      ],
      ToolboxVeraCryptCipherChain.serpentTwofishAes =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.aes,
          ToolboxVeraCryptCipher.twofish,
          ToolboxVeraCryptCipher.serpent,
        ],
      ToolboxVeraCryptCipherChain.twofishSerpent =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.serpent,
          ToolboxVeraCryptCipher.twofish,
        ],
      ToolboxVeraCryptCipherChain.camelliaKuznyechik =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.kuznyechik,
          ToolboxVeraCryptCipher.camellia,
        ],
      ToolboxVeraCryptCipherChain.kuznyechikTwofish =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.twofish,
          ToolboxVeraCryptCipher.kuznyechik,
        ],
      ToolboxVeraCryptCipherChain.camelliaSerpent =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.serpent,
          ToolboxVeraCryptCipher.camellia,
        ],
      ToolboxVeraCryptCipherChain.kuznyechikAes =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.aes,
          ToolboxVeraCryptCipher.kuznyechik,
        ],
      ToolboxVeraCryptCipherChain.kuznyechikSerpentCamellia =>
        const <ToolboxVeraCryptCipher>[
          ToolboxVeraCryptCipher.camellia,
          ToolboxVeraCryptCipher.serpent,
          ToolboxVeraCryptCipher.kuznyechik,
        ],
    };
  }

  int get primaryKeySize =>
      encryptionOrder.length * VeraCryptCryptoConstants.cipherKeySize;

  int get xtsKeySize => primaryKeySize * 2;
}

typedef ToolboxVeraCryptHeaderPayloadEncryptorForTesting = Uint8List Function(
  Uint8List plaintextPayload,
  Uint8List headerKey,
  ToolboxVeraCryptCipherChain cipherChain,
);

typedef ToolboxVeraCryptSensitiveWipeObserverForTesting = void Function(
  String label,
  Uint8List bytes,
);

class ToolboxVeraCryptDecodedHeader {
  const ToolboxVeraCryptDecodedHeader({
    required this.kdf,
    required this.cipherChain,
    required this.iterations,
    required this.memoryKiB,
    required this.headerVersion,
    required this.requiredProgramVersion,
    required this.hiddenVolume,
    required this.hiddenVolumeSize,
    required this.volumeSize,
    required this.encryptedAreaStart,
    required this.encryptedAreaLength,
    required this.flags,
    required this.sectorSize,
  });

  final ToolboxVeraCryptKdf kdf;
  final ToolboxVeraCryptCipherChain cipherChain;
  final int iterations;
  final int memoryKiB;
  final int headerVersion;
  final int requiredProgramVersion;
  final bool hiddenVolume;
  final int hiddenVolumeSize;
  final int volumeSize;
  final int encryptedAreaStart;
  final int encryptedAreaLength;
  final int flags;
  final int sectorSize;
}
