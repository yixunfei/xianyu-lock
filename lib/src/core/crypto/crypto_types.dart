enum ToolboxCryptoAlgorithm {
  aesGcm,
  xchacha20Poly1305,
  camelliaGcm,
  twofishGcm,
  serpentGcm,
  kuznyechikGcm,
  aesXchacha20Poly1305,
  aesTwofishGcm,
  aesCamelliaGcm,
  aesTwofishCamelliaGcm,
  aesSerpentKuznyechikGcm,
  aesTwofishCamelliaSerpentKuznyechikGcm,
  customCascade,
  sm4Gcm,
  aesSm4Gcm,
  sm4SerpentKuznyechikGcm,
  aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
  aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm,
}

extension ToolboxCryptoAlgorithmInfo on ToolboxCryptoAlgorithm {
  String get id {
    return switch (this) {
      ToolboxCryptoAlgorithm.aesGcm => 'aes_gcm',
      ToolboxCryptoAlgorithm.xchacha20Poly1305 => 'xchacha20_poly1305',
      ToolboxCryptoAlgorithm.camelliaGcm => 'camellia_gcm',
      ToolboxCryptoAlgorithm.twofishGcm => 'twofish_gcm',
      ToolboxCryptoAlgorithm.serpentGcm => 'serpent_gcm',
      ToolboxCryptoAlgorithm.kuznyechikGcm => 'kuznyechik_gcm',
      ToolboxCryptoAlgorithm.aesXchacha20Poly1305 => 'aes_xchacha20_poly1305',
      ToolboxCryptoAlgorithm.aesTwofishGcm => 'aes_twofish_gcm',
      ToolboxCryptoAlgorithm.aesCamelliaGcm => 'aes_camellia_gcm',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm =>
        'aes_twofish_camellia_gcm',
      ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm =>
        'aes_serpent_kuznyechik_gcm',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm =>
        'aes_twofish_camellia_serpent_kuznyechik_gcm',
      ToolboxCryptoAlgorithm.customCascade => 'custom_cascade',
      ToolboxCryptoAlgorithm.sm4Gcm => 'sm4_gcm',
      ToolboxCryptoAlgorithm.aesSm4Gcm => 'aes_sm4_gcm',
      ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm =>
        'sm4_serpent_kuznyechik_gcm',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm =>
        'aes_twofish_camellia_serpent_kuznyechik_sm4_gcm',
      ToolboxCryptoAlgorithm
          .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm =>
        'aes_xchacha20_twofish_camellia_serpent_kuznyechik_sm4_gcm',
    };
  }

  String get label {
    return switch (this) {
      ToolboxCryptoAlgorithm.aesGcm => 'AES-GCM',
      ToolboxCryptoAlgorithm.xchacha20Poly1305 => 'XChaCha20-Poly1305',
      ToolboxCryptoAlgorithm.camelliaGcm => 'Camellia-GCM',
      ToolboxCryptoAlgorithm.twofishGcm => 'Twofish-GCM',
      ToolboxCryptoAlgorithm.serpentGcm => 'Serpent-GCM',
      ToolboxCryptoAlgorithm.kuznyechikGcm => 'Kuznyechik-GCM',
      ToolboxCryptoAlgorithm.aesXchacha20Poly1305 => 'AES + XChaCha20',
      ToolboxCryptoAlgorithm.aesTwofishGcm => 'AES + Twofish',
      ToolboxCryptoAlgorithm.aesCamelliaGcm => 'AES + Camellia',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm =>
        'AES + Twofish + Camellia',
      ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm =>
        'AES + Serpent + Kuznyechik',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm =>
        'AES + Twofish + Camellia + Serpent + Kuznyechik',
      ToolboxCryptoAlgorithm.customCascade => 'Custom cascade',
      ToolboxCryptoAlgorithm.sm4Gcm => 'SM4-GCM',
      ToolboxCryptoAlgorithm.aesSm4Gcm => 'AES + SM4',
      ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm =>
        'SM4 + Serpent + Kuznyechik',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm =>
        'AES + Twofish + Camellia + Serpent + Kuznyechik + SM4',
      ToolboxCryptoAlgorithm
          .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm =>
        'AES + XChaCha20 + Twofish + Camellia + Serpent + Kuznyechik + SM4',
    };
  }

  bool get requiresSecret => true;

  bool get isAuthenticatedEncryption => true;

  bool get isAvailable => true;

  /// Total key material used by the predefined suite at its default strength.
  ///
  /// Custom cascades are configured separately and therefore expose one
  /// 256-bit default stage rather than a fabricated aggregate.
  int get defaultKeyBits => this == ToolboxCryptoAlgorithm.customCascade
      ? 256
      : predefinedStages.fold<int>(0, (total, stage) => total + stage.keyBits);

  /// Canonical ordered stages for every predefined suite.
  List<ToolboxCryptoCascadeCipher> get predefinedStages => switch (this) {
    ToolboxCryptoAlgorithm.aesGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.aes,
    ],
    ToolboxCryptoAlgorithm.xchacha20Poly1305 =>
      const <ToolboxCryptoCascadeCipher>[ToolboxCryptoCascadeCipher.xchacha20],
    ToolboxCryptoAlgorithm.camelliaGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.camellia,
    ],
    ToolboxCryptoAlgorithm.twofishGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.twofish,
    ],
    ToolboxCryptoAlgorithm.serpentGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.serpent,
    ],
    ToolboxCryptoAlgorithm.kuznyechikGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.kuznyechik,
    ],
    ToolboxCryptoAlgorithm.aesXchacha20Poly1305 =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.xchacha20,
      ],
    ToolboxCryptoAlgorithm.aesTwofishGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.twofish,
    ],
    ToolboxCryptoAlgorithm.aesCamelliaGcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.camellia,
    ],
    ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
      ],
    ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
      ],
    ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
      ],
    ToolboxCryptoAlgorithm.customCascade =>
      const <ToolboxCryptoCascadeCipher>[],
    ToolboxCryptoAlgorithm.sm4Gcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.sm4,
    ],
    ToolboxCryptoAlgorithm.aesSm4Gcm => const <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.sm4,
    ],
    ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.sm4,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
      ],
    ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
        ToolboxCryptoCascadeCipher.sm4,
      ],
    ToolboxCryptoAlgorithm.aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm =>
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.xchacha20,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.camellia,
        ToolboxCryptoCascadeCipher.serpent,
        ToolboxCryptoCascadeCipher.kuznyechik,
        ToolboxCryptoCascadeCipher.sm4,
      ],
  };
}

enum ToolboxCryptoCascadeCipher {
  aes,
  xchacha20,
  twofish,
  camellia,
  serpent,
  kuznyechik,
  sm4,
}

extension ToolboxCryptoCascadeCipherInfo on ToolboxCryptoCascadeCipher {
  String get id {
    return switch (this) {
      ToolboxCryptoCascadeCipher.aes => 'aes_gcm',
      ToolboxCryptoCascadeCipher.xchacha20 => 'xchacha20_poly1305',
      ToolboxCryptoCascadeCipher.twofish => 'twofish_gcm',
      ToolboxCryptoCascadeCipher.camellia => 'camellia_gcm',
      ToolboxCryptoCascadeCipher.serpent => 'serpent_gcm',
      ToolboxCryptoCascadeCipher.kuznyechik => 'kuznyechik_gcm',
      ToolboxCryptoCascadeCipher.sm4 => 'sm4_gcm',
    };
  }

  String get label {
    return switch (this) {
      ToolboxCryptoCascadeCipher.aes => 'AES-GCM',
      ToolboxCryptoCascadeCipher.xchacha20 => 'XChaCha20-Poly1305',
      ToolboxCryptoCascadeCipher.twofish => 'Twofish-GCM',
      ToolboxCryptoCascadeCipher.camellia => 'Camellia-GCM',
      ToolboxCryptoCascadeCipher.serpent => 'Serpent-GCM',
      ToolboxCryptoCascadeCipher.kuznyechik => 'Kuznyechik-GCM',
      ToolboxCryptoCascadeCipher.sm4 => 'SM4-GCM',
    };
  }

  int get keyBits => this == ToolboxCryptoCascadeCipher.sm4 ? 128 : 256;

  int get keyBytes => keyBits ~/ 8;

  int get nonceBytes => this == ToolboxCryptoCascadeCipher.xchacha20 ? 24 : 12;

  int get wireCode => switch (this) {
    ToolboxCryptoCascadeCipher.aes => 1,
    ToolboxCryptoCascadeCipher.xchacha20 => 2,
    ToolboxCryptoCascadeCipher.twofish => 3,
    ToolboxCryptoCascadeCipher.camellia => 4,
    ToolboxCryptoCascadeCipher.serpent => 5,
    ToolboxCryptoCascadeCipher.kuznyechik => 6,
    ToolboxCryptoCascadeCipher.sm4 => 7,
  };
}

ToolboxCryptoCascadeCipher? toolboxCryptoCascadeCipherFromWireCode(int code) {
  for (final cipher in ToolboxCryptoCascadeCipher.values) {
    if (cipher.wireCode == code) {
      return cipher;
    }
  }
  return null;
}

enum ToolboxCryptoKeyBits { bits256, bits512, bits1024, bits2048, bits4096 }

extension ToolboxCryptoKeyBitsInfo on ToolboxCryptoKeyBits {
  String get id {
    return switch (this) {
      ToolboxCryptoKeyBits.bits256 => '256',
      ToolboxCryptoKeyBits.bits512 => '512',
      ToolboxCryptoKeyBits.bits1024 => '1024',
      ToolboxCryptoKeyBits.bits2048 => '2048',
      ToolboxCryptoKeyBits.bits4096 => '4096',
    };
  }

  int get bits {
    return switch (this) {
      ToolboxCryptoKeyBits.bits256 => 256,
      ToolboxCryptoKeyBits.bits512 => 512,
      ToolboxCryptoKeyBits.bits1024 => 1024,
      ToolboxCryptoKeyBits.bits2048 => 2048,
      ToolboxCryptoKeyBits.bits4096 => 4096,
    };
  }

  int get bytes => bits ~/ 8;
}

enum ManagedSignaturePurpose { message, envelope }

enum ToolboxCryptoSignatureMode { none, mlDsa65, ecdsaSha256, sm2Sm3 }

extension ToolboxCryptoSignatureModeInfo on ToolboxCryptoSignatureMode {
  String get id {
    return switch (this) {
      ToolboxCryptoSignatureMode.none => 'none',
      ToolboxCryptoSignatureMode.mlDsa65 => 'ml_dsa_65',
      ToolboxCryptoSignatureMode.ecdsaSha256 => 'ecdsa_sha256',
      ToolboxCryptoSignatureMode.sm2Sm3 => 'sm2_sm3',
    };
  }

  String get label {
    return switch (this) {
      ToolboxCryptoSignatureMode.none => 'No signature',
      ToolboxCryptoSignatureMode.mlDsa65 => 'Managed-key ML-DSA-65 signature',
      ToolboxCryptoSignatureMode.ecdsaSha256 => 'Managed-key ECDSA signature',
      ToolboxCryptoSignatureMode.sm2Sm3 => 'Managed-key SM2/SM3 signature',
    };
  }
}

enum ToolboxCryptoMacAlgorithm { sha256, whirlpool, sm3 }

extension ToolboxCryptoMacAlgorithmInfo on ToolboxCryptoMacAlgorithm {
  String get id {
    return switch (this) {
      ToolboxCryptoMacAlgorithm.sha256 => 'sha256',
      ToolboxCryptoMacAlgorithm.whirlpool => 'whirlpool',
      ToolboxCryptoMacAlgorithm.sm3 => 'sm3',
    };
  }
}

enum ToolboxCryptoStrength { standard, strong, extreme }

extension ToolboxCryptoStrengthInfo on ToolboxCryptoStrength {
  String get id {
    return switch (this) {
      ToolboxCryptoStrength.standard => 'standard',
      ToolboxCryptoStrength.strong => 'strong',
      ToolboxCryptoStrength.extreme => 'extreme',
    };
  }

  String get label {
    return switch (this) {
      ToolboxCryptoStrength.standard => 'Standard',
      ToolboxCryptoStrength.strong => 'Strong',
      ToolboxCryptoStrength.extreme => 'Extreme',
    };
  }

  int get argon2MemoryKib {
    return switch (this) {
      ToolboxCryptoStrength.standard => 64 * 1024,
      ToolboxCryptoStrength.strong => 128 * 1024,
      ToolboxCryptoStrength.extreme => 256 * 1024,
    };
  }

  int get argon2Iterations {
    return switch (this) {
      ToolboxCryptoStrength.standard => 3,
      ToolboxCryptoStrength.strong => 3,
      ToolboxCryptoStrength.extreme => 4,
    };
  }

  int get argon2Parallelism {
    return switch (this) {
      ToolboxCryptoStrength.standard => 1,
      ToolboxCryptoStrength.strong => 2,
      ToolboxCryptoStrength.extreme => 4,
    };
  }

  /// Argon2id's configured total memory working set. The value is total across
  /// all lanes; parallelism does not multiply this reservation.
  int get argon2WorkingMemoryBytes => argon2MemoryKib * 1024;
}

enum ToolboxCryptoHashAlgorithm {
  md5,
  sha1,
  sha256,
  sha512,
  sha3_256,
  sha3_512,
  blake2b256,
  blake2b512,
  whirlpool,
  sm3,
}

extension ToolboxCryptoHashAlgorithmInfo on ToolboxCryptoHashAlgorithm {
  String get id {
    return switch (this) {
      ToolboxCryptoHashAlgorithm.md5 => 'md5',
      ToolboxCryptoHashAlgorithm.sha1 => 'sha1',
      ToolboxCryptoHashAlgorithm.sha256 => 'sha256',
      ToolboxCryptoHashAlgorithm.sha512 => 'sha512',
      ToolboxCryptoHashAlgorithm.sha3_256 => 'sha3_256',
      ToolboxCryptoHashAlgorithm.sha3_512 => 'sha3_512',
      ToolboxCryptoHashAlgorithm.blake2b256 => 'blake2b_256',
      ToolboxCryptoHashAlgorithm.blake2b512 => 'blake2b_512',
      ToolboxCryptoHashAlgorithm.whirlpool => 'whirlpool',
      ToolboxCryptoHashAlgorithm.sm3 => 'sm3',
    };
  }

  String get label {
    return switch (this) {
      ToolboxCryptoHashAlgorithm.md5 => 'MD5',
      ToolboxCryptoHashAlgorithm.sha1 => 'SHA-1',
      ToolboxCryptoHashAlgorithm.sha256 => 'SHA-256',
      ToolboxCryptoHashAlgorithm.sha512 => 'SHA-512',
      ToolboxCryptoHashAlgorithm.sha3_256 => 'SHA3-256',
      ToolboxCryptoHashAlgorithm.sha3_512 => 'SHA3-512',
      ToolboxCryptoHashAlgorithm.blake2b256 => 'BLAKE2b-256',
      ToolboxCryptoHashAlgorithm.blake2b512 => 'BLAKE2b-512',
      ToolboxCryptoHashAlgorithm.whirlpool => 'Whirlpool',
      ToolboxCryptoHashAlgorithm.sm3 => 'SM3',
    };
  }
}

enum ToolboxCryptoAsymmetricAlgorithm {
  mlDsa65,
  ec,
  sm2;

  bool get supportsRecipient => switch (this) {
    ec || sm2 => true,
    mlDsa65 => false,
  };

  // Source aliases keep test/build integrations compiling while wire ids and
  // parsers accept only the new algorithm-family values.
  @Deprecated('Use ec with an explicit standard curve.')
  static const ecP256 = ec;
  @Deprecated('Use sm2.')
  static const sm2P256v1 = sm2;
}

extension ToolboxCryptoAsymmetricAlgorithmInfo
    on ToolboxCryptoAsymmetricAlgorithm {
  String get id {
    return switch (this) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 => 'ml_dsa_65',
      ToolboxCryptoAsymmetricAlgorithm.ec => 'ec',
      ToolboxCryptoAsymmetricAlgorithm.sm2 => 'sm2',
    };
  }

  String get label {
    return switch (this) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 => 'ML-DSA-65',
      ToolboxCryptoAsymmetricAlgorithm.ec => 'ECC',
      ToolboxCryptoAsymmetricAlgorithm.sm2 => 'SM2',
    };
  }
}

enum ToolboxCryptoEcCurve { p256, p384, p521, sm2p256v1 }

extension ToolboxCryptoEcCurveInfo on ToolboxCryptoEcCurve {
  String get id => switch (this) {
    ToolboxCryptoEcCurve.p256 => 'P-256',
    ToolboxCryptoEcCurve.p384 => 'P-384',
    ToolboxCryptoEcCurve.p521 => 'P-521',
    ToolboxCryptoEcCurve.sm2p256v1 => 'SM2P256V1',
  };

  String get domainName => switch (this) {
    ToolboxCryptoEcCurve.p256 => 'secp256r1',
    ToolboxCryptoEcCurve.p384 => 'secp384r1',
    ToolboxCryptoEcCurve.p521 => 'secp521r1',
    ToolboxCryptoEcCurve.sm2p256v1 => 'sm2p256v1',
  };

  int get bits => switch (this) {
    ToolboxCryptoEcCurve.p256 || ToolboxCryptoEcCurve.sm2p256v1 => 256,
    ToolboxCryptoEcCurve.p384 => 384,
    ToolboxCryptoEcCurve.p521 => 521,
  };
}

class ToolboxCryptoException implements Exception {
  const ToolboxCryptoException(this.message);

  final String message;

  @override
  String toString() => message;
}

/// Stable authentication/tag failure used by destructive-attempt policies.
///
/// The same failure intentionally covers an incorrect credential and damage
/// to authenticated ciphertext when those cases cannot be distinguished
/// without creating an oracle. Format, I/O, resource, signature, cancellation,
/// and post-decrypt transcript failures must use other exception types.
class ToolboxCryptoAuthenticationException extends ToolboxCryptoException {
  const ToolboxCryptoAuthenticationException()
    : super('Passphrase mismatch or payload is damaged.');
}
