import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_tool_widgets.dart';

enum SteganographyWorkspace { steganography, file, hash }

enum SteganographyMode { embed, reveal }

enum SteganographyFileMode { encrypt, decrypt }

const List<CryptoToolOption<ToolboxSteganographyEmbeddingPreference>>
steganographyEmbeddingPreferenceOptions =
    <CryptoToolOption<ToolboxSteganographyEmbeddingPreference>>[
      CryptoToolOption<ToolboxSteganographyEmbeddingPreference>(
        value: ToolboxSteganographyEmbeddingPreference.automatic,
        labelKey: 'toolbox.crypto.stego.embedding_mode_automatic',
      ),
      CryptoToolOption<ToolboxSteganographyEmbeddingPreference>(
        value: ToolboxSteganographyEmbeddingPreference.stealth,
        labelKey: 'toolbox.crypto.stego.embedding_mode_stealth',
      ),
      CryptoToolOption<ToolboxSteganographyEmbeddingPreference>(
        value: ToolboxSteganographyEmbeddingPreference.capacity,
        labelKey: 'toolbox.crypto.stego.embedding_mode_capacity',
      ),
    ];

const List<CryptoToolOption<SteganographyWorkspace>>
steganographyWorkspaceOptions = <CryptoToolOption<SteganographyWorkspace>>[
  CryptoToolOption<SteganographyWorkspace>(
    value: SteganographyWorkspace.steganography,
    labelKey: 'cipher_vault.ui.stego.1cc36bd69b84',
  ),
  CryptoToolOption<SteganographyWorkspace>(
    value: SteganographyWorkspace.file,
    labelKey: 'cipher_vault.literal.steganography.file_225ba0',
  ),
  CryptoToolOption<SteganographyWorkspace>(
    value: SteganographyWorkspace.hash,
    labelKey: 'cipher_vault.ui.hash.c499c69bcca6',
  ),
];

const List<CryptoToolOption<ToolboxCryptoHashAlgorithm>>
steganographyHashAlgorithmOptions =
    <CryptoToolOption<ToolboxCryptoHashAlgorithm>>[
      CryptoToolOption<ToolboxCryptoHashAlgorithm>(
        value: ToolboxCryptoHashAlgorithm.sha256,
        labelKey: 'cipher_vault.literal.crypto_service.sha_256_8104c0',
      ),
      CryptoToolOption<ToolboxCryptoHashAlgorithm>(
        value: ToolboxCryptoHashAlgorithm.sha512,
        labelKey: 'cipher_vault.literal.crypto_service.sha_512_746cf7',
      ),
      CryptoToolOption<ToolboxCryptoHashAlgorithm>(
        value: ToolboxCryptoHashAlgorithm.sha3_256,
        labelKey: 'cipher_vault.literal.crypto_service.sha3_256_226282',
      ),
      CryptoToolOption<ToolboxCryptoHashAlgorithm>(
        value: ToolboxCryptoHashAlgorithm.blake2b256,
        labelKey: 'cipher_vault.literal.steganography.blake2b_533777',
      ),
      CryptoToolOption<ToolboxCryptoHashAlgorithm>(
        value: ToolboxCryptoHashAlgorithm.whirlpool,
        labelKey: 'cipher_vault.literal.crypto_service.whirlpool_b998b2',
      ),
      CryptoToolOption<ToolboxCryptoHashAlgorithm>(
        value: ToolboxCryptoHashAlgorithm.sm3,
        labelKey: 'toolbox.crypto.hash.algorithm.sm3',
      ),
    ];

const List<CryptoToolOption<ToolboxSteganographyMediaKind>>
steganographyMediaKindOptions =
    <CryptoToolOption<ToolboxSteganographyMediaKind>>[
      CryptoToolOption<ToolboxSteganographyMediaKind>(
        value: ToolboxSteganographyMediaKind.image,
        labelKey: 'cipher_vault.ui.image.baebdc30e7e4',
      ),
      CryptoToolOption<ToolboxSteganographyMediaKind>(
        value: ToolboxSteganographyMediaKind.audio,
        labelKey: 'cipher_vault.ui.audio.253158c06f3c',
      ),
      CryptoToolOption<ToolboxSteganographyMediaKind>(
        value: ToolboxSteganographyMediaKind.video,
        labelKey: 'cipher_vault.ui.video.2074eae3b2ea',
      ),
    ];

const List<CryptoToolOption<ToolboxCryptoAlgorithm>>
steganographyEncryptionOptions = <CryptoToolOption<ToolboxCryptoAlgorithm>>[
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.xchacha20Poly1305,
    labelKey: 'toolbox.crypto.algorithm.xchacha20_poly1305',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesGcm,
    labelKey: 'cipher_vault.literal.steganography.aes_strong_4821e8',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.twofishGcm,
    labelKey: 'cipher_vault.literal.steganography.twofish_strong_f62d39',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.camelliaGcm,
    labelKey: 'cipher_vault.literal.steganography.camellia_strong_9da626',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.serpentGcm,
    labelKey: 'toolbox.crypto.algorithm.serpent_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.kuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.kuznyechik_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.sm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.sm4_gcm',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesXchacha20Poly1305,
    labelKey: 'toolbox.crypto.algorithm.aes_xchacha20',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishGcm,
    labelKey: 'cipher_vault.literal.steganography.aes_twofish_strong_ebec16',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesCamelliaGcm,
    labelKey: 'cipher_vault.literal.steganography.aes_camellia_strong_12afe9',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm,
    labelKey: 'cipher_vault.literal.steganography.triple_strong_b76cc2',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.full_five_cascade',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesSm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.aes_sm4',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm,
    labelKey: 'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.full_six_cascade',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm
        .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm,
    labelKey: 'toolbox.crypto.algorithm.full_seven_cascade',
  ),
  CryptoToolOption<ToolboxCryptoAlgorithm>(
    value: ToolboxCryptoAlgorithm.customCascade,
    labelKey: 'cipher_vault.literal.steganography.custom_strong_634ee4',
  ),
];

const List<CryptoToolOption<ToolboxCryptoStrength>>
steganographyStrengthOptions = <CryptoToolOption<ToolboxCryptoStrength>>[
  CryptoToolOption<ToolboxCryptoStrength>(
    value: ToolboxCryptoStrength.standard,
    labelKey: 'cipher_vault.literal.steganography.standard_2_16_213606',
  ),
  CryptoToolOption<ToolboxCryptoStrength>(
    value: ToolboxCryptoStrength.strong,
    labelKey: 'cipher_vault.literal.steganography.strong_2_17_b7753b',
  ),
  CryptoToolOption<ToolboxCryptoStrength>(
    value: ToolboxCryptoStrength.extreme,
    labelKey: 'cipher_vault.literal.steganography.extreme_2_18_2a2353',
  ),
];

const List<CryptoToolOption<ToolboxCryptoKeyBits>> steganographyKeyBitsOptions =
    <CryptoToolOption<ToolboxCryptoKeyBits>>[
      CryptoToolOption<ToolboxCryptoKeyBits>(
        value: ToolboxCryptoKeyBits.bits256,
        labelKey: 'cipher_vault.literal.steganography.256_bit_374d7d',
      ),
    ];

const List<CryptoToolOption<ToolboxCryptoMacAlgorithm>>
steganographyMacOptions = <CryptoToolOption<ToolboxCryptoMacAlgorithm>>[
  CryptoToolOption<ToolboxCryptoMacAlgorithm>(
    value: ToolboxCryptoMacAlgorithm.sha256,
    labelKey: 'cipher_vault.literal.crypto_service.sha_256_8104c0',
  ),
  CryptoToolOption<ToolboxCryptoMacAlgorithm>(
    value: ToolboxCryptoMacAlgorithm.whirlpool,
    labelKey: 'cipher_vault.literal.crypto_service.whirlpool_b998b2',
  ),
  CryptoToolOption<ToolboxCryptoMacAlgorithm>(
    value: ToolboxCryptoMacAlgorithm.sm3,
    labelKey: 'toolbox.crypto.mac.sm3',
  ),
];

const List<CryptoToolOption<ToolboxCryptoSignatureMode>>
steganographySignatureOptions = <CryptoToolOption<ToolboxCryptoSignatureMode>>[
  CryptoToolOption<ToolboxCryptoSignatureMode>(
    value: ToolboxCryptoSignatureMode.none,
    labelKey: 'toolbox.crypto.stego.integrity_check_none',
  ),
  CryptoToolOption<ToolboxCryptoSignatureMode>(
    value: ToolboxCryptoSignatureMode.mlDsa65,
    labelKey: 'toolbox.crypto.asymmetric.algorithm.ml_dsa_65',
  ),
  CryptoToolOption<ToolboxCryptoSignatureMode>(
    value: ToolboxCryptoSignatureMode.ecdsaSha256,
    labelKey: 'toolbox.crypto.stego.integrity_check_ecdsa',
  ),
];

const List<CryptoToolOption<ToolboxSteganographyCarrierProtectionMode>>
steganographyCarrierProtectionOptions =
    <CryptoToolOption<ToolboxSteganographyCarrierProtectionMode>>[
      CryptoToolOption<ToolboxSteganographyCarrierProtectionMode>(
        value: ToolboxSteganographyCarrierProtectionMode.deniable,
        labelKey: 'toolbox.crypto.stego.carrier_protection_deniable',
      ),
      CryptoToolOption<ToolboxSteganographyCarrierProtectionMode>(
        value: ToolboxSteganographyCarrierProtectionMode.guarded,
        labelKey: 'toolbox.crypto.stego.carrier_protection_guarded',
      ),
    ];

const List<CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>>
steganographyLocatorAlgorithmOptions =
    <CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>>[
      CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>(
        value: ToolboxSteganographyLocatorAlgorithm.sha256,
        labelKey: 'cipher_vault.literal.crypto_service.sha_256_8104c0',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>(
        value: ToolboxSteganographyLocatorAlgorithm.sha512,
        labelKey: 'cipher_vault.literal.crypto_service.sha_512_746cf7',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>(
        value: ToolboxSteganographyLocatorAlgorithm.sm3,
        labelKey: 'toolbox.crypto.hash.algorithm.sm3',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>(
        value: ToolboxSteganographyLocatorAlgorithm.sha256Sm3,
        labelKey: 'toolbox.crypto.stego.locator.sha256_sm3',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>(
        value: ToolboxSteganographyLocatorAlgorithm.sha512Sm3,
        labelKey: 'toolbox.crypto.stego.locator.sha512_sm3',
      ),
      CryptoToolOption<ToolboxSteganographyLocatorAlgorithm>(
        value: ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3,
        labelKey: 'toolbox.crypto.stego.locator.sha256_sha512_sm3',
      ),
    ];
