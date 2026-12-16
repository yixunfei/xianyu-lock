import '../../../core/crypto/crypto_types.dart';

final class FileCryptoAlgorithmChoice {
  const FileCryptoAlgorithmChoice({
    required this.value,
    required this.labelKey,
  });

  final ToolboxCryptoAlgorithm value;
  final String labelKey;
}

enum FileCryptoDerivedKeyMaterialChoice { bits128, bits256, bits512, custom }

extension FileCryptoDerivedKeyMaterialChoiceInfo
    on FileCryptoDerivedKeyMaterialChoice {
  int? get presetBits => switch (this) {
    FileCryptoDerivedKeyMaterialChoice.bits128 => 128,
    FileCryptoDerivedKeyMaterialChoice.bits256 => 256,
    FileCryptoDerivedKeyMaterialChoice.bits512 => 512,
    FileCryptoDerivedKeyMaterialChoice.custom => null,
  };

  String get labelKey => switch (this) {
    FileCryptoDerivedKeyMaterialChoice.bits128 =>
      'toolbox.crypto.file.derived_key_material.128',
    FileCryptoDerivedKeyMaterialChoice.bits256 =>
      'toolbox.crypto.file.derived_key_material.256',
    FileCryptoDerivedKeyMaterialChoice.bits512 =>
      'toolbox.crypto.file.derived_key_material.512',
    FileCryptoDerivedKeyMaterialChoice.custom =>
      'toolbox.crypto.file.derived_key_material.custom',
  };
}

const List<FileCryptoAlgorithmChoice> fileCryptoAlgorithmChoices =
    <FileCryptoAlgorithmChoice>[
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.xchacha20Poly1305,
        labelKey: 'toolbox.crypto.algorithm.xchacha20_poly1305',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesGcm,
        labelKey: 'toolbox.crypto.algorithm.aes_gcm',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.twofishGcm,
        labelKey: 'toolbox.crypto.algorithm.twofish_gcm',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.camelliaGcm,
        labelKey: 'toolbox.crypto.algorithm.camellia_gcm',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.serpentGcm,
        labelKey: 'toolbox.crypto.algorithm.serpent_gcm',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.kuznyechikGcm,
        labelKey: 'toolbox.crypto.algorithm.kuznyechik_gcm',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.sm4Gcm,
        labelKey: 'toolbox.crypto.algorithm.sm4_gcm',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesXchacha20Poly1305,
        labelKey: 'toolbox.crypto.algorithm.aes_xchacha20',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesTwofishGcm,
        labelKey: 'toolbox.crypto.algorithm.aes_twofish',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesCamelliaGcm,
        labelKey: 'toolbox.crypto.algorithm.aes_camellia',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm,
        labelKey: 'toolbox.crypto.algorithm.aes_twofish_camellia',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm,
        labelKey: 'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm,
        labelKey: 'toolbox.crypto.algorithm.full_five_cascade',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesSm4Gcm,
        labelKey: 'toolbox.crypto.algorithm.aes_sm4',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm,
        labelKey: 'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm,
        labelKey: 'toolbox.crypto.algorithm.full_six_cascade',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm
            .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm,
        labelKey: 'toolbox.crypto.algorithm.full_seven_cascade',
      ),
      FileCryptoAlgorithmChoice(
        value: ToolboxCryptoAlgorithm.customCascade,
        labelKey: 'toolbox.crypto.algorithm.custom_cascade',
      ),
    ];

const List<ToolboxCryptoCascadeCipher> fileCryptoCascadeChoices =
    <ToolboxCryptoCascadeCipher>[
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.xchacha20,
      ToolboxCryptoCascadeCipher.twofish,
      ToolboxCryptoCascadeCipher.camellia,
      ToolboxCryptoCascadeCipher.serpent,
      ToolboxCryptoCascadeCipher.kuznyechik,
      ToolboxCryptoCascadeCipher.sm4,
    ];
