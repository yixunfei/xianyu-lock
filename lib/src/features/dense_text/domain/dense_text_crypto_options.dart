import '../../../core/crypto/crypto_types.dart';

export '../../../core/crypto/crypto_types.dart';

/// The general text-encryption workflow's symmetric algorithms and KDF profiles.
final class DenseTextCryptoOptions {
  const DenseTextCryptoOptions({
    this.algorithm = ToolboxCryptoAlgorithm.aesGcm,
    this.strength = ToolboxCryptoStrength.standard,
    this.mac = ToolboxCryptoMacAlgorithm.sha256,
    this.cascade = const [
      ToolboxCryptoCascadeCipher.aes,
      ToolboxCryptoCascadeCipher.xchacha20,
    ],
  });

  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final ToolboxCryptoMacAlgorithm mac;
  final List<ToolboxCryptoCascadeCipher> cascade;

  DenseTextCryptoOptions copyWith({
    ToolboxCryptoAlgorithm? algorithm,
    ToolboxCryptoStrength? strength,
    ToolboxCryptoMacAlgorithm? mac,
    List<ToolboxCryptoCascadeCipher>? cascade,
  }) => DenseTextCryptoOptions(
    algorithm: algorithm ?? this.algorithm,
    strength: strength ?? this.strength,
    mac: mac ?? this.mac,
    cascade: List.unmodifiable(cascade ?? this.cascade),
  );
}
