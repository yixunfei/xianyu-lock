import '../core/crypto/crypto_types.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_base.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_contracts.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_decrypt.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_encrypt.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_foundation.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_hash_asymmetric.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_inspection.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_key_bundle.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_key_files.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_opaque_envelope.dart';
import '../features/crypto_tools/infrastructure/service/crypto_service_policy.dart';

export '../core/crypto/crypto_input_validation.dart';
export '../core/crypto/crypto_types.dart';
export '../features/crypto_tools/domain/asymmetric_crypto_models.dart';
export '../features/crypto_tools/domain/asymmetric_key_repository_models.dart';
export '../features/file_crypto/application/file_crypto_stream_contracts.dart';
export '../features/crypto_tools/infrastructure/service/crypto_service_contracts.dart';

class ToolboxCryptoService extends CryptoServiceBase
    with
        CryptoServiceFoundation,
        CryptoServicePolicy,
        CryptoServiceKeyBundle,
        CryptoServiceOpaqueEnvelope,
        CryptoServiceInspection,
        CryptoServiceEncrypt,
        CryptoServiceDecrypt,
        CryptoServiceHashAsymmetric,
        CryptoServiceKeyFiles {
  ToolboxCryptoService({
    super.onArgon2idInvocation,
    super.onKeyFileBundleAllocation,
    super.onSensitiveBytesWiped,
  });

  static const int formatVersion = cryptoFormatVersion;
  static const int maxSm2PlainBytes = cryptoMaxSm2PlainBytes;
  static const int maxPlainBytes = cryptoMaxPlainBytes;
  static const int maxCipherBytes = cryptoMaxCipherBytes;
  static const int maxEnvelopeBytes = cryptoMaxEnvelopeBytes;
  static const int maxAdditionalAuthenticatedDataBytes =
      cryptoMaxAdditionalAuthenticatedDataBytes;
  static const int maxPassphraseUtf8Bytes = cryptoMaxPassphraseUtf8Bytes;
  static const int maxDerivationSaltUtf8Bytes =
      cryptoMaxDerivationSaltUtf8Bytes;
  static const int minKeyFileBytes = cryptoMinKeyFileBytes;
  static const int maxKeyFileBytes = cryptoMaxKeyFileBytes;
  static const int maxCombinedKeyFileCount = cryptoMaxCombinedKeyFileCount;
  static const int maxKeyFileNameCodeUnits = cryptoMaxKeyFileNameCodeUnits;
  static const int maxKeyFileNameUtf8Bytes = cryptoMaxKeyFileNameUtf8Bytes;
  static const int minDerivationSaltLength = cryptoMinDerivationSaltLength;
  static const int maxCombinedKeyFileBytes = cryptoMaxCombinedKeyFileBytes;
  static const int maxCombinedKeyFileMetadataBytes =
      cryptoMaxCombinedKeyFileMetadataBytes;
  static const int maxCombinedKeyFileCanonicalBytes =
      cryptoMaxCombinedKeyFileCanonicalBytes;
  static const int combinedKeyFileDigestBytes =
      cryptoCombinedKeyFileDigestBytes;
  static const int maxAsymmetricJsonCharacters =
      cryptoMaxAsymmetricJsonCharacters;
  static const int maxAsymmetricJsonUtf8Bytes =
      cryptoMaxAsymmetricJsonUtf8Bytes;
  static const int maxAsymmetricTextUtf8Bytes =
      cryptoMaxAsymmetricTextUtf8Bytes;

  static int validateDerivationSaltResource(String value) =>
      cryptoValidateDerivationSaltResource(value);
  static int validateKeyFileNameResource(
    String value, {
    int maximumCodeUnits = maxKeyFileNameCodeUnits,
    int maximumUtf8Bytes = maxKeyFileNameUtf8Bytes,
  }) => cryptoValidateKeyFileNameResource(
    value,
    maximumCodeUnits: maximumCodeUnits,
    maximumUtf8Bytes: maximumUtf8Bytes,
  );
  static int validateAsymmetricTextResource(
    String value, {
    int maximumBytes = maxAsymmetricTextUtf8Bytes,
  }) => cryptoValidateAsymmetricTextResource(value, maximumBytes: maximumBytes);
  static int validateAsymmetricEncryptionPlainTextResource(
    String value, {
    required ToolboxCryptoAsymmetricAlgorithm algorithm,
    int? maximumBytes,
  }) => cryptoValidateAsymmetricEncryptionPlainTextResource(
    value,
    algorithm: algorithm,
    maximumBytes: maximumBytes,
  );
  static int validateAsymmetricJsonResource(
    String value, {
    int maximumCharacters = maxAsymmetricJsonCharacters,
  }) => cryptoValidateAsymmetricJsonResource(
    value,
    maximumCharacters: maximumCharacters,
  );
  static String generateDerivationSaltText() =>
      cryptoGenerateDerivationSaltText();
}
