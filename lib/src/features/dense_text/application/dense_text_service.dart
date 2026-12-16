import '../../../core/security/opaque_crypto_key.dart';
import '../domain/dense_text_models.dart';
import '../domain/dense_text_crypto_options.dart';

abstract interface class DenseTextService {
  Future<DenseTextResult> transform({
    required DenseTextOperation operation,
    required String input,
    required String cover,
    required DenseTextEncoding encoding,
    CryptoNativeCredentialHandle? credential,
    DenseTextCryptoOptions options = const DenseTextCryptoOptions(),
  });
}
