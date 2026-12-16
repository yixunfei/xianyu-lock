import '../../../core/security/opaque_crypto_key.dart';
import '../application/text_steganography_ports.dart';
import 'text_steganography_native.dart';

final class NativeTextSteganographySessionFactory
    implements TextSteganographySessionFactory {
  const NativeTextSteganographySessionFactory();

  @override
  TextSteganographySession create(
    CryptoNativeKeyHandle key,
    TextSteganographyProfileId profile,
  ) {
    return CryptoNativeTextSteganography.createSession(key, profile: profile);
  }
}
