import '../../../services/crypto_native/crypto_native_sha256.dart';
import '../domain/steganography_models.dart';

extension ToolboxSteganographyFingerprintVerification
    on ToolboxSteganographyCarrierFingerprint {
  bool matchesBytes(List<int> bytes) {
    return byteLength == bytes.length &&
        sha256Hex == sha256.convert(bytes).toString();
  }
}
