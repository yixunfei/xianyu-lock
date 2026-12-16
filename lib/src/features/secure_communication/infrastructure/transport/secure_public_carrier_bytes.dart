import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:crypto/crypto.dart' as crypto;

import '../../application/secure_artifact_composition.dart';

/// The current carrier engines use byte buffers. Keep this route below their
/// general media limit until a streaming carrier contract is available.
abstract final class SecurePublicCarrierBytes {
  static const maximumBytes = 32 * 1024 * 1024;

  static Uint8List require(Object carrier, {int maximum = maximumBytes}) {
    if (carrier is! Uint8List || carrier.isEmpty || carrier.length > maximum) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.invalidRequest,
      );
    }
    return carrier;
  }

  static void dispose(Object carrier) {
    if (carrier is Uint8List) wipeSensitiveListBestEffort(carrier);
  }
}

final class SecurePublicCarrierFingerprint
    implements SecureArtifactCarrierFingerprintPort {
  const SecurePublicCarrierFingerprint();

  @override
  Future<Uint8List> fingerprint(Object carrier) async => Uint8List.fromList(
    crypto.sha256.convert(SecurePublicCarrierBytes.require(carrier)).bytes,
  );
}
