import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../domain/dense_text_crypto_options.dart';
import '../domain/dense_text_models.dart';

/// An adapter to the shared CVTENC01 service, not a second crypto format.
abstract final class DenseTextEnvelope {
  static Uint8List seal(
    Uint8List plaintext,
    CryptoNativeCredentialHandle credential, {
    DenseTextCryptoOptions options = const DenseTextCryptoOptions(),
  }) {
    if (plaintext.isEmpty || plaintext.length > DenseTextLimits.payloadBytes) {
      throw const DenseTextException(DenseTextFailure.tooLarge);
    }
    final result = ToolboxCryptoService().encryptBytes(
      plainBytes: plaintext,
      credential: credential,
      algorithm: options.algorithm,
      strength: options.strength,
      macAlgorithm: options.mac,
      cascade: options.algorithm == ToolboxCryptoAlgorithm.customCascade
          ? options.cascade
          : null,
    );
    try {
      validateSize(result.envelopeBytes);
      return result.envelopeBytes;
    } finally {
      wipeSensitiveBytes(result.cipherBytes);
    }
  }

  static void validateSize(Uint8List envelope) {
    if (envelope.isEmpty || envelope.length > DenseTextLimits.envelopeBytes) {
      throw const DenseTextException(DenseTextFailure.tooLarge);
    }
  }

  static ToolboxCryptoKdfResourceEstimate inspect(Uint8List envelope) {
    validateSize(envelope);
    try {
      final cost = ToolboxCryptoService().inspectEnvelopeKdfResource(envelope);
      // Only the three existing app profiles are admitted, before any KDF work.
      final known = ToolboxCryptoStrength.values.any(
        (strength) =>
            strength.argon2MemoryKib == cost.memoryKib &&
            strength.argon2Iterations == cost.iterations &&
            strength.argon2Parallelism == cost.parallelism,
      );
      if (!known) throw const DenseTextException(DenseTextFailure.malformed);
      return cost;
    } on ToolboxCryptoException {
      throw const DenseTextException(DenseTextFailure.malformed);
    }
  }

  static Uint8List open(
    Uint8List envelope,
    CryptoNativeCredentialHandle credential, {
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
  }) {
    inspect(envelope);
    final result = ToolboxCryptoService().decryptBytes(
      envelopeBytes: envelope,
      credential: credential,
      confirmedKdfCost: confirmedKdfCost,
    );
    if (result.plainBytes.length > DenseTextLimits.payloadBytes) {
      wipeSensitiveBytes(result.plainBytes);
      throw const DenseTextException(DenseTextFailure.tooLarge);
    }
    return result.plainBytes;
  }
}
