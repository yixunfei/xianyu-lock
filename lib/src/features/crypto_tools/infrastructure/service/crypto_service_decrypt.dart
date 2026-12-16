import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../recipient_envelope_codec.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_encrypt.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceDecrypt on CryptoServiceEncrypt {
  ToolboxCryptoDecryptResult decryptBytes({
    required Uint8List envelopeBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    Uint8List? additionalAuthenticatedData,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
    String? verificationPublicKeyText,
  }) {
    if (envelopeBytes.isEmpty) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    final recipientCodec = RecipientEnvelopeCodec(cryptoAsymmetricEngine);
    if (recipientCodec.isRecipientEnvelope(envelopeBytes)) {
      return cryptoDecryptBytesForRecipient(
        envelopeBytes: envelopeBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        additionalAuthenticatedData: additionalAuthenticatedData,
        confirmedKdfCost: confirmedKdfCost,
        recipientPrivateKey: recipientPrivateKey,
        verificationPublicKeyText: verificationPublicKeyText,
      );
    }
    if (recipientPrivateKey != null) {
      throw const ToolboxCryptoException(
        'A recipient-key encrypted envelope is required.',
      );
    }
    cryptoValidateAdditionalAuthenticatedData(additionalAuthenticatedData);
    cryptoValidateKeyFileBytes(keyFileBytes);
    cryptoValidateCredential(credential);
    if (credential == null && (keyFileBytes == null || keyFileBytes.isEmpty)) {
      throw const ToolboxCryptoException(
        'A protected credential or key file is required.',
      );
    }
    final untrustedKdfCost = inspectEnvelopeKdfResource(envelopeBytes);
    if (confirmedKdfCost != null &&
        !untrustedKdfCost.matches(confirmedKdfCost)) {
      throw const ToolboxCryptoException(
        'Crypto KDF confirmation does not match the envelope.',
      );
    }
    if (untrustedKdfCost.requiresExplicitResourceConfirmation &&
        confirmedKdfCost == null) {
      throw const ToolboxCryptoException(
        'Crypto KDF cost requires explicit confirmation.',
      );
    }
    return cryptoDecryptOpaqueEnvelopeV1(
      envelopeBytes: envelopeBytes,
      credential: credential,
      keyFileBytes: keyFileBytes,
      additionalAuthenticatedData: additionalAuthenticatedData,
      verificationPublicKeyText: verificationPublicKeyText,
    );
  }

  ToolboxCryptoDecryptResult cryptoDecryptBytesForRecipient({
    required Uint8List envelopeBytes,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List? additionalAuthenticatedData,
    required ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    required CryptoNativeAsymmetricKey? recipientPrivateKey,
    required String? verificationPublicKeyText,
  }) {
    if (credential != null ||
        (keyFileBytes != null && keyFileBytes.isNotEmpty)) {
      throw const ToolboxCryptoException(
        'Recipient-key decryption cannot be combined with a passphrase or key file.',
      );
    }
    if (recipientPrivateKey == null) {
      throw const ToolboxCryptoException('Recipient private key is required.');
    }
    final recipientCodec = RecipientEnvelopeCodec(cryptoAsymmetricEngine);
    final parsed = recipientCodec.decode(envelopeBytes);
    Uint8List? secret;
    Uint8List? boundAad;
    try {
      secret = recipientCodec.recoverSecretWithNativeKey(
        envelope: parsed,
        privateKey: recipientPrivateKey,
      );
      boundAad = recipientCodec.bindAdditionalAuthenticatedData(
        parsed.headerBytes,
        additionalAuthenticatedData,
      );
      cryptoValidateAdditionalAuthenticatedData(boundAad);
      final decrypted = decryptBytes(
        envelopeBytes: parsed.innerEnvelope,
        credential: null,
        keyFileBytes: secret,
        additionalAuthenticatedData: boundAad,
        confirmedKdfCost: confirmedKdfCost,
        verificationPublicKeyText: verificationPublicKeyText,
      );
      return ToolboxCryptoDecryptResult(
        plainBytes: decrypted.plainBytes,
        algorithm: decrypted.algorithm,
        strength: decrypted.strength,
        cipherPreview: decrypted.cipherPreview,
        keyFileSha256: null,
        keyProtection: decrypted.keyProtection,
        workspaceProtection: decrypted.workspaceProtection,
        fileName: decrypted.fileName,
        mediaType: decrypted.mediaType,
      );
    } finally {
      wipeSensitiveListBestEffort(secret);
      wipeSensitiveListBestEffort(boundAad);
      parsed.wipe();
    }
  }
}
