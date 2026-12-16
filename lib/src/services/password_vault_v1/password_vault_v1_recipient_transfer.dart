import 'dart:convert';
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';
import '../../features/crypto_tools/infrastructure/recipient_envelope_codec.dart';
import '../crypto_native/crypto_native.dart';
import '../toolbox_crypto_service.dart';
import 'password_vault_v1_native.dart';

const String passwordVaultV1RecipientTransferMediaType =
    'application/vnd.cipher-vault.password-vault-v1-recipient';
const String passwordVaultV1RecipientTransferFileName =
    'password-vault.vspvault';

/// Adds recipient-key access control around an already encrypted v1 vault.
///
/// This is deliberately a transfer envelope, not an additional daily unlock
/// slot. The recovered bytes remain a normal master-credential-protected v1
/// container and must still pass the regular import authentication flow.
final class PasswordVaultV1RecipientTransferCodec {
  PasswordVaultV1RecipientTransferCodec({ToolboxCryptoService? crypto})
    : _crypto = crypto ?? ToolboxCryptoService();

  static final Uint8List _authenticatedContext = Uint8List.fromList(
    utf8.encode('CVT/PASSWORD-VAULT/V1/RECIPIENT-TRANSFER/V1'),
  );

  final ToolboxCryptoService _crypto;

  bool isRecipientEnvelope(Uint8List bytes) {
    if (bytes.length < recipientEnvelopeMagic.length + 5) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < recipientEnvelopeMagic.length; index += 1) {
      difference |= bytes[index] ^ recipientEnvelopeMagic[index];
    }
    return difference == 0;
  }

  ToolboxCryptoKdfResourceEstimate inspectKdfResource(Uint8List envelope) {
    if (!isRecipientEnvelope(envelope)) {
      throw const ToolboxCryptoException(
        'A recipient-protected Password Vault transfer is required.',
      );
    }
    return _crypto.inspectEnvelopeKdfResource(envelope);
  }

  Uint8List wrap({
    required Uint8List encryptedContainer,
    required String recipientPublicKeyText,
    required ToolboxCryptoAsymmetricAlgorithm recipientAlgorithm,
  }) {
    _validateVault(encryptedContainer);
    ToolboxCryptoEncryptResult? encrypted;
    try {
      encrypted = _crypto.encryptBytes(
        plainBytes: encryptedContainer,
        algorithm: recipientAlgorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
            ? ToolboxCryptoAlgorithm.sm4Gcm
            : ToolboxCryptoAlgorithm.xchacha20Poly1305,
        strength: ToolboxCryptoStrength.standard,
        credential: null,
        fileName: passwordVaultV1RecipientTransferFileName,
        mediaType: passwordVaultV1RecipientTransferMediaType,
        additionalAuthenticatedData: _authenticatedContext,
        recipientPublicKeyText: recipientPublicKeyText,
      );
      return encrypted.envelopeBytes;
    } finally {
      final cipherBytes = encrypted?.cipherBytes;
      if (cipherBytes != null &&
          !identical(cipherBytes, encrypted?.envelopeBytes)) {
        wipeSensitiveListBestEffort(cipherBytes);
      }
    }
  }

  Uint8List unwrap({
    required Uint8List recipientEnvelope,
    required CryptoNativeAsymmetricKey recipientPrivateKey,
  }) {
    if (!isRecipientEnvelope(recipientEnvelope)) {
      throw const ToolboxCryptoException(
        'A recipient-protected Password Vault transfer is required.',
      );
    }
    final kdf = inspectKdfResource(recipientEnvelope);
    ToolboxCryptoDecryptResult? decrypted;
    var adopted = false;
    try {
      decrypted = _crypto.decryptBytes(
        envelopeBytes: recipientEnvelope,
        credential: null,
        additionalAuthenticatedData: _authenticatedContext,
        confirmedKdfCost: kdf,
        recipientPrivateKey: recipientPrivateKey,
      );
      if (decrypted.mediaType != passwordVaultV1RecipientTransferMediaType ||
          decrypted.fileName != passwordVaultV1RecipientTransferFileName) {
        throw const ToolboxCryptoException(
          'The recipient envelope is not a Password Vault transfer.',
        );
      }
      _validateVault(decrypted.plainBytes);
      adopted = true;
      return decrypted.plainBytes;
    } finally {
      if (!adopted) {
        wipeSensitiveListBestEffort(decrypted?.plainBytes);
      }
    }
  }

  void _validateVault(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const ToolboxCryptoException(
        'The Password Vault transfer is empty.',
      );
    }
    ToolboxPasswordVaultV1.inspectKdfParameters(bytes);
  }
}
