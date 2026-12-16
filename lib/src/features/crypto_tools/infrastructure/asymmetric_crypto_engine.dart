import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import '../../../core/crypto/crypto_input_validation.dart';
import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../domain/asymmetric_crypto_models.dart';
import 'asymmetric_key_codec.dart';
import 'asymmetric_key_material.dart';
import 'asymmetric_recipient_cipher.dart';
import 'asymmetric_signature_engine.dart';

const String _signatureFormat = 'cipher_vault_asymmetric_signature_v1';
const String _mlDsaSignatureFormat = 'cipher_vault_managed_signature_v1';
const int _maximumSignatureBytes = 3309;
const int _maximumSignatureCharacters = 16 * 1024;
const int _maximumSignedPayloadBytes = 64 * 1024 * 1024;

/// Standard PEM key operations and hybrid public-key encryption.
///
/// Key generation and parsing use X.509 SubjectPublicKeyInfo and PKCS#8. Large
/// application payloads are never passed directly to EC or SM2; those
/// primitives protect a bounded random content secret consumed by an AEAD.
final class AsymmetricCryptoEngine {
  AsymmetricCryptoEngine({this.onSensitiveBytesWiped}) {
    keyCodec = const AsymmetricKeyCodec();
    signatureEngine = const AsymmetricSignatureEngine();
    recipientCipher = AsymmetricRecipientCipher(keyCodec: keyCodec);
  }

  final void Function(String label, Uint8List bytes)? onSensitiveBytesWiped;
  late final AsymmetricKeyCodec keyCodec;
  late final AsymmetricSignatureEngine signatureEngine;
  late final AsymmetricRecipientCipher recipientCipher;

  int get maxSm2PlainBytes => CryptoInputValidation.maxSm2PlainBytes;
  int get maxAsymmetricTextUtf8Bytes =>
      CryptoInputValidation.maxAsymmetricTextUtf8Bytes;

  ToolboxCryptoAsymmetricKeyInfo inspectAsymmetricKey(String keyText) {
    final material = keyCodec.parsePublicKey(keyText);
    try {
      return ToolboxCryptoAsymmetricKeyInfo(
        algorithm: material.algorithm,
        bits: material.bits,
        curve: material.curve,
        isPrivate: false,
        isEncrypted: false,
        publicKeyFingerprint: keyCodec.fingerprint(material),
      );
    } finally {
      material.wipe();
    }
  }

  ToolboxCryptoAsymmetricAlgorithm inspectAsymmetricKeyAlgorithm(
    String keyText,
  ) {
    return inspectAsymmetricKey(keyText).algorithm;
  }

  ToolboxCryptoAsymmetricAlgorithm inspectAsymmetricCipherAlgorithm(
    String cipherText,
  ) {
    final map = recipientCipher.decodeHybridEnvelope(cipherText);
    return recipientCipher.capsuleFromJson(map).algorithm;
  }

  /// Signs with a caller-owned native key handle. The handle is borrowed for
  /// the duration of this call and is never disposed by the engine.
  ToolboxCryptoAsymmetricSignatureResult signBytesWithNativeKey({
    required Uint8List bytes,
    required CryptoNativeAsymmetricKey key,
    ManagedSignaturePurpose purpose = ManagedSignaturePurpose.message,
  }) {
    _validatePayload(bytes);
    final material = AsymmetricKeyMaterial(key);
    material.requirePrivate();
    AsymmetricSignatureValue? signature;
    try {
      final fingerprint = keyCodec.fingerprint(material);
      final mlDsa =
          material.algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65;
      signature = signatureEngine.sign(
        material,
        mlDsa ? _signedStatement(bytes, purpose, fingerprint) : bytes,
      );
      return ToolboxCryptoAsymmetricSignatureResult(
        algorithm: material.algorithm,
        publicKeyFingerprint: fingerprint,
        signatureText: const JsonEncoder.withIndent(' ')
            .convert(<String, Object?>{
              'format': mlDsa ? _mlDsaSignatureFormat : _signatureFormat,
              'version': 1,
              if (mlDsa) 'purpose': purpose.name,
              'algorithm': material.algorithm.id,
              'suite': signature.suite,
              'publicKeyFingerprint': fingerprint,
              'signature': base64Encode(signature.bytes),
            }),
      );
    } finally {
      wipeSensitiveListBestEffort(signature?.bytes);
    }
  }

  ToolboxCryptoAsymmetricVerifyResult verifyBytes({
    required Uint8List bytes,
    required String publicKeyText,
    required String signatureText,
    ManagedSignaturePurpose purpose = ManagedSignaturePurpose.message,
  }) {
    _validatePayload(bytes);
    final key = keyCodec.parsePublicKey(publicKeyText);
    Uint8List? signature;
    try {
      final mlDsa = key.algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65;
      final map = _decodeSignature(signatureText, mlDsa: mlDsa);
      final algorithm = _algorithmFromId(_requiredString(map, 'algorithm'));
      final suite = _requiredString(map, 'suite');
      final fingerprint = _requiredString(map, 'publicKeyFingerprint');
      signature = _decodeBase64(
        _requiredString(
          map,
          'signature',
          maximum: 4 * ((_maximumSignatureBytes + 2) ~/ 3),
        ),
        maximumBytes: key.algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65
            ? _maximumSignatureBytes
            : 2048,
      );
      final actualFingerprint = keyCodec.fingerprint(key);
      final valid =
          algorithm == key.algorithm &&
          (!mlDsa ||
              (map['purpose'] == purpose.name &&
                  signature.length == _maximumSignatureBytes)) &&
          fingerprint == actualFingerprint &&
          signatureEngine.verify(
            key: key,
            message: mlDsa
                ? _signedStatement(bytes, purpose, actualFingerprint)
                : bytes,
            suite: suite,
            signature: signature,
          );
      return ToolboxCryptoAsymmetricVerifyResult(
        algorithm: key.algorithm,
        isValid: valid,
        publicKeyFingerprint: actualFingerprint,
      );
    } finally {
      _wipe('signature.input', signature);
      key.wipe();
    }
  }

  ToolboxCryptoAsymmetricCipherResult encryptBytesWithPublicKey({
    required Uint8List plainBytes,
    required String publicKeyText,
  }) {
    _validatePayload(plainBytes);
    final key = keyCodec.parsePublicKey(publicKeyText);
    try {
      final cipherText = recipientCipher.encryptTextEnvelope(
        plainBytes: plainBytes,
        recipient: key,
      );
      return ToolboxCryptoAsymmetricCipherResult(
        algorithm: key.algorithm,
        cipherText: cipherText,
        publicKeyFingerprint: keyCodec.fingerprint(key),
        cipherBytes: utf8.encode(cipherText).length,
      );
    } finally {
      key.wipe();
    }
  }

  /// Decrypts with a caller-owned native key handle. The handle remains owned
  /// by the page/session and is not disposed here.
  Uint8List decryptBytesWithNativeKey({
    required String cipherText,
    required CryptoNativeAsymmetricKey key,
  }) {
    final material = AsymmetricKeyMaterial(key);
    material.requirePrivate();
    return recipientCipher.decryptTextEnvelope(
      cipherText: cipherText,
      recipient: material,
    );
  }

  AsymmetricRecipientSecret prepareRecipientSecret({
    required String publicKeyText,
  }) {
    final key = keyCodec.parsePublicKey(publicKeyText);
    try {
      return recipientCipher.prepareForEncryption(key);
    } finally {
      key.wipe();
    }
  }

  Uint8List recoverRecipientSecretWithNativeKey({
    required CryptoNativeAsymmetricKey key,
    required AsymmetricRecipientCapsule capsule,
  }) {
    final material = AsymmetricKeyMaterial(key);
    material.requirePrivate();
    return recipientCipher.recoverSecret(material, capsule);
  }

  AsymmetricRecipientCapsule recipientCapsuleFromJson(
    Map<String, Object?> value,
  ) => recipientCipher.capsuleFromJson(value);

  @Deprecated('Package-local derived signing keys were removed.')
  Map<String, Object?>? signEnvelope({
    required ToolboxCryptoSignatureMode mode,
    required Uint8List? keySeed,
    required Uint8List data,
  }) {
    if (mode == ToolboxCryptoSignatureMode.none) {
      return null;
    }
    throw const ToolboxCryptoException(
      'A managed private key is required for package signing.',
    );
  }

  @Deprecated('Package-local derived signing keys were removed.')
  Map<String, Object?>? signaturePublicKey({
    required ToolboxCryptoSignatureMode mode,
    required Uint8List? keySeed,
  }) {
    if (mode == ToolboxCryptoSignatureMode.none) {
      return null;
    }
    throw const ToolboxCryptoException(
      'Embedded package-local public keys are not supported.',
    );
  }

  void _validatePayload(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    if (bytes.length > _maximumSignedPayloadBytes) {
      throw const ToolboxCryptoException('Asymmetric payload is too large.');
    }
  }

  Uint8List _signedStatement(
    Uint8List bytes,
    ManagedSignaturePurpose purpose,
    String fingerprint,
  ) {
    final length = ByteData(8)..setUint64(0, bytes.length);
    return (BytesBuilder(copy: false)
          ..add(ascii.encode('CVT/managed-signature/v1'))
          ..addByte(purpose == ManagedSignaturePurpose.message ? 1 : 2)
          ..add(ascii.encode(fingerprint))
          ..add(length.buffer.asUint8List())
          ..add(
            CryptoNative.hash(
              algorithm: CryptoNativeHashAlgorithm.sha512,
              input: bytes,
            ),
          ))
        .takeBytes();
  }

  Map<String, Object?> _decodeSignature(String text, {required bool mlDsa}) {
    if (text.isEmpty || text.length > _maximumSignatureCharacters) {
      throw const ToolboxCryptoException('Signature is invalid.');
    }
    try {
      final decoded = jsonDecode(text);
      if (decoded is! Map<String, Object?> ||
          decoded['format'] !=
              (mlDsa ? _mlDsaSignatureFormat : _signatureFormat) ||
          decoded['version'] != 1 ||
          (mlDsa && decoded.length != 7)) {
        throw const FormatException();
      }
      if (mlDsa) {
        // V1 has only whitespace-free ASCII strings and one integer. Preserve
        // JSON layout freedom while rejecting duplicate fields and aliases.
        if (decoded['version'] is! int ||
            decoded.entries.any(
              (e) => e.key != 'version' && e.value is! String,
            ) ||
            text.replaceAll(RegExp(r'[ \t\r\n]'), '') != jsonEncode(decoded)) {
          throw const FormatException();
        }
      }
      return decoded;
    } on Object {
      throw const ToolboxCryptoException('Signature is invalid.');
    }
  }

  ToolboxCryptoAsymmetricAlgorithm _algorithmFromId(String id) {
    for (final algorithm in ToolboxCryptoAsymmetricAlgorithm.values) {
      if (algorithm.id == id) {
        return algorithm;
      }
    }
    throw const ToolboxCryptoException('Signature is invalid.');
  }

  String _requiredString(
    Map<String, Object?> map,
    String key, {
    int maximum = 4096,
  }) {
    final value = map[key];
    if (value is! String || value.isEmpty || value.length > maximum) {
      throw const ToolboxCryptoException('Signature is invalid.');
    }
    return value;
  }

  Uint8List _decodeBase64(String value, {required int maximumBytes}) {
    try {
      final bytes = Uint8List.fromList(base64Decode(value));
      if (bytes.isEmpty ||
          bytes.length > maximumBytes ||
          base64Encode(bytes) != value) {
        _wipe('signature.rejected', bytes);
        throw const FormatException();
      }
      return bytes;
    } on Object {
      throw const ToolboxCryptoException('Signature is invalid.');
    }
  }

  void _wipe(String label, Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    wipeSensitiveListBestEffort(bytes);
    onSensitiveBytesWiped?.call(label, bytes);
  }
}
