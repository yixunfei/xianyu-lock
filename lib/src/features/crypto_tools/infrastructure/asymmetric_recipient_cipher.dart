import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import 'asymmetric_key_codec.dart';
import 'asymmetric_key_material.dart';

const String asymmetricHybridCipherFormat = 'cipher_vault_asymmetric_hybrid_v1';
const int asymmetricHybridCipherVersion = 1;
const int _maximumCipherTextCharacters = 256 * 1024;

final class AsymmetricRecipientCapsule {
  AsymmetricRecipientCapsule({
    required this.algorithm,
    required this.suite,
    required this.recipientFingerprint,
    this.wrappedSecret,
    this.ephemeralPublicKey,
    this.derivationSalt,
  });

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final String suite;
  final String recipientFingerprint;
  final Uint8List? wrappedSecret;
  final Uint8List? ephemeralPublicKey;
  final Uint8List? derivationSalt;

  Map<String, Object?> toJson() => <String, Object?>{
    'algorithm': algorithm.id,
    'suite': suite,
    'recipientFingerprint': recipientFingerprint,
    if (wrappedSecret != null) 'wrappedSecret': base64Encode(wrappedSecret!),
    if (ephemeralPublicKey != null)
      'ephemeralPublicKey': base64Encode(ephemeralPublicKey!),
    if (derivationSalt != null) 'derivationSalt': base64Encode(derivationSalt!),
  };

  void wipe() {
    wipeSensitiveListBestEffort(wrappedSecret);
    wipeSensitiveListBestEffort(ephemeralPublicKey);
    wipeSensitiveListBestEffort(derivationSalt);
  }
}

final class AsymmetricRecipientSecret {
  AsymmetricRecipientSecret({required this.secret, required this.capsule});

  final Uint8List secret;
  final AsymmetricRecipientCapsule capsule;

  void wipe() {
    wipeSensitiveListBestEffort(secret);
    capsule.wipe();
  }
}

final class AsymmetricRecipientCipher {
  const AsymmetricRecipientCipher({required this.keyCodec});

  final AsymmetricKeyCodec keyCodec;

  AsymmetricRecipientSecret prepareForEncryption(
    AsymmetricKeyMaterial recipient,
  ) {
    final fingerprint = keyCodec.fingerprint(recipient);
    CryptoNativePreparedRecipient? prepared;
    try {
      prepared = recipient.nativeKey.prepareRecipient();
      final capsule = switch (recipient.algorithm) {
        ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
          throw const ToolboxCryptoException(
            'A recipient encryption key is required.',
          ),
        ToolboxCryptoAsymmetricAlgorithm.ec => AsymmetricRecipientCapsule(
          algorithm: recipient.algorithm,
          suite: 'ECDH-ES+HKDF-SHA256',
          recipientFingerprint: fingerprint,
          ephemeralPublicKey: Uint8List.fromList(prepared.capsule),
          derivationSalt: Uint8List.fromList(prepared.derivationSalt),
        ),
        ToolboxCryptoAsymmetricAlgorithm.sm2 => AsymmetricRecipientCapsule(
          algorithm: recipient.algorithm,
          suite: 'SM2-C1C3C2-SM3',
          recipientFingerprint: fingerprint,
          wrappedSecret: Uint8List.fromList(prepared.capsule),
        ),
      };
      return AsymmetricRecipientSecret(
        secret: Uint8List.fromList(prepared.secret),
        capsule: capsule,
      );
    } on CryptoNativeException {
      throw const ToolboxCryptoException('Recipient key wrapping failed.');
    } finally {
      prepared?.dispose();
    }
  }

  Uint8List recoverSecret(
    AsymmetricKeyMaterial recipient,
    AsymmetricRecipientCapsule capsule,
  ) {
    recipient.requirePrivate();
    if (recipient.algorithm != capsule.algorithm ||
        keyCodec.fingerprint(recipient) != capsule.recipientFingerprint) {
      throw const ToolboxCryptoException(
        'Private key does not match the encrypted recipient.',
      );
    }
    final fields = _nativeCapsuleFields(capsule);
    try {
      return recipient.nativeKey.recoverRecipient(
        capsule: fields.capsule,
        derivationSalt: fields.salt,
      );
    } on CryptoNativeException {
      throw const ToolboxCryptoException(
        'Private key does not match the encrypted recipient.',
      );
    }
  }

  String encryptTextEnvelope({
    required Uint8List plainBytes,
    required AsymmetricKeyMaterial recipient,
  }) {
    if (plainBytes.isEmpty) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    final prepared = prepareForEncryption(recipient);
    final nonce = CryptoNative.randomBytes(12);
    Uint8List? contentKey;
    Uint8List? aad;
    Uint8List? cipherText;
    try {
      final contentCipher =
          recipient.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
          ? 'SM4-128-GCM'
          : 'AES-256-GCM';
      final header = <String, Object?>{
        'format': asymmetricHybridCipherFormat,
        'version': asymmetricHybridCipherVersion,
        ...prepared.capsule.toJson(),
        'contentCipher': contentCipher,
        'nonce': base64Encode(nonce),
      };
      aad = Uint8List.fromList(utf8.encode(jsonEncode(header)));
      contentKey = _contentKey(prepared.secret, recipient.algorithm);
      cipherText = _gcmTransform(
        encrypt: true,
        useSm4: recipient.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2,
        input: plainBytes,
        key: contentKey,
        nonce: nonce,
        aad: aad,
      );
      return const JsonEncoder.withIndent(' ').convert(<String, Object?>{
        ...header,
        'ciphertext': base64Encode(cipherText),
      });
    } finally {
      prepared.wipe();
      _wipe(nonce);
      _wipe(contentKey);
      _wipe(aad);
      _wipe(cipherText);
    }
  }

  Uint8List decryptTextEnvelope({
    required String cipherText,
    required AsymmetricKeyMaterial recipient,
  }) {
    final map = decodeHybridEnvelope(cipherText);
    final capsule = capsuleFromJson(map);
    final contentCipher = _requiredString(map, 'contentCipher');
    final expectedContentCipher =
        capsule.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
        ? 'SM4-128-GCM'
        : 'AES-256-GCM';
    if (contentCipher != expectedContentCipher) {
      capsule.wipe();
      throw const ToolboxCryptoException('Unsupported content cipher.');
    }
    final nonce = _requiredBase64(map, 'nonce', maximumBytes: 12);
    final encrypted = _requiredBase64(
      map,
      'ciphertext',
      maximumBytes: 64 * 1024,
    );
    Uint8List? secret;
    Uint8List? contentKey;
    Uint8List? aad;
    try {
      if (nonce.length != 12 || encrypted.length < 16) {
        throw const ToolboxCryptoException('Encrypted payload is invalid.');
      }
      final header = <String, Object?>{
        'format': asymmetricHybridCipherFormat,
        'version': asymmetricHybridCipherVersion,
        ...capsule.toJson(),
        'contentCipher': contentCipher,
        'nonce': base64Encode(nonce),
      };
      aad = Uint8List.fromList(utf8.encode(jsonEncode(header)));
      secret = recoverSecret(recipient, capsule);
      contentKey = _contentKey(secret, capsule.algorithm);
      return _gcmTransform(
        encrypt: false,
        useSm4: capsule.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2,
        input: encrypted,
        key: contentKey,
        nonce: nonce,
        aad: aad,
      );
    } on ToolboxCryptoException {
      rethrow;
    } on Object {
      throw const ToolboxCryptoException(
        'Private key mismatch or encrypted payload is damaged.',
      );
    } finally {
      capsule.wipe();
      _wipe(nonce);
      _wipe(encrypted);
      _wipe(secret);
      _wipe(contentKey);
      _wipe(aad);
    }
  }

  Map<String, Object?> decodeHybridEnvelope(String text) {
    if (text.isEmpty || text.length > _maximumCipherTextCharacters) {
      throw const ToolboxCryptoException('Encrypted payload is invalid.');
    }
    try {
      final decoded = jsonDecode(text);
      if (decoded is! Map<String, Object?> ||
          decoded['format'] != asymmetricHybridCipherFormat ||
          decoded['version'] != asymmetricHybridCipherVersion) {
        throw const FormatException();
      }
      return decoded;
    } on Object {
      throw const ToolboxCryptoException('Encrypted payload is invalid.');
    }
  }

  AsymmetricRecipientCapsule capsuleFromJson(Map<String, Object?> map) {
    final algorithm = _algorithmFromId(_requiredString(map, 'algorithm'));
    final suite = _requiredString(map, 'suite');
    final fingerprint = _requiredString(map, 'recipientFingerprint');
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(fingerprint)) {
      throw const ToolboxCryptoException('Recipient fingerprint is invalid.');
    }
    return switch (algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        throw const ToolboxCryptoException(
          'A recipient encryption key is required.',
        ),
      ToolboxCryptoAsymmetricAlgorithm.ec => _ecCapsule(
        map,
        suite,
        fingerprint,
      ),
      ToolboxCryptoAsymmetricAlgorithm.sm2 => _sm2Capsule(
        map,
        suite,
        fingerprint,
      ),
    };
  }

  AsymmetricRecipientCapsule _ecCapsule(
    Map<String, Object?> map,
    String suite,
    String fingerprint,
  ) {
    if (suite != 'ECDH-ES+HKDF-SHA256') {
      throw const ToolboxCryptoException('Unsupported recipient suite.');
    }
    final salt = _requiredBase64(map, 'derivationSalt', maximumBytes: 16);
    if (salt.length != 16) {
      _wipe(salt);
      throw const ToolboxCryptoException('ECC recipient capsule is invalid.');
    }
    return AsymmetricRecipientCapsule(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      suite: suite,
      recipientFingerprint: fingerprint,
      ephemeralPublicKey: _requiredBase64(
        map,
        'ephemeralPublicKey',
        maximumBytes: 140,
      ),
      derivationSalt: salt,
    );
  }

  AsymmetricRecipientCapsule _sm2Capsule(
    Map<String, Object?> map,
    String suite,
    String fingerprint,
  ) {
    if (suite != 'SM2-C1C3C2-SM3') {
      throw const ToolboxCryptoException('Unsupported recipient suite.');
    }
    return AsymmetricRecipientCapsule(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2,
      suite: suite,
      recipientFingerprint: fingerprint,
      wrappedSecret: _requiredBase64(map, 'wrappedSecret', maximumBytes: 256),
    );
  }

  ({Uint8List capsule, Uint8List salt}) _nativeCapsuleFields(
    AsymmetricRecipientCapsule capsule,
  ) {
    final expectedSuite = switch (capsule.algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        throw const ToolboxCryptoException(
          'A recipient encryption key is required.',
        ),
      ToolboxCryptoAsymmetricAlgorithm.ec => 'ECDH-ES+HKDF-SHA256',
      ToolboxCryptoAsymmetricAlgorithm.sm2 => 'SM2-C1C3C2-SM3',
    };
    if (capsule.suite != expectedSuite) {
      throw const ToolboxCryptoException('Unsupported recipient suite.');
    }
    return switch (capsule.algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        throw const ToolboxCryptoException(
          'A recipient encryption key is required.',
        ),
      ToolboxCryptoAsymmetricAlgorithm.ec => (
        capsule: _requiredCapsule(capsule.ephemeralPublicKey, 'ECC'),
        salt: _requiredEcSalt(capsule.derivationSalt),
      ),
      ToolboxCryptoAsymmetricAlgorithm.sm2 => (
        capsule: _requiredCapsule(capsule.wrappedSecret, 'SM2'),
        salt: Uint8List(0),
      ),
    };
  }

  Uint8List _requiredEcSalt(Uint8List? bytes) {
    final salt = _requiredCapsule(bytes, 'ECC');
    if (salt.length != 16) {
      throw const ToolboxCryptoException('ECC recipient capsule is invalid.');
    }
    return salt;
  }

  Uint8List _requiredCapsule(Uint8List? bytes, String label) {
    if (bytes == null || bytes.isEmpty) {
      throw ToolboxCryptoException('$label recipient capsule is invalid.');
    }
    return bytes;
  }

  Uint8List _contentKey(
    Uint8List secret,
    ToolboxCryptoAsymmetricAlgorithm algorithm,
  ) {
    if (algorithm != ToolboxCryptoAsymmetricAlgorithm.sm2) {
      return Uint8List.fromList(secret);
    }
    final domain = Uint8List.fromList(
      ascii.encode('cipher-vault/sm2-sm4/content-key/v1\u0000'),
    );
    final input = Uint8List(domain.length + secret.length)
      ..setAll(0, domain)
      ..setAll(domain.length, secret);
    Uint8List? full;
    try {
      full = CryptoNative.hash(
        algorithm: CryptoNativeHashAlgorithm.sm3,
        input: input,
      );
      return Uint8List.fromList(Uint8List.sublistView(full, 0, 16));
    } finally {
      _wipe(domain);
      _wipe(input);
      _wipe(full);
    }
  }

  Uint8List _gcmTransform({
    required bool encrypt,
    required bool useSm4,
    required Uint8List input,
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List aad,
  }) {
    try {
      return CryptoNative.processAead(
        algorithm: useSm4
            ? CryptoNativeAeadAlgorithm.sm4Gcm
            : CryptoNativeAeadAlgorithm.aes256Gcm,
        encrypt: encrypt,
        key: key,
        nonce: nonce,
        associatedData: aad,
        input: input,
      );
    } on CryptoNativeException {
      throw const ToolboxCryptoException(
        'Private key mismatch or encrypted payload is damaged.',
      );
    }
  }

  ToolboxCryptoAsymmetricAlgorithm _algorithmFromId(String id) {
    for (final value in ToolboxCryptoAsymmetricAlgorithm.values) {
      if (value.id == id) {
        return value;
      }
    }
    throw const ToolboxCryptoException('Unsupported recipient algorithm.');
  }

  String _requiredString(Map<String, Object?> map, String key) {
    final value = map[key];
    if (value is! String || value.isEmpty || value.length > 4096) {
      throw const ToolboxCryptoException('Encrypted payload is invalid.');
    }
    return value;
  }

  Uint8List _requiredBase64(
    Map<String, Object?> map,
    String key, {
    required int maximumBytes,
  }) {
    final value = _requiredString(map, key);
    try {
      final bytes = Uint8List.fromList(base64Decode(value));
      if (bytes.isEmpty ||
          bytes.length > maximumBytes ||
          base64Encode(bytes) != value) {
        _wipe(bytes);
        throw const FormatException();
      }
      return bytes;
    } on Object {
      throw const ToolboxCryptoException('Encrypted payload is invalid.');
    }
  }

  void _wipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}
