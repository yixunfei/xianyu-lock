import 'dart:convert';
import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../application/text_steganography_ports.dart';
import '../application/text_steganography_session.dart';
import '../application/text_steganography_session_owner.dart';
import '../domain/text_steganography_models.dart';

typedef TextSteganographyPassphrasePrompt =
    Future<ToolboxSecureSecretResult> Function();

typedef TextSteganographyArgon2idRootDeriver =
    CryptoNativeArgon2idKeyResult Function({
      required CryptoNativeCredentialHandle credential,
      required Uint8List salt,
      required Uint8List context,
      required int memoryKib,
      required int iterations,
      required int parallelism,
      required int outputLength,
    });

typedef TextSteganographyHkdfKeyDeriver = CryptoNativeKeyHandle Function({
  required CryptoNativeKeyHandle key,
  required Uint8List salt,
  required Uint8List info,
  required int outputLength,
});

/// Frozen application credential policy for the current text-steganography
/// profile. These public parameters are part of cross-device interoperability.
abstract final class TextSteganographyPassphraseKeyPolicy {
  static const int maximumPassphraseUtf8Bytes = 1024;
  static const int memoryKib = 64 * 1024;
  static const int iterations = 3;
  static const int parallelism = 1;
  static const int rootKeyBytes = 64;
  static const int sessionKeyBytes = 32;

  static const String argon2idSaltDomain =
      'cipher-vault/text-steganography/passphrase-salt/v1';
  static const String argon2idContextDomain =
      'cipher-vault/text-steganography/passphrase-root/v1';
  static const String hkdfSaltDomain =
      'cipher-vault/text-steganography/master-key-salt/v1';
  static const String hkdfInfoDomain =
      'cipher-vault/text-steganography/master-key/v1';

  static String hkdfInfo(TextSteganographyProfileId profile) =>
      '$hkdfInfoDomain\u0000${profile.profileId}'
      '\u0000${profile.policyId}'
      '\u0000${profile.resourceSha256}';
}

/// Acquires a protected passphrase and returns an owned 32-byte native key.
///
/// The passphrase, Argon2id root, and final key never enter ordinary Dart
/// memory. Public KDF inputs are copied only into bounded native call buffers.
final class NativePassphraseTextSteganographyKeyProvider
    implements TextSteganographyKeyProvider {
  factory NativePassphraseTextSteganographyKeyProvider({
    required TextSteganographyPassphrasePrompt promptPassphrase,
    TextSteganographyArgon2idRootDeriver rootDeriver =
        _deriveTextSteganographyRootKey,
    TextSteganographyHkdfKeyDeriver hkdfDeriver =
        _deriveTextSteganographySessionKey,
  }) => NativePassphraseTextSteganographyKeyProvider._(
    promptPassphrase,
    rootDeriver,
    hkdfDeriver,
  );

  NativePassphraseTextSteganographyKeyProvider._(
    this._promptPassphrase,
    this._rootDeriver,
    this._hkdfDeriver,
  );

  final TextSteganographyPassphrasePrompt _promptPassphrase;
  final TextSteganographyArgon2idRootDeriver _rootDeriver;
  final TextSteganographyHkdfKeyDeriver _hkdfDeriver;

  @override
  Future<CryptoNativeKeyHandle?> acquireKey(
    TextSteganographyProfileId profile,
  ) async {
    final result = await _promptPassphrase();
    var credential = result.credential;
    try {
      if (result.status == ToolboxSecureSecretStatus.cancelled) {
        throw const TextSteganographyKeyAcquisitionCancelledException();
      }
      if (result.status == ToolboxSecureSecretStatus.lockUnavailable ||
          result.nativeCode == 11) {
        throw const TextSteganographyNativeException(
          operation: 'text_steganography_key_acquisition',
          code: 11,
        );
      }
      if (result.status != ToolboxSecureSecretStatus.accepted ||
          credential == null ||
          credential.utf8Length == 0 ||
          credential.utf8Length >
              TextSteganographyPassphraseKeyPolicy.maximumPassphraseUtf8Bytes ||
          credential.unicodeScalarLength == 0) {
        return null;
      }
      final ownedCredential = credential;
      credential = null;
      return _deriveKey(ownedCredential, profile);
    } finally {
      credential?.dispose();
    }
  }

  CryptoNativeKeyHandle _deriveKey(
    CryptoNativeCredentialHandle credential,
    TextSteganographyProfileId profile,
  ) {
    CryptoNativeKeyHandle? rootKey;
    try {
      final root = _rootDeriver(
        credential: credential,
        salt: _asciiBytes(
          TextSteganographyPassphraseKeyPolicy.argon2idSaltDomain,
        ),
        context: _asciiBytes(
          TextSteganographyPassphraseKeyPolicy.argon2idContextDomain,
        ),
        memoryKib: TextSteganographyPassphraseKeyPolicy.memoryKib,
        iterations: TextSteganographyPassphraseKeyPolicy.iterations,
        parallelism: TextSteganographyPassphraseKeyPolicy.parallelism,
        outputLength: TextSteganographyPassphraseKeyPolicy.rootKeyBytes,
      );
      rootKey = root.key;
      return _hkdfDeriver(
        key: rootKey,
        salt: _asciiBytes(TextSteganographyPassphraseKeyPolicy.hkdfSaltDomain),
        info: _asciiBytes(
          TextSteganographyPassphraseKeyPolicy.hkdfInfo(profile),
        ),
        outputLength: TextSteganographyPassphraseKeyPolicy.sessionKeyBytes,
      );
    } on CryptoNativeException catch (error) {
      throw TextSteganographyNativeException(
        operation: 'text_steganography_key_derivation',
        code: error.code,
      );
    } finally {
      rootKey?.dispose();
      credential.dispose();
    }
  }
}

CryptoNativeArgon2idKeyResult _deriveTextSteganographyRootKey({
  required CryptoNativeCredentialHandle credential,
  required Uint8List salt,
  required Uint8List context,
  required int memoryKib,
  required int iterations,
  required int parallelism,
  required int outputLength,
}) => CryptoNativeProtectedKey.deriveCryptoRootKey(
  credential: credential,
  keyFileBytes: null,
  salt: salt,
  context: context,
  memoryKib: memoryKib,
  iterations: iterations,
  parallelism: parallelism,
  outputLength: outputLength,
);

CryptoNativeKeyHandle _deriveTextSteganographySessionKey({
  required CryptoNativeKeyHandle key,
  required Uint8List salt,
  required Uint8List info,
  required int outputLength,
}) => CryptoNativeProtectedKey.deriveHkdfSha256Key(
  key: key,
  salt: salt,
  info: info,
  outputLength: outputLength,
);

Uint8List _asciiBytes(String value) => Uint8List.fromList(ascii.encode(value));
