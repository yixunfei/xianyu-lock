import 'dart:typed_data';

import 'crypto_native_models.dart';

export 'crypto_native_models.dart';
export 'crypto_native_protected_key_stub.dart';

final class CryptoNative {
  const CryptoNative._();

  static const int expectedAbiVersion = 1;
  static const int requiredCapabilities = 0x77fffffbffdf;
  static const int authenticationFailedCode = 7;
  static const int invalidLengthCode = 2;

  static int get abiVersion => 0;

  static int get capabilities => 0;

  static bool get isSupported => false;

  static CryptoNativeCredentialStrength credentialStrength(
    CryptoNativeCredentialHandle credential,
  ) => throw UnsupportedError('Native crypto is unavailable.');

  static CryptoNativeCredentialHandle generatePasswordCredential({
    required int length,
  }) => throw UnsupportedError('Native crypto is unavailable.');

  static Uint8List randomBytes(int length) => _unsupported();

  static CryptoNativeBuffer copyToNativeSensitiveBuffer(Uint8List source) =>
      _unsupported();

  static CryptoNativeDerivedKeyFileResult deriveKeyFileMaterial({
    required CryptoNativeCredentialHandle credential,
    required Uint8List saltTextBytes,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    required int outputLength,
  }) => _unsupported();

  static CryptoNativeCredentialHandle createDisplayCredential(
    String value, {
    int maximumUtf8Bytes = 4096,
  }) => _unsupported();

  static CryptoNativeProtectedCredentialParseResult
  parseAuthenticatorExtendedV1OtpAuth(
    CryptoNativeCredentialHandle protectedUri, {
    int outputCapacity = 16 * 1024,
  }) => _unsupported();

  static CryptoNativeSaltedPasswordDefinitionResult
  deriveSaltedPasswordDefinition({
    required CryptoNativeCredentialHandle credential,
    required Uint8List saltBytes,
    required int memoryKib,
    required int iterations,
    required int parallelism,
  }) => _unsupported();

  static CryptoNativeVeraCryptOpenResult openVeraCryptSession({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFilePool,
    required Uint8List header,
    required int pim,
    required int kdfMask,
    required int cipherChainMask,
    int? iterationOverride,
    int? argon2MemoryKibOverride,
  }) => _unsupported();

  static CryptoNativeVeraCryptCreateResult createVeraCryptSession({
    required CryptoNativeCredentialHandle credential,
    required Uint8List? keyFilePool,
    required int pim,
    required int kdfId,
    required int cipherChainId,
    required int hiddenVolumeSize,
    required int volumeSize,
    required int encryptedAreaStart,
    required int encryptedAreaLength,
    required int sectorSize,
    int? iterationOverride,
    int? argon2MemoryKibOverride,
  }) => _unsupported();

  static int credentialEditReserve(int maximum) => _unsupported();

  static CryptoNativeMemoryProtection probeSecureMemory(int capacity) =>
      _unsupported();

  static CryptoNativeSecureMemoryProbe probeSecureMemoryDetailed(
    int capacity,
  ) => _unsupported();

  static CryptoNativeSecureMemoryProbe probeArgon2WorkspaceDetailed(
    int capacity,
  ) => _unsupported();

  static void authorizeUnlockedMemoryForSession({required bool allowed}) =>
      _unsupported();

  static CryptoNativeCredentialHandle adoptNativeCredentialHandle(int handle) =>
      _unsupported();

  static CryptoNativeArgon2idKeyResult deriveArgon2idKey({
    required CryptoNativeCredentialHandle password,
    required Uint8List salt,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    int outputLength = 32,
  }) => _unsupported();

  static CryptoNativeCredentialHandle hotpCredential({
    required CryptoNativeCredentialHandle base32Secret,
    required CryptoNativeHmacAlgorithm algorithm,
    required int counter,
    required int digits,
  }) => _unsupported();

  static CryptoNativeVaultV1OpenResult createPasswordVaultV1({
    required CryptoNativeCredentialHandle primaryCredential,
    CryptoNativeCredentialHandle? decoyCredential,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    List<CryptoNativeAeadAlgorithm> stages = const <CryptoNativeAeadAlgorithm>[
      CryptoNativeAeadAlgorithm.xchacha20Poly1305,
    ],
  }) => _unsupported();

  static CryptoNativeVaultV1OpenResult unlockPasswordVaultV1({
    required Uint8List container,
    required CryptoNativeCredentialHandle credential,
  }) => _unsupported();

  static CryptoNativeVaultV1ImportPlan createPasswordVaultV1ImportPlan({
    required String path,
  }) => _unsupported();

  static void secureOverwriteFile(
    String path, {
    required bool deleteAfterOverwrite,
  }) => _unsupported();

  static Uint8List hkdfSha256({
    required Uint8List inputKeyMaterial,
    required Uint8List salt,
    required Uint8List info,
    required int outputLength,
  }) => _unsupported();

  static Uint8List hmac({
    required CryptoNativeHmacAlgorithm algorithm,
    required Uint8List key,
    required Uint8List input,
  }) => _unsupported();

  static Uint8List hash({
    required CryptoNativeHashAlgorithm algorithm,
    required Uint8List input,
  }) => _unsupported();

  static CryptoNativeHashSession createHashSession(
    CryptoNativeHashAlgorithm algorithm,
  ) => _unsupported();

  static CryptoNativeAsymmetricKey generateAsymmetricKey({
    required CryptoNativeAsymmetricAlgorithm algorithm,
  }) => _unsupported();

  static CryptoNativeAsymmetricKey parseAsymmetricKey({
    required Uint8List pem,
    CryptoNativeCredentialHandle? passphrase,
  }) => _unsupported();

  static CryptoNativeAsymmetricKey parseAsymmetricKeyFile({
    required String path,
    Uint8List? expectedSha256,
    CryptoNativeCredentialHandle? passphrase,
  }) => _unsupported();

  static List<int> hotpBatch(List<CryptoNativeHotpInput> inputs) =>
      _unsupported();

  static Uint8List chacha20Keystream({
    required Uint8List key,
    required Uint8List nonce,
    required int outputLength,
  }) => _unsupported();

  static Uint8List processAead({
    required CryptoNativeAeadAlgorithm algorithm,
    required bool encrypt,
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List associatedData,
    required Uint8List input,
  }) => _unsupported();

  static CryptoNativeFileSession createFileSession({
    required CryptoNativeKeyHandle payloadKeyMaterial,
    required int payloadKeyMaterialBits,
    required Uint8List fileSalt,
    required String algorithmId,
    required List<CryptoNativeAeadAlgorithm> stages,
    required Uint8List nonceSeed,
    required Uint8List header,
  }) => _unsupported();

  static T _unsupported<T>() {
    throw UnsupportedError('Native crypto is unavailable on this target.');
  }
}

Future<CryptoNativeVeraCryptOpenResult> openVeraCryptSessionAsync({
  required CryptoNativeCredentialHandle? credential,
  required Uint8List? keyFilePool,
  required Uint8List header,
  required int pim,
  required int kdfMask,
  required int cipherChainMask,
  int? iterationOverride,
  int? argon2MemoryKibOverride,
}) => throw UnsupportedError('Native crypto unavailable');

Future<CryptoNativeVeraCryptCreateResult> createVeraCryptSessionAsync({
  required CryptoNativeCredentialHandle credential,
  required Uint8List? keyFilePool,
  required int pim,
  required int kdfId,
  required int cipherChainId,
  required int hiddenVolumeSize,
  required int volumeSize,
  required int encryptedAreaStart,
  required int encryptedAreaLength,
  required int sectorSize,
  int? iterationOverride,
  int? argon2MemoryKibOverride,
}) => throw UnsupportedError('Native crypto unavailable');

Future<void> cryptVeraCryptNativeSessionAsync(
  CryptoNativeVeraCryptSession session,
  Uint8List bytes, {
  required int dataUnitStart,
  required bool encrypt,
}) => throw UnsupportedError('Native crypto unavailable');
