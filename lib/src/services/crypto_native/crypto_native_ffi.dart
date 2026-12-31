import 'dart:async';
import 'dart:ffi';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../core/crypto/strict_utf8_validation.dart';
import '../../core/security/sensitive_bytes.dart';

import 'package:ffi/ffi.dart';

import 'crypto_native_bindings.dart';
import 'crypto_native_credential_handle_ffi.dart';
import 'crypto_native_integer_buffers.dart';
import 'crypto_native_models.dart';
import 'crypto_native_protected_key_ffi.dart';
import 'crypto_native_vault_v1_ffi.dart';
import 'native_background_call.dart';
import 'veracrypt_background_bindings.dart';

export 'crypto_native_models.dart';
export 'crypto_native_protected_key_ffi.dart' show CryptoNativeProtectedKey;

typedef _FfiCryptoNativeCredentialHandle = CryptoNativeCredentialHandleFfi;

T _withTransientUtf8<T>(
  String value,
  T Function(_AllocatedBuffer buffer, int length) operation,
) {
  StrictUtf8Validation.encodedLength(value);
  final encoded = Uint8List.fromList(utf8.encode(value));
  final buffer = _AllocatedBuffer.fromBytes(encoded);
  try {
    return operation(buffer, encoded.length);
  } finally {
    wipeSensitiveListBestEffort(encoded);
    buffer.dispose();
  }
}

void _checkNativeResult(int code, String operation) {
  if (code != 0) {
    throw CryptoNativeException(operation: operation, code: code);
  }
}

_FfiCryptoNativeCredentialHandle _requireNativeCredential(
  CryptoNativeCredentialHandle credential,
  String argumentName,
) {
  if (credential is! _FfiCryptoNativeCredentialHandle) {
    throw ArgumentError.value(credential, argumentName);
  }
  credential.requireActiveForFfi();
  return credential;
}

/// Stable Dart facade for the native cryptographic ABI.
///
/// Implementations are grouped by responsibility below so this public API
/// remains easy to audit without coupling every native primitive together.
final class CryptoNative {
  const CryptoNative._();

  static const int expectedAbiVersion = 1;
  static const int requiredCapabilities = 0x77fffffbffdf;
  static const int authenticationFailedCode = 7;
  static const int bufferTooSmallCode = 8;
  static const int invalidLengthCode = 2;

  static int get abiVersion => cvtCryptoCoreAbiVersion();

  static int get capabilities => cvtCryptoCoreCapabilities();

  static bool get isSupported =>
      abiVersion == expectedAbiVersion &&
      capabilities & requiredCapabilities == requiredCapabilities;

  static CryptoNativeCredentialStrength credentialStrength(
    CryptoNativeCredentialHandle credential,
  ) {
    final native = _requireNativeCredential(credential, 'credential');
    final output = calloc<Uint8>();
    try {
      _checkNativeResult(
        cvtCryptoProtectedCredentialStrength(
          native.handleForNativePlatformUse,
          output,
        ),
        'protected_credential_strength',
      );
      return CryptoNativeCredentialStrength.fromCode(output.value);
    } finally {
      calloc.free(output);
    }
  }

  static CryptoNativeCredentialHandle generatePasswordCredential({
    required int length,
  }) {
    if (length < 12 || length > 128) {
      throw ArgumentError.value(length, 'length');
    }
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _checkNativeResult(
        cvtCryptoProtectedCredentialGenerate(
          length,
          outputHandle,
          outputProtection,
        ),
        'protected_credential_generate',
      );
      final credential = _FfiCryptoNativeCredentialHandle.adopt(
        outputHandle.value,
      );
      final reported = CryptoNativeMemoryProtection.fromCode(
        outputProtection.value,
      );
      if (credential.protection != reported) {
        credential.dispose();
        throw const CryptoNativeException(
          operation: 'protected_credential_generate_protection',
          code: 5,
        );
      }
      return credential;
    } finally {
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  /// Creates a short-lived native handle for already-sanitized display
  /// metadata. This helper is not used for QR/seed input; seeds must arrive
  /// through a native protected handle supplied by the scanner/parser.
  static CryptoNativeCredentialHandle createDisplayCredential(
    String value, {
    int maximumUtf8Bytes = 4096,
  }) {
    if (maximumUtf8Bytes <= 0 || maximumUtf8Bytes > 64 * 1024) {
      throw ArgumentError.value(maximumUtf8Bytes, 'maximumUtf8Bytes');
    }
    final units = Uint16List.fromList(value.codeUnits);
    final input = calloc<Uint16>(units.isEmpty ? 1 : units.length);
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      if (units.isNotEmpty) {
        input.asTypedList(units.length).setAll(0, units);
      }
      _checkNativeResult(
        cvtCryptoProtectedSecretCreateUtf16(
          input,
          units.length,
          maximumUtf8Bytes,
          outputHandle,
          outputProtection,
        ),
        'protected_display_credential_create',
      );
      return _FfiCryptoNativeCredentialHandle.adopt(outputHandle.value);
    } finally {
      calloc.free(input);
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  /// Parses a protected `otpauth://` URI in Rust. The URI credential remains
  /// caller-owned; the returned credential is a newly-owned protected seed
  /// handle and the byte projection contains metadata only.
  static CryptoNativeProtectedCredentialParseResult
  parseAuthenticatorExtendedV1OtpAuth(
    CryptoNativeCredentialHandle protectedUri, {
    int outputCapacity = 16 * 1024,
  }) {
    if (outputCapacity <= 0 || outputCapacity > 64 * 1024) {
      throw ArgumentError.value(outputCapacity, 'outputCapacity');
    }
    final uri = _requireNativeCredential(protectedUri, 'protectedUri');
    final output = _AllocatedBuffer(outputCapacity);
    final outputLength = calloc<IntPtr>();
    final seedHandle = calloc<Uint64>();
    final seedProtection = calloc<Uint8>();
    try {
      _checkNativeResult(
        cvtAuthenticatorExtendedV1ParseOtpAuth(
          uri.handleForNativePlatformUse,
          output.pointer,
          outputCapacity,
          outputLength,
          seedHandle,
          seedProtection,
        ),
        'authenticator_extended_v1_parse_otpauth',
      );
      if (outputLength.value <= 0 || outputLength.value > outputCapacity) {
        throw const CryptoNativeException(
          operation: 'authenticator_extended_v1_parse_otpauth_length',
          code: 2,
        );
      }
      final seed = _FfiCryptoNativeCredentialHandle.adopt(seedHandle.value);
      try {
        final reported = CryptoNativeMemoryProtection.fromCode(
          seedProtection.value,
        );
        if (seed.protection != reported) {
          throw const CryptoNativeException(
            operation: 'authenticator_extended_v1_parse_otpauth_protection',
            code: 5,
          );
        }
        return CryptoNativeProtectedCredentialParseResult(
          metadata: Uint8List.fromList(
            output.bytes.sublist(0, outputLength.value),
          ),
          credential: seed,
        );
      } catch (_) {
        seed.dispose();
        rethrow;
      }
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(seedHandle);
      calloc.free(seedProtection);
    }
  }

  static Uint8List randomBytes(int length) =>
      _CryptoNativeVeraCryptFfi.randomBytes(length);

  /// Copies sensitive Dart-owned bytes into an explicitly disposable native
  /// allocation.
  ///
  /// The caller remains responsible for clearing [source]. [dispose] invokes
  /// the Rust secure-zero primitive before releasing the native allocation.
  static CryptoNativeBuffer copyToNativeSensitiveBuffer(Uint8List source) =>
      _AllocatedBuffer.fromBytes(source);

  static CryptoNativeDerivedKeyFileResult deriveKeyFileMaterial({
    required CryptoNativeCredentialHandle credential,
    required Uint8List saltTextBytes,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    required int outputLength,
  }) => _CryptoNativeVeraCryptFfi.deriveKeyFileMaterial(
    credential: credential,
    saltTextBytes: saltTextBytes,
    memoryKib: memoryKib,
    iterations: iterations,
    parallelism: parallelism,
    outputLength: outputLength,
  );

  static CryptoNativeSaltedPasswordDefinitionResult
  deriveSaltedPasswordDefinition({
    required CryptoNativeCredentialHandle credential,
    required Uint8List saltBytes,
    required int memoryKib,
    required int iterations,
    required int parallelism,
  }) => _CryptoNativeVeraCryptFfi.deriveSaltedPasswordDefinition(
    credential: credential,
    saltBytes: saltBytes,
    memoryKib: memoryKib,
    iterations: iterations,
    parallelism: parallelism,
  );

  static CryptoNativeVeraCryptOpenResult openVeraCryptSession({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFilePool,
    required Uint8List header,
    required int pim,
    required int kdfMask,
    required int cipherChainMask,
    int? iterationOverride,
    int? argon2MemoryKibOverride,
  }) => _CryptoNativeVeraCryptFfi.openVeraCryptSession(
    credential: credential,
    keyFilePool: keyFilePool,
    header: header,
    pim: pim,
    kdfMask: kdfMask,
    cipherChainMask: cipherChainMask,
    iterationOverride: iterationOverride,
    argon2MemoryKibOverride: argon2MemoryKibOverride,
    background: false,
  ) as CryptoNativeVeraCryptOpenResult;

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
  }) => _CryptoNativeVeraCryptFfi.createVeraCryptSession(
    credential: credential,
    keyFilePool: keyFilePool,
    pim: pim,
    kdfId: kdfId,
    cipherChainId: cipherChainId,
    hiddenVolumeSize: hiddenVolumeSize,
    volumeSize: volumeSize,
    encryptedAreaStart: encryptedAreaStart,
    encryptedAreaLength: encryptedAreaLength,
    sectorSize: sectorSize,
    iterationOverride: iterationOverride,
    argon2MemoryKibOverride: argon2MemoryKibOverride,
    background: false,
  ) as CryptoNativeVeraCryptCreateResult;

  static int credentialEditReserve(int maximum) =>
      cvtCryptoCredentialEditReserve(maximum);

  static CryptoNativeMemoryProtection probeSecureMemory(int capacity) =>
      probeSecureMemoryDetailed(capacity).protection;

  static CryptoNativeSecureMemoryProbe probeSecureMemoryDetailed(
    int capacity,
  ) => _CryptoNativeCredentialFfi.probeSecureMemoryDetailed(capacity);

  static CryptoNativeSecureMemoryProbe probeArgon2WorkspaceDetailed(
    int capacity,
  ) => _CryptoNativeCredentialFfi.probeArgon2WorkspaceDetailed(capacity);

  static void authorizeUnlockedMemoryForSession({required bool allowed}) {
    _CryptoNativeCredentialFfi.authorizeUnlockedMemoryForSession(
      allowed: allowed,
    );
  }

  static CryptoNativeCredentialHandle adoptNativeCredentialHandle(int handle) {
    return _CryptoNativeCredentialFfi.adoptNativeCredentialHandle(handle);
  }

  static CryptoNativeArgon2idKeyResult deriveArgon2idKey({
    required CryptoNativeCredentialHandle password,
    required Uint8List salt,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    int outputLength = 32,
  }) => _CryptoNativeCredentialFfi.deriveArgon2idKey(
    password: password,
    salt: salt,
    memoryKib: memoryKib,
    iterations: iterations,
    parallelism: parallelism,
    outputLength: outputLength,
  );

  static CryptoNativeCredentialHandle hotpCredential({
    required CryptoNativeCredentialHandle base32Secret,
    required CryptoNativeHmacAlgorithm algorithm,
    required int counter,
    required int digits,
  }) => _CryptoNativeCredentialFfi.hotpCredential(
    base32Secret: base32Secret,
    algorithm: algorithm,
    counter: counter,
    digits: digits,
  );

  static CryptoNativeVaultV1OpenResult createPasswordVaultV1({
    required CryptoNativeCredentialHandle primaryCredential,
    CryptoNativeCredentialHandle? decoyCredential,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    List<CryptoNativeAeadAlgorithm> stages = const <CryptoNativeAeadAlgorithm>[
      CryptoNativeAeadAlgorithm.xchacha20Poly1305,
    ],
  }) => _CryptoNativeCredentialFfi.createPasswordVaultV1(
    primaryCredential: primaryCredential,
    decoyCredential: decoyCredential,
    memoryKib: memoryKib,
    iterations: iterations,
    parallelism: parallelism,
    stages: stages,
  );

  static CryptoNativeVaultV1OpenResult unlockPasswordVaultV1({
    required Uint8List container,
    required CryptoNativeCredentialHandle credential,
  }) => _CryptoNativeCredentialFfi.unlockPasswordVaultV1(
    container: container,
    credential: credential,
  );

  static CryptoNativeVaultV1ImportPlan createPasswordVaultV1ImportPlan({
    required String path,
  }) => CryptoNativeVaultV1Ffi.createImportPlan(path: path);

  static void secureOverwriteFile(
    String path, {
    required bool deleteAfterOverwrite,
  }) {
    _CryptoNativePrimitiveFfi.secureOverwriteFile(
      path,
      deleteAfterOverwrite: deleteAfterOverwrite,
    );
  }

  static Uint8List hkdfSha256({
    required Uint8List inputKeyMaterial,
    required Uint8List salt,
    required Uint8List info,
    required int outputLength,
  }) => _CryptoNativePrimitiveFfi.hkdfSha256(
    inputKeyMaterial: inputKeyMaterial,
    salt: salt,
    info: info,
    outputLength: outputLength,
  );

  static Uint8List hmac({
    required CryptoNativeHmacAlgorithm algorithm,
    required Uint8List key,
    required Uint8List input,
  }) => _CryptoNativePrimitiveFfi.hmac(
    algorithm: algorithm,
    key: key,
    input: input,
  );

  static Uint8List hash({
    required CryptoNativeHashAlgorithm algorithm,
    required Uint8List input,
  }) => _CryptoNativePrimitiveFfi.hash(algorithm: algorithm, input: input);

  static CryptoNativeHashSession createHashSession(
    CryptoNativeHashAlgorithm algorithm,
  ) => _CryptoNativePrimitiveFfi.createHashSession(algorithm);

  static CryptoNativeAsymmetricKey generateAsymmetricKey({
    required CryptoNativeAsymmetricAlgorithm algorithm,
  }) => _CryptoNativePrimitiveFfi.generateAsymmetricKey(algorithm: algorithm);

  static CryptoNativeAsymmetricKey parseAsymmetricKey({
    required Uint8List pem,
    CryptoNativeCredentialHandle? passphrase,
  }) => _CryptoNativePrimitiveFfi.parseAsymmetricKey(
    pem: pem,
    passphrase: passphrase,
  );

  static CryptoNativeAsymmetricKey parseAsymmetricKeyFile({
    required String path,
    Uint8List? expectedSha256,
    CryptoNativeCredentialHandle? passphrase,
  }) => _CryptoNativePrimitiveFfi.parseAsymmetricKeyFile(
    path: path,
    expectedSha256: expectedSha256,
    passphrase: passphrase,
  );

  static List<int> hotpBatch(List<CryptoNativeHotpInput> inputs) =>
      _CryptoNativePrimitiveFfi.hotpBatch(inputs);

  static Uint8List chacha20Keystream({
    required Uint8List key,
    required Uint8List nonce,
    required int outputLength,
  }) => _CryptoNativePrimitiveFfi.chacha20Keystream(
    key: key,
    nonce: nonce,
    outputLength: outputLength,
  );

  static Uint8List processAead({
    required CryptoNativeAeadAlgorithm algorithm,
    required bool encrypt,
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List associatedData,
    required Uint8List input,
  }) => _CryptoNativePrimitiveFfi.processAead(
    algorithm: algorithm,
    encrypt: encrypt,
    key: key,
    nonce: nonce,
    associatedData: associatedData,
    input: input,
  );

  static CryptoNativeFileSession createFileSession({
    required CryptoNativeKeyHandle payloadKeyMaterial,
    required int payloadKeyMaterialBits,
    required Uint8List fileSalt,
    required String algorithmId,
    required List<CryptoNativeAeadAlgorithm> stages,
    required Uint8List nonceSeed,
    required Uint8List header,
  }) => _CryptoNativePrimitiveFfi.createFileSession(
    payloadKeyMaterial: payloadKeyMaterial,
    payloadKeyMaterialBits: payloadKeyMaterialBits,
    fileSalt: fileSalt,
    algorithmId: algorithmId,
    stages: stages,
    nonceSeed: nonceSeed,
    header: header,
  );

  static _FfiCryptoNativeCredentialHandle _requireCredential(
    CryptoNativeCredentialHandle credential,
    String argumentName,
  ) => _requireNativeCredential(credential, argumentName);

  static void _check(int code, String operation) {
    _checkNativeResult(code, operation);
  }
}

// A started background call owns the allocations and duplicate until its
// final poll, including when the result is no longer wanted by the page.
FutureOr<T> _settleVeraCryptCall<T>(
  FutureOr<int> Function() start,
  T Function(int) adopt,
  void Function() release,
) {
  var pending = false;
  try {
    final code = start();
    if (code is Future<int>) {
      pending = true;
      return code.then(adopt).whenComplete(release);
    }
    return adopt(code);
  } finally {
    if (!pending) release();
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
}) async => _CryptoNativeVeraCryptFfi.openVeraCryptSession(
  credential: credential,
  keyFilePool: keyFilePool,
  header: header,
  pim: pim,
  kdfMask: kdfMask,
  cipherChainMask: cipherChainMask,
  iterationOverride: iterationOverride,
  argon2MemoryKibOverride: argon2MemoryKibOverride,
  background: true,
);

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
}) async => _CryptoNativeVeraCryptFfi.createVeraCryptSession(
  credential: credential,
  keyFilePool: keyFilePool,
  pim: pim,
  kdfId: kdfId,
  cipherChainId: cipherChainId,
  hiddenVolumeSize: hiddenVolumeSize,
  volumeSize: volumeSize,
  encryptedAreaStart: encryptedAreaStart,
  encryptedAreaLength: encryptedAreaLength,
  sectorSize: sectorSize,
  iterationOverride: iterationOverride,
  argon2MemoryKibOverride: argon2MemoryKibOverride,
  background: true,
);

final class _CryptoNativeVeraCryptFfi {
  const _CryptoNativeVeraCryptFfi._();

  static void _check(int code, String operation) {
    _checkNativeResult(code, operation);
  }

  static Uint8List randomBytes(int length) {
    if (length <= 0) {
      throw ArgumentError.value(length, 'length');
    }
    final output = _AllocatedBuffer(length);
    try {
      _check(cvtCryptoRandomFill(output.pointer, length), 'random_fill');
      return Uint8List.fromList(output.bytes);
    } finally {
      output.dispose();
    }
  }

  static CryptoNativeDerivedKeyFileResult deriveKeyFileMaterial({
    required CryptoNativeCredentialHandle credential,
    required Uint8List saltTextBytes,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    required int outputLength,
  }) {
    if (saltTextBytes.isEmpty ||
        outputLength < 32 ||
        outputLength > 1024 * 1024) {
      throw ArgumentError('Invalid derived key-file parameters.');
    }
    final saltText = _AllocatedBuffer.fromBytes(saltTextBytes);
    final output = _AllocatedBuffer(outputLength);
    final actualOutputLength = calloc<IntPtr>();
    final workspaceProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedCredentialDeriveKeyFile(
          credential.handleForNativePlatformUse,
          saltText.pointer,
          saltText.length,
          memoryKib,
          iterations,
          parallelism,
          outputLength,
          output.pointer,
          output.length,
          actualOutputLength,
          workspaceProtection,
        ),
        'protected_credential_derive_key_file',
      );
      if (actualOutputLength.value != outputLength) {
        throw const CryptoNativeException(
          operation: 'protected_credential_derive_key_file_length',
          code: 2,
        );
      }
      return CryptoNativeDerivedKeyFileResult(
        bytes: Uint8List.fromList(output.bytes),
        workspaceProtection: CryptoNativeMemoryProtection.fromCode(
          workspaceProtection.value,
        ),
      );
    } finally {
      saltText.dispose();
      output.dispose();
      calloc.free(actualOutputLength);
      calloc.free(workspaceProtection);
    }
  }

  static CryptoNativeSaltedPasswordDefinitionResult
  deriveSaltedPasswordDefinition({
    required CryptoNativeCredentialHandle credential,
    required Uint8List saltBytes,
    required int memoryKib,
    required int iterations,
    required int parallelism,
  }) {
    if (saltBytes.length < 16 || saltBytes.length > 16 * 1024) {
      throw ArgumentError.value(saltBytes.length, 'saltBytes');
    }
    final salt = _AllocatedBuffer.fromBytes(saltBytes);
    final outputCapacity = 256 + ((saltBytes.length * 4 + 2) ~/ 3);
    final output = _AllocatedBuffer(outputCapacity);
    final outputLength = calloc<IntPtr>();
    final workspaceProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedCredentialDeriveSaltedPassword(
          credential.handleForNativePlatformUse,
          salt.pointer,
          salt.length,
          memoryKib,
          iterations,
          parallelism,
          output.pointer,
          outputCapacity,
          outputLength,
          workspaceProtection,
        ),
        'protected_credential_derive_salted_password',
      );
      if (outputLength.value <= 0 || outputLength.value > outputCapacity) {
        throw const CryptoNativeException(
          operation: 'protected_credential_derive_salted_password_length',
          code: 5,
        );
      }
      return CryptoNativeSaltedPasswordDefinitionResult(
        bytes: Uint8List.fromList(output.bytes.sublist(0, outputLength.value)),
        workspaceProtection: CryptoNativeMemoryProtection.fromCode(
          workspaceProtection.value,
        ),
      );
    } finally {
      salt.dispose();
      output.dispose();
      calloc.free(outputLength);
      calloc.free(workspaceProtection);
    }
  }

  static FutureOr<CryptoNativeVeraCryptOpenResult> openVeraCryptSession({
    required bool background,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFilePool,
    required Uint8List header,
    required int pim,
    required int kdfMask,
    required int cipherChainMask,
    int? iterationOverride,
    int? argon2MemoryKibOverride,
  }) {
    if (header.length != 512 ||
        pim < 0 ||
        pim > 5000 ||
        kdfMask <= 0 ||
        kdfMask > 0x3f ||
        cipherChainMask <= 0 ||
        cipherChainMask > 0x7fff ||
        (keyFilePool != null &&
            keyFilePool.length != 64 &&
            keyFilePool.length != 128)) {
      throw ArgumentError('Invalid VeraCrypt session-open parameters.');
    }
    final keyFile = _AllocatedBuffer.fromBytes(keyFilePool ?? Uint8List(0));
    final encryptedHeader = _AllocatedBuffer.fromBytes(header);
    final metadata = _AllocatedBuffer(64);
    final outputHandle = calloc<Uint64>();
    var adopted = false;
    CryptoNativeCredentialHandle? lease;
    CryptoNativeVeraCryptOpenResult finish(int code) {
      _check(code, 'veracrypt_session_open');
      final decoded = decodeVeraCryptSessionMetadata(metadata.bytes);
      final session = _FfiCryptoNativeVeraCryptSession(
        outputHandle.value,
        decoded.keyProtection,
      );
      adopted = true;
      return CryptoNativeVeraCryptOpenResult(
        session: session,
        metadata: decoded,
      );
    }

    void release() {
      if (!adopted && outputHandle.value != 0) {
        cvtCryptoVeraCryptSessionDestroy(outputHandle.value);
      }
      keyFile.dispose();
      encryptedHeader.dispose();
      metadata.dispose();
      calloc.free(outputHandle);
      lease?.dispose();
    }

    return _settleVeraCryptCall(
      () {
        if (background) lease = credential?.duplicate();
        return invokeVeraCryptSessionOpen(
          background,
          (lease ?? credential)?.handleForNativePlatformUse ?? 0,
          keyFile.pointer,
          keyFile.length,
          encryptedHeader.pointer,
          encryptedHeader.length,
          pim,
          kdfMask,
          cipherChainMask,
          iterationOverride ?? 0,
          argon2MemoryKibOverride ?? 0,
          outputHandle,
          metadata.pointer,
          metadata.length,
        );
      },
      finish,
      release,
    );
  }

  static FutureOr<CryptoNativeVeraCryptCreateResult> createVeraCryptSession({
    required bool background,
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
  }) {
    if (pim < 0 ||
        pim > 5000 ||
        kdfId < 0 ||
        kdfId > 5 ||
        cipherChainId < 0 ||
        cipherChainId > 14 ||
        hiddenVolumeSize < 0 ||
        volumeSize <= 0 ||
        encryptedAreaStart < 0 ||
        encryptedAreaLength <= 0 ||
        sectorSize < 16 ||
        sectorSize % 16 != 0 ||
        (keyFilePool != null &&
            keyFilePool.length != 64 &&
            keyFilePool.length != 128)) {
      throw ArgumentError('Invalid VeraCrypt session-create parameters.');
    }
    final keyFile = _AllocatedBuffer.fromBytes(keyFilePool ?? Uint8List(0));
    final primaryHeader = _AllocatedBuffer(512);
    final backupHeader = _AllocatedBuffer(512);
    final metadata = _AllocatedBuffer(64);
    final outputHandle = calloc<Uint64>();
    var adopted = false;
    CryptoNativeCredentialHandle? lease;
    CryptoNativeVeraCryptCreateResult finish(int code) {
      _check(code, 'veracrypt_session_create');
      final decoded = decodeVeraCryptSessionMetadata(metadata.bytes);
      final session = _FfiCryptoNativeVeraCryptSession(
        outputHandle.value,
        decoded.keyProtection,
      );
      adopted = true;
      return CryptoNativeVeraCryptCreateResult(
        session: session,
        metadata: decoded,
        primaryHeader: Uint8List.fromList(primaryHeader.bytes),
        backupHeader: Uint8List.fromList(backupHeader.bytes),
      );
    }

    void release() {
      if (!adopted && outputHandle.value != 0) {
        cvtCryptoVeraCryptSessionDestroy(outputHandle.value);
      }
      keyFile.dispose();
      primaryHeader.dispose();
      backupHeader.dispose();
      metadata.dispose();
      calloc.free(outputHandle);
      lease?.dispose();
    }

    return _settleVeraCryptCall(
      () {
        if (background) lease = credential.duplicate();
        return invokeVeraCryptSessionCreate(
          background,
          (lease ?? credential).handleForNativePlatformUse,
          keyFile.pointer,
          keyFile.length,
          pim,
          kdfId,
          cipherChainId,
          iterationOverride ?? 0,
          argon2MemoryKibOverride ?? 0,
          hiddenVolumeSize,
          volumeSize,
          encryptedAreaStart,
          encryptedAreaLength,
          sectorSize,
          primaryHeader.pointer,
          primaryHeader.length,
          backupHeader.pointer,
          backupHeader.length,
          outputHandle,
          metadata.pointer,
          metadata.length,
        );
      },
      finish,
      release,
    );
  }
}

final class _CryptoNativeCredentialFfi {
  const _CryptoNativeCredentialFfi._();

  static void _check(int code, String operation) {
    _checkNativeResult(code, operation);
  }

  static CryptoNativeSecureMemoryProbe probeSecureMemoryDetailed(int capacity) {
    return _probeSecureMemoryDetailed(
      capacity,
      operation: cvtCryptoSecureMemoryProbeDetailed,
      operationName: 'secure_memory_probe_detailed',
    );
  }

  static CryptoNativeSecureMemoryProbe probeArgon2WorkspaceDetailed(
    int capacity,
  ) {
    return _probeSecureMemoryDetailed(
      capacity,
      operation: cvtCryptoArgon2WorkspaceProbeDetailed,
      operationName: 'argon2_workspace_probe_detailed',
    );
  }

  static CryptoNativeSecureMemoryProbe _probeSecureMemoryDetailed(
    int capacity, {
    required int Function(
      int,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Pointer<Uint32>,
      Pointer<Uint64>,
      Pointer<Uint64>,
      Pointer<Uint64>,
      Pointer<Uint64>,
    )
    operation,
    required String operationName,
  }) {
    if (capacity <= 0) {
      throw ArgumentError.value(capacity, 'capacity');
    }
    final outputProtection = calloc<Uint8>();
    final outputFailureReason = calloc<Uint8>();
    final outputOsErrorCode = calloc<Uint32>();
    final outputRequestedBytes = calloc<Uint64>();
    final outputWorkingSetMinimumBytes = calloc<Uint64>();
    final outputWorkingSetMaximumBytes = calloc<Uint64>();
    final outputAttemptedMinimumBytes = calloc<Uint64>();
    try {
      _check(
        operation(
          capacity,
          outputProtection,
          outputFailureReason,
          outputOsErrorCode,
          outputRequestedBytes,
          outputWorkingSetMinimumBytes,
          outputWorkingSetMaximumBytes,
          outputAttemptedMinimumBytes,
        ),
        operationName,
      );
      return CryptoNativeSecureMemoryProbe(
        protection: CryptoNativeMemoryProtection.fromCode(
          outputProtection.value,
        ),
        failureReason: CryptoNativeMemoryLockFailureReason.fromCode(
          outputFailureReason.value,
        ),
        osErrorCode: outputOsErrorCode.value,
        requestedBytes: outputRequestedBytes.value,
        workingSetMinimumBytes: outputWorkingSetMinimumBytes.value,
        workingSetMaximumBytes: outputWorkingSetMaximumBytes.value,
        attemptedMinimumBytes: outputAttemptedMinimumBytes.value,
      );
    } finally {
      calloc.free(outputProtection);
      calloc.free(outputFailureReason);
      calloc.free(outputOsErrorCode);
      calloc.free(outputRequestedBytes);
      calloc.free(outputWorkingSetMinimumBytes);
      calloc.free(outputWorkingSetMaximumBytes);
      calloc.free(outputAttemptedMinimumBytes);
    }
  }

  static void authorizeUnlockedMemoryForSession({required bool allowed}) {
    _check(
      cvtCryptoSecureMemorySetSessionConsent(allowed ? 1 : 0),
      'secure_memory_set_session_consent',
    );
  }

  /// Takes ownership of a credential handle created by a platform-native
  /// secure input component in this process.
  static CryptoNativeCredentialHandle adoptNativeCredentialHandle(int handle) {
    if (handle <= 0) {
      throw ArgumentError.value(handle, 'handle');
    }
    return _FfiCryptoNativeCredentialHandle.adopt(handle);
  }

  static CryptoNativeArgon2idKeyResult deriveArgon2idKey({
    required CryptoNativeCredentialHandle password,
    required Uint8List salt,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    int outputLength = 32,
  }) {
    if (password is! _FfiCryptoNativeCredentialHandle) {
      throw ArgumentError.value(password, 'password');
    }
    password.requireActiveForFfi();
    final saltBuffer = _AllocatedBuffer.fromBytes(salt);
    final outputHandle = calloc<Uint64>();
    final outputKeyProtection = calloc<Uint8>();
    final outputWorkspaceProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedSecretArgon2idDerive(
          password.handleForNativePlatformUse,
          saltBuffer.pointer,
          salt.length,
          memoryKib,
          iterations,
          parallelism,
          outputLength,
          outputHandle,
          outputKeyProtection,
          outputWorkspaceProtection,
        ),
        'protected_secret_argon2id_derive',
      );
      return CryptoNativeArgon2idKeyResult(
        key: FfiCryptoNativeKeyHandle.adoptDerived(
          outputHandle.value,
          length: outputLength,
          protection: CryptoNativeMemoryProtection.fromCode(
            outputKeyProtection.value,
          ),
        ),
        workspaceProtection: CryptoNativeMemoryProtection.fromCode(
          outputWorkspaceProtection.value,
        ),
      );
    } finally {
      saltBuffer.dispose();
      calloc.free(outputHandle);
      calloc.free(outputKeyProtection);
      calloc.free(outputWorkspaceProtection);
    }
  }

  static CryptoNativeCredentialHandle hotpCredential({
    required CryptoNativeCredentialHandle base32Secret,
    required CryptoNativeHmacAlgorithm algorithm,
    required int counter,
    required int digits,
  }) {
    final secret = _requireCredential(base32Secret, 'base32Secret');
    if (counter < 0 || counter > 0x7fffffffffffffff) {
      throw ArgumentError.value(counter, 'counter');
    }
    if (digits < 6 || digits > 8) {
      throw ArgumentError.value(digits, 'digits');
    }
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedCredentialHotpBase32(
          secret.handleForNativePlatformUse,
          algorithm.id,
          counter,
          digits,
          outputHandle,
          outputProtection,
        ),
        'protected_credential_hotp_base32',
      );
      return _FfiCryptoNativeCredentialHandle.adopt(outputHandle.value);
    } finally {
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  static CryptoNativeVaultV1OpenResult createPasswordVaultV1({
    required CryptoNativeCredentialHandle primaryCredential,
    CryptoNativeCredentialHandle? decoyCredential,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    required List<CryptoNativeAeadAlgorithm> stages,
  }) {
    final primary = _requireCredential(primaryCredential, 'primaryCredential');
    final decoy = decoyCredential == null
        ? null
        : _requireCredential(decoyCredential, 'decoyCredential');
    if (stages.isEmpty ||
        stages.length > 8 ||
        stages.toSet().length != stages.length) {
      throw ArgumentError.value(stages, 'stages');
    }
    final stageIds = calloc<Uint32>(stages.length);
    try {
      for (var index = 0; index < stages.length; index += 1) {
        stageIds[index] = stages[index].id;
      }
      return _openVaultV1((handle, view, keyProtection, workspaceProtection) {
        return cvtVault1Create(
          primary.handleForNativePlatformUse,
          decoy?.handleForNativePlatformUse ?? 0,
          memoryKib,
          iterations,
          parallelism,
          stageIds,
          stages.length,
          handle,
          view,
          keyProtection,
          workspaceProtection,
        );
      }, 'vault1_create');
    } finally {
      calloc.free(stageIds);
    }
  }

  static CryptoNativeVaultV1OpenResult unlockPasswordVaultV1({
    required Uint8List container,
    required CryptoNativeCredentialHandle credential,
  }) {
    if (container.isEmpty || container.length > 16 * 1024 * 1024) {
      throw ArgumentError.value(container.length, 'container');
    }
    final nativeCredential = _requireCredential(credential, 'credential');
    final containerBuffer = _AllocatedBuffer.fromBytes(container);
    try {
      return _openVaultV1((handle, view, keyProtection, workspaceProtection) {
        return cvtVault1Unlock(
          containerBuffer.pointer,
          container.length,
          nativeCredential.handleForNativePlatformUse,
          handle,
          view,
          keyProtection,
          workspaceProtection,
        );
      }, 'vault1_unlock');
    } finally {
      containerBuffer.dispose();
    }
  }

  static _FfiCryptoNativeCredentialHandle _requireCredential(
    CryptoNativeCredentialHandle credential,
    String argumentName,
  ) {
    if (credential is! _FfiCryptoNativeCredentialHandle) {
      throw ArgumentError.value(credential, argumentName);
    }
    credential.requireActiveForFfi();
    return credential;
  }

  static CryptoNativeVaultV1OpenResult _openVaultV1(
    int Function(
      Pointer<Uint64> handle,
      Pointer<Uint8> view,
      Pointer<Uint8> keyProtection,
      Pointer<Uint8> workspaceProtection,
    )
    operation,
    String operationName,
  ) {
    final handle = calloc<Uint64>();
    final view = calloc<Uint8>();
    final keyProtection = calloc<Uint8>();
    final workspaceProtection = calloc<Uint8>();
    try {
      _check(
        operation(handle, view, keyProtection, workspaceProtection),
        operationName,
      );
      try {
        return CryptoNativeVaultV1OpenResult(
          session: CryptoNativeVaultV1Ffi.adoptSession(handle.value),
          viewIndex: view.value,
          keyProtection: CryptoNativeMemoryProtection.fromCode(
            keyProtection.value,
          ),
          workspaceProtection: CryptoNativeMemoryProtection.fromCode(
            workspaceProtection.value,
          ),
        );
      } catch (_) {
        cvtVault1SessionDestroy(handle.value);
        rethrow;
      }
    } finally {
      calloc.free(handle);
      calloc.free(view);
      calloc.free(keyProtection);
      calloc.free(workspaceProtection);
    }
  }
}

final class _CryptoNativePrimitiveFfi {
  const _CryptoNativePrimitiveFfi._();

  static _FfiCryptoNativeCredentialHandle _requireCredential(
    CryptoNativeCredentialHandle credential,
    String argumentName,
  ) => _requireNativeCredential(credential, argumentName);

  static void secureOverwriteFile(
    String path, {
    required bool deleteAfterOverwrite,
  }) {
    if (path.isEmpty) {
      throw ArgumentError.value(path, 'path');
    }
    _withTransientUtf8(path, (buffer, length) {
      _check(
        cvtCryptoSecureOverwriteDelete(
          buffer.pointer,
          length,
          deleteAfterOverwrite ? 1 : 0,
        ),
        'secure_overwrite_delete',
      );
    });
  }

  static Uint8List hkdfSha256({
    required Uint8List inputKeyMaterial,
    required Uint8List salt,
    required Uint8List info,
    required int outputLength,
  }) {
    final inputBuffer = _AllocatedBuffer.fromBytes(inputKeyMaterial);
    final saltBuffer = _AllocatedBuffer.fromBytes(salt);
    final infoBuffer = _AllocatedBuffer.fromBytes(info);
    final output = _AllocatedBuffer(outputLength);
    try {
      _check(
        cvtCryptoHkdfSha256(
          inputBuffer.pointer,
          inputKeyMaterial.length,
          saltBuffer.pointer,
          salt.length,
          infoBuffer.pointer,
          info.length,
          output.pointer,
          outputLength,
        ),
        'hkdf_sha256',
      );
      return Uint8List.fromList(output.bytes);
    } finally {
      inputBuffer.dispose();
      saltBuffer.dispose();
      infoBuffer.dispose();
      output.dispose();
    }
  }

  static Uint8List hmac({
    required CryptoNativeHmacAlgorithm algorithm,
    required Uint8List key,
    required Uint8List input,
  }) {
    final keyBuffer = _AllocatedBuffer.fromBytes(key);
    final inputBuffer = _AllocatedBuffer.fromBytes(input);
    final output = _AllocatedBuffer(algorithm.outputBytes);
    try {
      _check(
        cvtCryptoHmac(
          algorithm.id,
          keyBuffer.pointer,
          key.length,
          inputBuffer.pointer,
          input.length,
          output.pointer,
          output.length,
        ),
        'hmac',
      );
      return Uint8List.fromList(output.bytes);
    } finally {
      keyBuffer.dispose();
      inputBuffer.dispose();
      output.dispose();
    }
  }

  static Uint8List hash({
    required CryptoNativeHashAlgorithm algorithm,
    required Uint8List input,
  }) {
    final inputBuffer = _AllocatedBuffer.fromBytes(input);
    final output = _AllocatedBuffer(algorithm.outputBytes);
    try {
      _check(
        cvtCryptoHash(
          algorithm.id,
          inputBuffer.pointer,
          inputBuffer.length,
          output.pointer,
          output.length,
        ),
        'hash',
      );
      return Uint8List.fromList(output.bytes);
    } finally {
      inputBuffer.dispose();
      output.dispose();
    }
  }

  static CryptoNativeHashSession createHashSession(
    CryptoNativeHashAlgorithm algorithm,
  ) {
    final outputHandle = calloc<Uint64>();
    try {
      _check(
        cvtCryptoHashSessionCreate(algorithm.id, outputHandle),
        'hash_session_create',
      );
      return _FfiCryptoNativeHashSession(outputHandle.value, algorithm);
    } finally {
      calloc.free(outputHandle);
    }
  }

  static CryptoNativeAsymmetricKey generateAsymmetricKey({
    required CryptoNativeAsymmetricAlgorithm algorithm,
  }) {
    final outputHandle = calloc<Uint64>();
    try {
      _check(
        cvtCryptoAsymmetricKeyGenerate(algorithm.id, 0, outputHandle),
        'asymmetric_key_generate',
      );
      return _adoptAsymmetricKey(outputHandle.value);
    } finally {
      calloc.free(outputHandle);
    }
  }

  static CryptoNativeAsymmetricKey parseAsymmetricKey({
    required Uint8List pem,
    CryptoNativeCredentialHandle? passphrase,
  }) {
    final pemBuffer = _AllocatedBuffer.fromBytes(pem);
    final nativePassphrase = passphrase == null
        ? null
        : _requireCredential(passphrase, 'passphrase');
    final outputHandle = calloc<Uint64>();
    try {
      _check(
        cvtCryptoAsymmetricKeyParse(
          pemBuffer.pointer,
          pemBuffer.length,
          nativePassphrase?.handleForNativePlatformUse ?? 0,
          outputHandle,
        ),
        'asymmetric_key_parse',
      );
      return _adoptAsymmetricKey(outputHandle.value);
    } finally {
      pemBuffer.dispose();
      calloc.free(outputHandle);
    }
  }

  static CryptoNativeAsymmetricKey parseAsymmetricKeyFile({
    required String path,
    Uint8List? expectedSha256,
    CryptoNativeCredentialHandle? passphrase,
  }) {
    if (path.isEmpty) {
      throw ArgumentError.value(path, 'path');
    }
    if (expectedSha256 != null && expectedSha256.length != 32) {
      throw ArgumentError.value(expectedSha256.length, 'expectedSha256.length');
    }
    final expectedDigest = expectedSha256 == null
        ? null
        : _AllocatedBuffer.fromBytes(expectedSha256);
    final nativePassphrase = passphrase == null
        ? null
        : _requireCredential(passphrase, 'passphrase');
    final outputHandle = calloc<Uint64>();
    try {
      return _withTransientUtf8(path, (pathBuffer, pathLength) {
        _check(
          cvtCryptoAsymmetricKeyParseFile(
            pathBuffer.pointer,
            pathLength,
            expectedDigest?.pointer ?? nullptr,
            expectedDigest?.length ?? 0,
            nativePassphrase?.handleForNativePlatformUse ?? 0,
            outputHandle,
          ),
          'asymmetric_key_parse_file',
        );
        return _adoptAsymmetricKey(outputHandle.value);
      });
    } finally {
      expectedDigest?.dispose();
      calloc.free(outputHandle);
    }
  }

  static CryptoNativeAsymmetricKey _adoptAsymmetricKey(int handle) {
    try {
      return _FfiCryptoNativeAsymmetricKey(handle);
    } catch (_) {
      cvtCryptoAsymmetricKeyDestroy(handle);
      rethrow;
    }
  }

  static List<int> hotpBatch(List<CryptoNativeHotpInput> inputs) {
    if (inputs.isEmpty || inputs.length > 500) {
      throw ArgumentError.value(inputs.length, 'inputs.length');
    }
    final secretsBuilder = BytesBuilder(copy: false);
    final offsets = <int>[];
    final lengths = <int>[];
    var offset = 0;
    for (final input in inputs) {
      if (input.secret.isEmpty || input.secret.length > 1024) {
        throw ArgumentError.value(input.secret.length, 'input.secret.length');
      }
      offsets.add(offset);
      lengths.add(input.secret.length);
      secretsBuilder.add(input.secret);
      offset += input.secret.length;
    }
    final secrets = secretsBuilder.takeBytes();
    final algorithmBuffer = CryptoNativeUint32Buffer(
      inputs.map((input) => input.algorithm.id).toList(growable: false),
    );
    final counterBuffer = CryptoNativeUint64Buffer(
      inputs.map((input) => input.counter).toList(growable: false),
    );
    final digitsBuffer = _AllocatedBuffer.fromBytes(
      Uint8List.fromList(inputs.map((input) => input.digits).toList()),
    );
    final offsetBuffer = CryptoNativeUint32Buffer(offsets);
    final lengthBuffer = CryptoNativeUint32Buffer(lengths);
    final secretsBuffer = _AllocatedBuffer.fromBytes(secrets);
    final outputBuffer = CryptoNativeUint32Buffer(
      List<int>.filled(inputs.length, 0),
    );
    try {
      _check(
        cvtCryptoHotpBatch(
          algorithmBuffer.pointer,
          counterBuffer.pointer,
          digitsBuffer.pointer,
          offsetBuffer.pointer,
          lengthBuffer.pointer,
          inputs.length,
          secretsBuffer.pointer,
          secretsBuffer.length,
          outputBuffer.pointer,
          outputBuffer.length,
        ),
        'hotp_batch',
      );
      return List<int>.unmodifiable(outputBuffer.values);
    } finally {
      algorithmBuffer.dispose();
      counterBuffer.dispose();
      digitsBuffer.dispose();
      offsetBuffer.dispose();
      lengthBuffer.dispose();
      secretsBuffer.dispose();
      outputBuffer.dispose();
      wipeSensitiveListBestEffort(secrets);
    }
  }

  static Uint8List chacha20Keystream({
    required Uint8List key,
    required Uint8List nonce,
    required int outputLength,
  }) {
    if (key.length != 32 || nonce.length != 12 || outputLength <= 0) {
      throw ArgumentError('ChaCha20 keystream parameters are invalid.');
    }
    final keyBuffer = _AllocatedBuffer.fromBytes(key);
    final nonceBuffer = _AllocatedBuffer.fromBytes(nonce);
    final outputBuffer = _AllocatedBuffer(outputLength);
    try {
      _check(
        cvtCryptoChaCha20Keystream(
          keyBuffer.pointer,
          keyBuffer.length,
          nonceBuffer.pointer,
          nonceBuffer.length,
          outputBuffer.pointer,
          outputBuffer.length,
        ),
        'chacha20_keystream',
      );
      return Uint8List.fromList(outputBuffer.bytes);
    } finally {
      keyBuffer.dispose();
      nonceBuffer.dispose();
      outputBuffer.dispose();
    }
  }

  static Uint8List processAead({
    required CryptoNativeAeadAlgorithm algorithm,
    required bool encrypt,
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List associatedData,
    required Uint8List input,
  }) {
    final outputLength = encrypt ? input.length + 16 : input.length - 16;
    if (outputLength < 0) {
      throw ArgumentError.value(input.length, 'input.length');
    }
    _validateAeadLengths(algorithm, key, nonce);
    final buffers = _AeadBuffers(
      key: key,
      nonce: nonce,
      associatedData: associatedData,
      input: input,
      outputLength: outputLength,
    );
    try {
      _processAeadNative(algorithm, encrypt, buffers);
      return Uint8List.fromList(buffers.output.bytes);
    } finally {
      buffers.dispose();
    }
  }

  static CryptoNativeFileSession createFileSession({
    required CryptoNativeKeyHandle payloadKeyMaterial,
    required int payloadKeyMaterialBits,
    required Uint8List fileSalt,
    required String algorithmId,
    required List<CryptoNativeAeadAlgorithm> stages,
    required Uint8List nonceSeed,
    required Uint8List header,
  }) {
    if (stages.isEmpty) {
      throw ArgumentError.value(stages, 'stages');
    }
    final algorithmIdBytes = Uint8List.fromList(utf8.encode(algorithmId));
    final saltBuffer = _AllocatedBuffer.fromBytes(fileSalt);
    final algorithmBuffer = _AllocatedBuffer.fromBytes(algorithmIdBytes);
    final stageBuffer = CryptoNativeUint32Buffer(
      stages.map((stage) => stage.id).toList(growable: false),
    );
    final nonceSeedBuffer = _AllocatedBuffer.fromBytes(nonceSeed);
    final headerBuffer = _AllocatedBuffer.fromBytes(header);
    final outputHandle = calloc<Uint64>();
    try {
      _check(
        cvtCryptoFileSessionCreate(
          payloadKeyMaterial.handleForNativePlatformUse,
          payloadKeyMaterialBits,
          saltBuffer.pointer,
          saltBuffer.length,
          algorithmBuffer.pointer,
          algorithmBuffer.length,
          stageBuffer.pointer,
          stageBuffer.length,
          nonceSeedBuffer.pointer,
          nonceSeedBuffer.length,
          headerBuffer.pointer,
          headerBuffer.length,
          outputHandle,
        ),
        'file_session_create',
      );
      return _FfiCryptoNativeFileSession(outputHandle.value, stages.length);
    } finally {
      saltBuffer.dispose();
      algorithmBuffer.dispose();
      stageBuffer.dispose();
      nonceSeedBuffer.dispose();
      headerBuffer.dispose();
      calloc.free(outputHandle);
      wipeSensitiveListBestEffort(algorithmIdBytes);
    }
  }

  static void _processAeadNative(
    CryptoNativeAeadAlgorithm algorithm,
    bool encrypt,
    _AeadBuffers buffers,
  ) {
    final actualOutputLength = calloc<IntPtr>();
    try {
      _check(
        cvtCryptoAeadProcess(
          algorithm.id,
          encrypt ? 1 : 0,
          buffers.key.pointer,
          buffers.key.length,
          buffers.nonce.pointer,
          buffers.nonce.length,
          buffers.associatedData.pointer,
          buffers.associatedData.length,
          buffers.input.pointer,
          buffers.input.length,
          buffers.output.pointer,
          buffers.output.length,
          actualOutputLength,
        ),
        'aead',
      );
      if (actualOutputLength.value != buffers.output.length) {
        throw const CryptoNativeException(operation: 'aead_length', code: 2);
      }
    } finally {
      calloc.free(actualOutputLength);
    }
  }

  static void _validateAeadLengths(
    CryptoNativeAeadAlgorithm algorithm,
    Uint8List key,
    Uint8List nonce,
  ) {
    if (key.length != algorithm.keyBytes) {
      throw ArgumentError.value(key.length, 'key.length');
    }
    if (nonce.length != algorithm.nonceBytes) {
      throw ArgumentError.value(nonce.length, 'nonce.length');
    }
  }

  static void _check(int code, String operation) {
    if (code != 0) {
      throw CryptoNativeException(operation: operation, code: code);
    }
  }
}

final class _FfiCryptoNativeVeraCryptSession
    implements CryptoNativeVeraCryptSession {
  _FfiCryptoNativeVeraCryptSession(this._handle, this.keyProtection) {
    if (_handle == 0) {
      throw const CryptoNativeException(
        operation: 'veracrypt_session_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoVeraCryptSessionDestroy(handle);
  });

  int _handle;
  bool _disposed = false;

  @override
  final CryptoNativeMemoryProtection keyProtection;

  @override
  void cryptInPlace(
    Uint8List bytes, {
    required int dataUnitStart,
    required bool encrypt,
  }) {
    _requireActive();
    if (bytes.isEmpty || dataUnitStart < 0) {
      throw ArgumentError('Invalid VeraCrypt data-unit parameters.');
    }
    final buffer = _AllocatedBuffer.fromBytes(bytes);
    try {
      CryptoNative._check(
        cvtCryptoVeraCryptSessionCrypt(
          _handle,
          buffer.pointer,
          buffer.length,
          dataUnitStart,
          encrypt ? 1 : 0,
        ),
        'veracrypt_session_crypt',
      );
      bytes.setAll(0, buffer.bytes);
    } finally {
      buffer.dispose();
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    CryptoNative._check(
      cvtCryptoVeraCryptSessionDestroy(handle),
      'veracrypt_session_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native VeraCrypt session is disposed.');
    }
  }
}

final class _FfiCryptoNativeFileSession implements CryptoNativeFileSession {
  _FfiCryptoNativeFileSession(this._handle, this.stageCount) {
    if (_handle == 0) {
      throw const CryptoNativeException(
        operation: 'file_session_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoFileSessionDestroy(handle);
  });

  int _handle;
  bool _disposed = false;
  bool _transcriptFinished = false;

  @override
  final int stageCount;

  @override
  Uint8List processChunk({
    required bool encrypt,
    required int chunkIndex,
    required int chunkCount,
    required int expectedPlainLength,
    required Uint8List input,
  }) {
    if (_disposed) {
      throw const CryptoNativeException(
        operation: 'file_session_process',
        code: 9,
      );
    }
    final outputLength = encrypt
        ? expectedPlainLength + stageCount * 16
        : expectedPlainLength;
    if (expectedPlainLength < 0 || outputLength < 0) {
      throw ArgumentError.value(expectedPlainLength, 'expectedPlainLength');
    }
    final inputBuffer = _AllocatedBuffer.fromBytes(input);
    final outputBuffer = _AllocatedBuffer(outputLength);
    final actualOutputLength = calloc<IntPtr>();
    try {
      CryptoNative._check(
        cvtCryptoFileSessionProcess(
          _handle,
          encrypt ? 1 : 0,
          chunkIndex,
          chunkCount,
          expectedPlainLength,
          inputBuffer.pointer,
          inputBuffer.length,
          outputBuffer.pointer,
          outputBuffer.length,
          actualOutputLength,
        ),
        'file_session_process',
      );
      if (actualOutputLength.value != outputLength) {
        throw const CryptoNativeException(
          operation: 'file_session_length',
          code: 2,
        );
      }
      return Uint8List.fromList(outputBuffer.bytes);
    } finally {
      inputBuffer.dispose();
      outputBuffer.dispose();
      calloc.free(actualOutputLength);
    }
  }

  @override
  void updateTranscript(Uint8List input) {
    _ensureActive('file_session_transcript_update');
    if (_transcriptFinished) {
      throw StateError('File transcript is already finalized.');
    }
    final inputBuffer = _AllocatedBuffer.fromBytes(input);
    try {
      CryptoNative._check(
        cvtCryptoFileSessionTranscriptUpdate(
          _handle,
          inputBuffer.pointer,
          inputBuffer.length,
        ),
        'file_session_transcript_update',
      );
    } finally {
      inputBuffer.dispose();
    }
  }

  @override
  Uint8List finishTranscript() {
    _ensureActive('file_session_transcript_finalize');
    if (_transcriptFinished) {
      throw StateError('File transcript is already finalized.');
    }
    final output = _AllocatedBuffer(32);
    try {
      CryptoNative._check(
        cvtCryptoFileSessionTranscriptFinalize(
          _handle,
          output.pointer,
          output.length,
        ),
        'file_session_transcript_finalize',
      );
      _transcriptFinished = true;
      return Uint8List.fromList(output.bytes);
    } finally {
      output.dispose();
    }
  }

  void _ensureActive(String operation) {
    if (_disposed) {
      throw CryptoNativeException(operation: operation, code: 9);
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    CryptoNative._check(
      cvtCryptoFileSessionDestroy(handle),
      'file_session_destroy',
    );
  }
}

final class _FfiCryptoNativeHashSession implements CryptoNativeHashSession {
  _FfiCryptoNativeHashSession(this._handle, this.algorithm) {
    if (_handle == 0) {
      throw const CryptoNativeException(
        operation: 'hash_session_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoHashSessionDestroy(handle);
  });

  int _handle;
  bool _disposed = false;

  @override
  final CryptoNativeHashAlgorithm algorithm;

  @override
  void update(Uint8List input) {
    _ensureActive('hash_session_update');
    final inputBuffer = _AllocatedBuffer.fromBytes(input);
    try {
      CryptoNative._check(
        cvtCryptoHashSessionUpdate(
          _handle,
          inputBuffer.pointer,
          inputBuffer.length,
        ),
        'hash_session_update',
      );
    } finally {
      inputBuffer.dispose();
    }
  }

  @override
  Uint8List finish() {
    _ensureActive('hash_session_finalize');
    final output = _AllocatedBuffer(algorithm.outputBytes);
    try {
      CryptoNative._check(
        cvtCryptoHashSessionFinalize(_handle, output.pointer, output.length),
        'hash_session_finalize',
      );
      final result = Uint8List.fromList(output.bytes);
      _markDisposed();
      return result;
    } finally {
      output.dispose();
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    final handle = _handle;
    _markDisposed();
    CryptoNative._check(
      cvtCryptoHashSessionDestroy(handle),
      'hash_session_destroy',
    );
  }

  void _ensureActive(String operation) {
    if (_disposed) {
      throw CryptoNativeException(operation: operation, code: 9);
    }
  }

  void _markDisposed() {
    _disposed = true;
    _finalizer.detach(this);
    _handle = 0;
  }
}

final class _FfiCryptoNativeAsymmetricKey implements CryptoNativeAsymmetricKey {
  _FfiCryptoNativeAsymmetricKey(this._handle) : info = _readInfo(_handle) {
    if (_handle == 0) {
      throw const CryptoNativeException(
        operation: 'asymmetric_key_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static const int _maximumPemBytes = 96 * 1024;
  static const int _maximumSignatureBytes = 3309;
  static const int _maximumCapsuleBytes = 2048;
  static const int _maximumSaltBytes = 64;
  static const int _secretBytes = 32;

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoAsymmetricKeyDestroy(handle);
  });

  int _handle;
  bool _disposed = false;

  @override
  final CryptoNativeAsymmetricKeyInfo info;

  @override
  Uint8List exportPublicKeyPem() => _export(privateKey: false);

  @override
  Uint8List exportPrivateKeyToFile({
    required String path,
    CryptoNativeCredentialHandle? passphrase,
  }) {
    _ensureActive('asymmetric_key_export_private_file');
    if (path.isEmpty) {
      throw ArgumentError.value(path, 'path');
    }
    final nativePassphrase = passphrase == null
        ? null
        : CryptoNative._requireCredential(passphrase, 'passphrase');
    final digest = _AllocatedBuffer(32);
    try {
      _withTransientUtf8(path, (pathBuffer, pathLength) {
        CryptoNative._check(
          cvtCryptoAsymmetricKeyExportPrivateFile(
            _handle,
            nativePassphrase?.handleForNativePlatformUse ?? 0,
            pathBuffer.pointer,
            pathLength,
            digest.pointer,
            digest.length,
          ),
          'asymmetric_key_export_private_file',
        );
      });
      return Uint8List.fromList(digest.bytes);
    } finally {
      digest.dispose();
    }
  }

  Uint8List _export({
    required bool privateKey,
    CryptoNativeCredentialHandle? passphrase,
  }) {
    _ensureActive('asymmetric_key_export');
    final nativePassphrase = passphrase == null
        ? null
        : CryptoNative._requireCredential(passphrase, 'passphrase');
    final output = _AllocatedBuffer(_maximumPemBytes);
    final actualLength = calloc<IntPtr>();
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricKeyExport(
          _handle,
          privateKey ? 1 : 0,
          nativePassphrase?.handleForNativePlatformUse ?? 0,
          output.pointer,
          output.length,
          actualLength,
        ),
        'asymmetric_key_export',
      );
      _validateOutputLength(actualLength.value, output.length);
      return Uint8List.fromList(output.bytes.sublist(0, actualLength.value));
    } finally {
      output.dispose();
      calloc.free(actualLength);
    }
  }

  @override
  Uint8List fingerprint() {
    _ensureActive('asymmetric_key_fingerprint');
    final output = _AllocatedBuffer(32);
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricKeyFingerprint(
          _handle,
          output.pointer,
          output.length,
        ),
        'asymmetric_key_fingerprint',
      );
      return Uint8List.fromList(output.bytes);
    } finally {
      output.dispose();
    }
  }

  @override
  Uint8List sign(Uint8List message) {
    _ensureActive('asymmetric_key_sign');
    final messageBuffer = _AllocatedBuffer.fromBytes(message);
    final output = _AllocatedBuffer(_maximumSignatureBytes);
    final actualLength = calloc<IntPtr>();
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricKeySign(
          _handle,
          messageBuffer.pointer,
          messageBuffer.length,
          output.pointer,
          output.length,
          actualLength,
        ),
        'asymmetric_key_sign',
      );
      _validateOutputLength(actualLength.value, output.length);
      return Uint8List.fromList(output.bytes.sublist(0, actualLength.value));
    } finally {
      messageBuffer.dispose();
      output.dispose();
      calloc.free(actualLength);
    }
  }

  @override
  bool verify({required Uint8List message, required Uint8List signature}) {
    _ensureActive('asymmetric_key_verify');
    final messageBuffer = _AllocatedBuffer.fromBytes(message);
    final signatureBuffer = _AllocatedBuffer.fromBytes(signature);
    final outputValid = calloc<Uint8>();
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricKeyVerify(
          _handle,
          messageBuffer.pointer,
          messageBuffer.length,
          signatureBuffer.pointer,
          signatureBuffer.length,
          outputValid,
        ),
        'asymmetric_key_verify',
      );
      return outputValid.value == 1;
    } finally {
      messageBuffer.dispose();
      signatureBuffer.dispose();
      calloc.free(outputValid);
    }
  }

  @override
  CryptoNativePreparedRecipient prepareRecipient() {
    _ensureActive('asymmetric_recipient_prepare');
    final secret = _AllocatedBuffer(_secretBytes);
    final capsule = _AllocatedBuffer(_maximumCapsuleBytes);
    final salt = _AllocatedBuffer(_maximumSaltBytes);
    final capsuleLength = calloc<IntPtr>();
    final saltLength = calloc<IntPtr>();
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricRecipientPrepare(
          _handle,
          secret.pointer,
          secret.length,
          capsule.pointer,
          capsule.length,
          capsuleLength,
          salt.pointer,
          salt.length,
          saltLength,
        ),
        'asymmetric_recipient_prepare',
      );
      _validateOutputLength(capsuleLength.value, capsule.length);
      _validateOutputLength(saltLength.value, salt.length, allowEmpty: true);
      return CryptoNativePreparedRecipient(
        secret: Uint8List.fromList(secret.bytes),
        capsule: Uint8List.fromList(
          capsule.bytes.sublist(0, capsuleLength.value),
        ),
        derivationSalt: Uint8List.fromList(
          salt.bytes.sublist(0, saltLength.value),
        ),
      );
    } finally {
      secret.dispose();
      capsule.dispose();
      salt.dispose();
      calloc.free(capsuleLength);
      calloc.free(saltLength);
    }
  }

  @override
  Uint8List recoverRecipient({
    required Uint8List capsule,
    required Uint8List derivationSalt,
  }) {
    _ensureActive('asymmetric_recipient_recover');
    final capsuleBuffer = _AllocatedBuffer.fromBytes(capsule);
    final saltBuffer = _AllocatedBuffer.fromBytes(derivationSalt);
    final secret = _AllocatedBuffer(_secretBytes);
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricRecipientRecover(
          _handle,
          capsuleBuffer.pointer,
          capsuleBuffer.length,
          saltBuffer.pointer,
          saltBuffer.length,
          secret.pointer,
          secret.length,
        ),
        'asymmetric_recipient_recover',
      );
      return Uint8List.fromList(secret.bytes);
    } finally {
      capsuleBuffer.dispose();
      saltBuffer.dispose();
      secret.dispose();
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    CryptoNative._check(
      cvtCryptoAsymmetricKeyDestroy(handle),
      'asymmetric_key_destroy',
    );
  }

  void _ensureActive(String operation) {
    if (_disposed) {
      throw CryptoNativeException(operation: operation, code: 9);
    }
  }

  static CryptoNativeAsymmetricKeyInfo _readInfo(int handle) {
    final algorithmId = calloc<Uint32>();
    final bits = calloc<Uint32>();
    final isPrivate = calloc<Uint8>();
    final sourceWasEncrypted = calloc<Uint8>();
    try {
      CryptoNative._check(
        cvtCryptoAsymmetricKeyInfo(
          handle,
          algorithmId,
          bits,
          isPrivate,
          sourceWasEncrypted,
        ),
        'asymmetric_key_info',
      );
      return CryptoNativeAsymmetricKeyInfo(
        algorithm: CryptoNativeAsymmetricAlgorithm.fromId(algorithmId.value),
        bits: bits.value,
        isPrivate: isPrivate.value == 1,
        sourceWasEncrypted: sourceWasEncrypted.value == 1,
      );
    } finally {
      calloc.free(algorithmId);
      calloc.free(bits);
      calloc.free(isPrivate);
      calloc.free(sourceWasEncrypted);
    }
  }

  static void _validateOutputLength(
    int actual,
    int capacity, {
    bool allowEmpty = false,
  }) {
    if (actual < (allowEmpty ? 0 : 1) || actual > capacity) {
      throw const CryptoNativeException(
        operation: 'asymmetric_output_length',
        code: 2,
      );
    }
  }
}

final class _AeadBuffers {
  _AeadBuffers({
    required Uint8List key,
    required Uint8List nonce,
    required Uint8List associatedData,
    required Uint8List input,
    required int outputLength,
  }) : key = _AllocatedBuffer.fromBytes(key),
       nonce = _AllocatedBuffer.fromBytes(nonce),
       associatedData = _AllocatedBuffer.fromBytes(associatedData),
       input = _AllocatedBuffer.fromBytes(input),
       output = _AllocatedBuffer(outputLength);

  final _AllocatedBuffer key;
  final _AllocatedBuffer nonce;
  final _AllocatedBuffer associatedData;
  final _AllocatedBuffer input;
  final _AllocatedBuffer output;

  void dispose() {
    key.dispose();
    nonce.dispose();
    associatedData.dispose();
    input.dispose();
    output.dispose();
  }
}

final class _AllocatedBuffer implements CryptoNativeBuffer {
  _AllocatedBuffer(this.length) : pointer = calloc<Uint8>(math.max(1, length)) {
    if (length < 0) {
      calloc.free(pointer);
      throw ArgumentError.value(length, 'length');
    }
  }

  factory _AllocatedBuffer.fromBytes(Uint8List source) {
    final buffer = _AllocatedBuffer(source.length);
    buffer.bytes.setAll(0, source);
    return buffer;
  }

  @override
  final int length;

  final Pointer<Uint8> pointer;
  bool _disposed = false;

  @override
  Uint8List get bytes {
    if (_disposed) {
      throw StateError('Native crypto buffer is disposed.');
    }
    return pointer.asTypedList(length);
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      CryptoNative._check(cvtCryptoSecureZero(pointer, length), 'secure_zero');
    } finally {
      calloc.free(pointer);
    }
  }
}

/// The caller must hold its session lifecycle scope through completion.
Future<void> cryptVeraCryptNativeSessionAsync(
  CryptoNativeVeraCryptSession session,
  Uint8List bytes, {
  required int dataUnitStart,
  required bool encrypt,
}) async {
  final native = session as _FfiCryptoNativeVeraCryptSession;
  native._requireActive();
  if (bytes.length < 64 * 1024) {
    native.cryptInPlace(bytes, dataUnitStart: dataUnitStart, encrypt: encrypt);
    return;
  }
  final buffer = _AllocatedBuffer.fromBytes(bytes);
  try {
    CryptoNative._check(
      await runNativeBackgroundCall(
        (status) => cryptoVeraCryptSessionCryptStart(
          native._handle,
          buffer.pointer,
          buffer.length,
          dataUnitStart,
          encrypt ? 1 : 0,
          status,
        ),
      ),
      'veracrypt_session_crypt',
    );
    native._requireActive();
    bytes.setAll(0, buffer.bytes);
  } finally {
    buffer.dispose();
  }
}
