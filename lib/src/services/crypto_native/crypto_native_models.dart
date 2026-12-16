import 'dart:typed_data';

import '../../core/security/opaque_crypto_key.dart';
import '../../core/security/sensitive_bytes.dart';

export '../../core/security/opaque_crypto_key.dart';

enum CryptoNativeAeadAlgorithm {
  aes256Gcm(0, 32, 12),
  xchacha20Poly1305(2, 32, 24),
  camellia256Gcm(3, 32, 12),
  twofish256Gcm(4, 32, 12),
  serpent256Gcm(5, 32, 12),
  kuznyechikGcm(6, 32, 12),
  sm4Gcm(7, 16, 12);

  const CryptoNativeAeadAlgorithm(this.id, this.keyBytes, this.nonceBytes);

  final int id;
  final int keyBytes;
  final int nonceBytes;

  static CryptoNativeAeadAlgorithm fromId(int id) {
    for (final value in values) {
      if (value.id == id) {
        return value;
      }
    }
    throw ArgumentError.value(id, 'id', 'Unsupported AEAD algorithm.');
  }
}

enum CryptoNativeHmacAlgorithm {
  sha256(0, 32),
  sha512(1, 64),
  sha1(2, 20),
  sm3(3, 32),
  whirlpool(4, 64);

  const CryptoNativeHmacAlgorithm(this.id, this.outputBytes);

  final int id;
  final int outputBytes;
}

enum CryptoNativeHashAlgorithm {
  md5(0, 16),
  sha1(1, 20),
  sha256(2, 32),
  sha384(3, 48),
  sha512(4, 64),
  sha3_256(5, 32),
  sha3_512(6, 64),
  blake2b256(7, 32),
  blake2b512(8, 64),
  whirlpool(9, 64),
  sm3(10, 32);

  const CryptoNativeHashAlgorithm(this.id, this.outputBytes);

  final int id;
  final int outputBytes;
}

enum CryptoNativeCredentialStrength {
  veryWeak,
  weak,
  reasonable,
  strong,
  veryStrong;

  static CryptoNativeCredentialStrength fromCode(int code) {
    if (code < 0 || code >= values.length) {
      throw ArgumentError.value(code, 'code');
    }
    return values[code];
  }
}

enum CryptoNativeAsymmetricAlgorithm {
  mlDsa65(5, 0),
  p256(1, 256),
  p384(2, 384),
  p521(3, 521),
  sm2(4, 256);

  const CryptoNativeAsymmetricAlgorithm(this.id, this.fixedBits);

  final int id;
  final int fixedBits;

  static CryptoNativeAsymmetricAlgorithm fromId(int id) {
    for (final value in values) {
      if (value.id == id) {
        return value;
      }
    }
    throw ArgumentError.value(id, 'id', 'Unsupported asymmetric algorithm.');
  }
}

final class CryptoNativeAsymmetricKeyInfo {
  const CryptoNativeAsymmetricKeyInfo({
    required this.algorithm,
    required this.bits,
    required this.isPrivate,
    required this.sourceWasEncrypted,
  });

  final CryptoNativeAsymmetricAlgorithm algorithm;
  final int bits;
  final bool isPrivate;
  final bool sourceWasEncrypted;
}

final class CryptoNativePreparedRecipient {
  CryptoNativePreparedRecipient({
    required this.secret,
    required this.capsule,
    required this.derivationSalt,
  });

  final Uint8List secret;
  final Uint8List capsule;
  final Uint8List derivationSalt;

  void dispose() {
    wipeSensitiveListBestEffort(secret);
    wipeSensitiveListBestEffort(capsule);
    wipeSensitiveListBestEffort(derivationSalt);
  }
}

final class CryptoNativeHotpInput {
  const CryptoNativeHotpInput({
    required this.algorithm,
    required this.secret,
    required this.counter,
    required this.digits,
  });

  final CryptoNativeHmacAlgorithm algorithm;
  final Uint8List secret;
  final int counter;
  final int digits;
}

final class CryptoNativeException implements Exception {
  const CryptoNativeException({required this.operation, required this.code});

  final String operation;
  final int code;

  bool get isAuthenticationFailure => code == 7;
  bool get isInvalidLength => code == 2;
  bool get isInvalidParameter => code == 4;
  bool get isInvalidHandle => code == 9;
  bool get isMemoryLockUnavailable => code == 11;

  @override
  String toString() => 'Native crypto $operation failed (code $code).';
}

abstract interface class CryptoNativeBuffer {
  int get length;

  Uint8List get bytes;

  void dispose();
}

/// Result of a native parser that transfers a protected credential handle and
/// a bounded, non-secret metadata projection together.
final class CryptoNativeProtectedCredentialParseResult {
  const CryptoNativeProtectedCredentialParseResult({
    required this.metadata,
    required this.credential,
  });

  final Uint8List metadata;
  final CryptoNativeCredentialHandle credential;
}

/// Opaque Rust-owned steganography permutation state. Seed, HMAC cascade
/// state, ChaCha key/nonce and Feistel tables never cross into Dart.
abstract interface class CryptoNativeStegoPositionSession {
  int get length;

  CryptoNativeMemoryProtection get protection;

  Uint32List readBatch({required int start, int maximumPositions = 4096});

  void dispose();
}

final class CryptoNativeArgon2idKeyResult {
  const CryptoNativeArgon2idKeyResult({
    required this.key,
    required this.workspaceProtection,
  });

  final CryptoNativeKeyHandle key;
  final CryptoNativeMemoryProtection workspaceProtection;
}

final class CryptoNativeDerivedKeyFileResult {
  const CryptoNativeDerivedKeyFileResult({
    required this.bytes,
    required this.workspaceProtection,
  });

  final Uint8List bytes;
  final CryptoNativeMemoryProtection workspaceProtection;
}

final class CryptoNativeSaltedPasswordDefinitionResult {
  const CryptoNativeSaltedPasswordDefinitionResult({
    required this.bytes,
    required this.workspaceProtection,
  });

  final Uint8List bytes;
  final CryptoNativeMemoryProtection workspaceProtection;
}

final class CryptoNativeVeraCryptSessionMetadata {
  const CryptoNativeVeraCryptSessionMetadata({
    required this.kdfId,
    required this.cipherChainId,
    required this.keyProtection,
    required this.workspaceProtection,
    required this.iterations,
    required this.memoryKib,
    required this.headerVersion,
    required this.requiredProgramVersion,
    required this.sectorSize,
    required this.flags,
    required this.hiddenVolumeSize,
    required this.volumeSize,
    required this.encryptedAreaStart,
    required this.encryptedAreaLength,
  });

  final int kdfId;
  final int cipherChainId;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
  final int iterations;
  final int memoryKib;
  final int headerVersion;
  final int requiredProgramVersion;
  final int sectorSize;
  final int flags;
  final int hiddenVolumeSize;
  final int volumeSize;
  final int encryptedAreaStart;
  final int encryptedAreaLength;
}

final class CryptoNativeVeraCryptOpenResult {
  const CryptoNativeVeraCryptOpenResult({
    required this.session,
    required this.metadata,
  });

  final CryptoNativeVeraCryptSession session;
  final CryptoNativeVeraCryptSessionMetadata metadata;
}

final class CryptoNativeVeraCryptCreateResult {
  const CryptoNativeVeraCryptCreateResult({
    required this.session,
    required this.metadata,
    required this.primaryHeader,
    required this.backupHeader,
  });

  final CryptoNativeVeraCryptSession session;
  final CryptoNativeVeraCryptSessionMetadata metadata;
  final Uint8List primaryHeader;
  final Uint8List backupHeader;
}

/// Rust-owned VeraCrypt XTS session. Header keys and data keys never cross
/// into Dart; only ciphertext/plaintext file chunks use Dart buffers.
abstract interface class CryptoNativeVeraCryptSession {
  CryptoNativeMemoryProtection get keyProtection;

  void cryptInPlace(
    Uint8List bytes, {
    required int dataUnitStart,
    required bool encrypt,
  });

  void dispose();
}

final class CryptoNativeVaultV1OpenResult {
  const CryptoNativeVaultV1OpenResult({
    required this.session,
    required this.viewIndex,
    required this.keyProtection,
    required this.workspaceProtection,
  });

  final CryptoNativePasswordVaultV1Session session;
  final int viewIndex;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
}

final class CryptoNativeVaultV1ImportMapping {
  const CryptoNativeVaultV1ImportMapping({
    this.titleColumn = -1,
    this.usernameColumn = -1,
    this.urlColumn = -1,
    this.hintColumn = -1,
    this.notesColumn = -1,
    this.passwordColumn = -1,
  });

  final int titleColumn;
  final int usernameColumn;
  final int urlColumn;
  final int hintColumn;
  final int notesColumn;
  final int passwordColumn;
}

final class CryptoNativeVaultV1ImportResult {
  const CryptoNativeVaultV1ImportResult({
    required this.imported,
    required this.duplicates,
    required this.invalid,
  });

  final int imported;
  final int duplicates;
  final int invalid;
}

abstract interface class CryptoNativeVaultV1ImportPlan {
  Uint8List previewBytes(CryptoNativeVaultV1ImportMapping mapping);

  void dispose();
}

enum CryptoNativeVaultV1RecordField {
  title(1),
  username(2),
  url(3),
  hint(4),
  notes(5),
  secret(6);

  const CryptoNativeVaultV1RecordField(this.id);

  final int id;
}

final class CryptoNativeAuthenticatorV1RecordInput {
  const CryptoNativeAuthenticatorV1RecordInput({
    this.issuer,
    required this.accountName,
    required this.accountType,
    required this.algorithmId,
    required this.digits,
    required this.movingFactor,
    required this.createdAtUnixMicros,
    required this.updatedAtUnixMicros,
    required this.secret,
  });

  final CryptoNativeCredentialHandle? issuer;
  final CryptoNativeCredentialHandle accountName;
  final int accountType;
  final int algorithmId;
  final int digits;
  final int movingFactor;
  final int createdAtUnixMicros;
  final int updatedAtUnixMicros;
  final CryptoNativeCredentialHandle secret;
}

/// Extended v1 Authenticator record input. All text and the seed remain in native
/// protected credential handles until Rust authenticates and encrypts them.
final class CryptoNativeAuthenticatorExtendedV1RecordInput {
  const CryptoNativeAuthenticatorExtendedV1RecordInput({
    this.issuer,
    required this.accountName,
    required this.accountType,
    required this.algorithmId,
    required this.digits,
    required this.movingFactor,
    required this.createdAtUnixMicros,
    required this.updatedAtUnixMicros,
    this.group,
    this.iconKey,
    required this.favorite,
    required this.secret,
  });

  final CryptoNativeCredentialHandle? issuer;
  final CryptoNativeCredentialHandle accountName;
  final int accountType;
  final int algorithmId;
  final int digits;
  final int movingFactor;
  final int createdAtUnixMicros;
  final int updatedAtUnixMicros;
  final CryptoNativeCredentialHandle? group;
  final CryptoNativeCredentialHandle? iconKey;
  final bool favorite;
  final CryptoNativeCredentialHandle secret;
}

/// Rust-owned Password Vault v1 session. Container bytes are encrypted and
/// index bytes contain metadata only; record secrets are returned as opaque
/// credential handles.
abstract interface class CryptoNativePasswordVaultV1Session {
  Uint8List indexBytes();

  Uint8List authenticatorIndexBytes();

  Uint8List authenticatorExtendedV1IndexBytes();

  Uint8List authenticatorExtendedV1CodeBytes({
    required Uint8List recordId,
    required int counter,
  });

  Uint8List serialize();

  /// Fixed-size authenticated, non-secret lineage metadata for rollback
  /// protection. The bytes are emitted only after Rust has authenticated or
  /// generated the active view state.
  Uint8List lineageBytes();

  Uint8List upsertRecord({
    Uint8List? recordId,
    CryptoNativeCredentialHandle? title,
    CryptoNativeCredentialHandle? username,
    CryptoNativeCredentialHandle? url,
    CryptoNativeCredentialHandle? hint,
    CryptoNativeCredentialHandle? notes,
    required CryptoNativeCredentialHandle secret,
  });

  Uint8List upsertAuthenticatorRecord({
    Uint8List? recordId,
    required CryptoNativeAuthenticatorV1RecordInput input,
  });

  Uint8List upsertAuthenticatorExtendedV1Record({
    Uint8List? recordId,
    required CryptoNativeAuthenticatorExtendedV1RecordInput input,
  });

  void removeRecord(Uint8List recordId);

  CryptoNativeCredentialHandle revealField(
    Uint8List recordId,
    CryptoNativeVaultV1RecordField field,
  );

  CryptoNativeMemoryProtection rewrapCredential(
    CryptoNativeCredentialHandle credential,
  );

  CryptoNativeVaultV1ImportResult applyImportPlan(
    CryptoNativeVaultV1ImportPlan plan,
    CryptoNativeVaultV1ImportMapping mapping,
  );

  void dispose();
}

abstract interface class CryptoNativeFileSession {
  int get stageCount;

  Uint8List processChunk({
    required bool encrypt,
    required int chunkIndex,
    required int chunkCount,
    required int expectedPlainLength,
    required Uint8List input,
  });

  void updateTranscript(Uint8List input);

  Uint8List finishTranscript();

  void dispose();
}

abstract interface class CryptoNativeHashSession {
  CryptoNativeHashAlgorithm get algorithm;

  void update(Uint8List input);

  Uint8List finish();

  void dispose();
}

abstract interface class CryptoNativeAsymmetricKey {
  CryptoNativeAsymmetricKeyInfo get info;

  Uint8List exportPublicKeyPem();

  Uint8List exportPrivateKeyToFile({
    required String path,
    CryptoNativeCredentialHandle? passphrase,
  });

  Uint8List fingerprint();

  Uint8List sign(Uint8List message);

  bool verify({required Uint8List message, required Uint8List signature});

  CryptoNativePreparedRecipient prepareRecipient();

  Uint8List recoverRecipient({
    required Uint8List capsule,
    required Uint8List derivationSalt,
  });

  void dispose();
}
