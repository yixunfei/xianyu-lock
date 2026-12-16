import 'dart:typed_data';

import '../crypto_native/crypto_native.dart';
import 'password_vault_v1_import.dart';

enum PasswordVaultV1View { primary, decoy }

final class PasswordVaultV1CryptoSuite {
  PasswordVaultV1CryptoSuite(Iterable<CryptoNativeAeadAlgorithm> stages)
    : _stages = List<CryptoNativeAeadAlgorithm>.unmodifiable(stages) {
    if (_stages.isEmpty ||
        _stages.length > 8 ||
        _stages.toSet().length != _stages.length) {
      throw ArgumentError.value(_stages, 'stages');
    }
  }

  static final PasswordVaultV1CryptoSuite xchacha20Poly1305 =
      PasswordVaultV1CryptoSuite(const <CryptoNativeAeadAlgorithm>[
        CryptoNativeAeadAlgorithm.xchacha20Poly1305,
      ]);

  final List<CryptoNativeAeadAlgorithm> _stages;

  List<CryptoNativeAeadAlgorithm> get stages => _stages;

  List<int> get stageIds =>
      _stages.map((stage) => stage.id).toList(growable: false);

  @override
  bool operator ==(Object other) =>
      other is PasswordVaultV1CryptoSuite &&
      _listEquals(_stages, other._stages);

  @override
  int get hashCode => Object.hashAll(_stages);
}

bool _listEquals<T>(List<T> left, List<T> right) {
  if (left.length != right.length) {
    return false;
  }
  for (var index = 0; index < left.length; index += 1) {
    if (left[index] != right[index]) {
      return false;
    }
  }
  return true;
}

final class PasswordVaultV1KdfPolicyException extends ArgumentError {
  PasswordVaultV1KdfPolicyException()
    : super('Vault KDF cost is outside the supported policy.');
}

abstract final class PasswordVaultV1Limits {
  static const maximumRecords = 500;
  static const maximumContainerBytes = 16 * 1024 * 1024;
}

final class PasswordVaultV1KdfParameters {
  const PasswordVaultV1KdfParameters({
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
  });

  static const standard = PasswordVaultV1KdfParameters(
    memoryKib: 64 * 1024,
    iterations: 3,
    parallelism: 1,
  );

  final int memoryKib;
  final int iterations;
  final int parallelism;

  void validateForCurrentDevice() {
    if (memoryKib < 19 * 1024 || memoryKib > 256 * 1024) {
      throw PasswordVaultV1KdfPolicyException();
    }
    if (iterations < 2 || iterations > 5) {
      throw PasswordVaultV1KdfPolicyException();
    }
    if (parallelism <= 0 || parallelism > 2) {
      throw PasswordVaultV1KdfPolicyException();
    }
  }
}

/// Authenticated display metadata available only while the vault is unlocked.
final class PasswordVaultV1RecordMetadata {
  PasswordVaultV1RecordMetadata({
    required Uint8List id,
    required this.revision,
    required this.createdAt,
    required this.updatedAt,
    required this.title,
    required this.username,
    required this.url,
    required this.hint,
    required this.notes,
  }) : _id = Uint8List.fromList(id) {
    if (id.length != 16 ||
        revision <= 0 ||
        createdAt.millisecondsSinceEpoch <= 0 ||
        updatedAt.isBefore(createdAt)) {
      throw ArgumentError('Invalid Password Vault v1 record metadata.');
    }
  }

  final Uint8List _id;
  final int revision;
  final DateTime createdAt;
  final DateTime updatedAt;
  final String title;
  final String username;
  final String url;
  final String hint;
  final String notes;

  /// Creates a record descriptor from Rust's authenticated session index.
  factory PasswordVaultV1RecordMetadata.fromNative({
    required Uint8List id,
    required int revision,
    required DateTime createdAt,
    required DateTime updatedAt,
    required String title,
    required String username,
    required String url,
    required String hint,
    required String notes,
  }) => PasswordVaultV1RecordMetadata(
    id: id,
    revision: revision,
    createdAt: createdAt,
    updatedAt: updatedAt,
    title: title,
    username: username,
    url: url,
    hint: hint,
    notes: notes,
  );

  Uint8List get id => Uint8List.fromList(_id);

  bool get hasTitle => title.isNotEmpty;

  bool get hasUsername => username.isNotEmpty;

  bool get hasUrl => url.isNotEmpty;

  bool get hasHint => hint.isNotEmpty;

  bool get hasNotes => notes.isNotEmpty;

  /// A non-sensitive shell label suitable for Flutter semantics and cards.
  String get displayLabel {
    if (title.isNotEmpty) {
      return title;
    }
    if (username.isNotEmpty) {
      return username;
    }
    if (url.isNotEmpty) {
      return url;
    }
    final suffix = _id
        .take(4)
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    return 'Secure record $suffix';
  }
}

final class PasswordVaultV1OpenResult {
  const PasswordVaultV1OpenResult({
    required this.session,
    required this.view,
    required this.keyProtection,
    required this.workspaceProtection,
    required this.cryptoSuite,
  });

  final PasswordVaultV1Session session;
  final PasswordVaultV1View view;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
  final PasswordVaultV1CryptoSuite cryptoSuite;
}

final class PasswordVaultV1Lineage {
  const PasswordVaultV1Lineage({
    required this.vaultId,
    required this.viewId,
    required this.generation,
    required this.credentialGeneration,
    required this.commitIdHex,
    required this.parentCommitIdHex,
    required this.partitionRootHex,
    required this.partitionLength,
  });

  final String vaultId;
  final String viewId;
  final int generation;
  final int credentialGeneration;
  final String commitIdHex;
  final String? parentCommitIdHex;
  final String partitionRootHex;
  final int partitionLength;
}

enum PasswordVaultV1RecordField { title, username, url, hint, notes, secret }

final class PasswordVaultV1AuthenticatorRecordInput {
  const PasswordVaultV1AuthenticatorRecordInput({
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

final class PasswordVaultV1AuthenticatorExtendedV1RecordInput {
  const PasswordVaultV1AuthenticatorExtendedV1RecordInput({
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

abstract interface class PasswordVaultV1Session {
  List<PasswordVaultV1RecordMetadata> records();

  Uint8List authenticatorIndexBytes();

  Uint8List authenticatorExtendedV1IndexBytes();

  Uint8List authenticatorExtendedV1CodeBytes({
    required Uint8List recordId,
    required int counter,
  });

  Uint8List serializeEncryptedContainer();

  PasswordVaultV1Lineage lineage();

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
    required PasswordVaultV1AuthenticatorRecordInput input,
  });

  Uint8List upsertAuthenticatorExtendedV1Record({
    Uint8List? recordId,
    required PasswordVaultV1AuthenticatorExtendedV1RecordInput input,
  });

  void removeRecord(Uint8List recordId);

  CryptoNativeCredentialHandle revealField(
    Uint8List recordId,
    PasswordVaultV1RecordField field,
  );

  CryptoNativeMemoryProtection rewrapCredential(
    CryptoNativeCredentialHandle credential,
  );

  PasswordVaultV1ImportResult applyImportPlan(
    PasswordVaultV1ImportPlan plan,
    PasswordVaultV1ImportMapping mapping,
  );

  void dispose();
}
