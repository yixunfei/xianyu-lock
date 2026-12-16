import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as path;

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_container_header.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../../services/toolbox_password_vault_file_store.dart';
import '../../../services/toolbox_password_vault_models.dart';
import 'password_vault_v1_recovery_store.dart';
import 'password_vault_v1_store_base.dart';

enum PasswordVaultV1TransferError {
  invalidInput,
  corruptContainer,
  authenticationFailed,
  memoryProtectionUnavailable,
  identityMismatch,
  conflict,
  staleReceipt,
  unauthorized,
  unavailable,
  writeFailed,
  catalogFailed,
}

final class PasswordVaultV1TransferException implements Exception {
  const PasswordVaultV1TransferException(this.code, this.message);

  final PasswordVaultV1TransferError code;
  final String message;

  @override
  String toString() => message;
}

enum PasswordVaultV1ImportConflict {
  none,
  identicalContainer,
  replacementRequired,
}

/// Authenticates an encrypted import without exposing credential plaintext.
///
/// Implementations receive a temporary ciphertext copy, must not retain or
/// mutate it, and must return only lineage obtained from a successful native
/// Password Vault v1 unlock. An implementation owns and must dispose every
/// native session it creates. Any credential handle remains caller-owned and
/// must stay alive until [authenticate] completes.
abstract interface class PasswordVaultV1ImportAuthenticator {
  Future<PasswordVaultV1Lineage> authenticate(Uint8List encryptedContainer);
}

/// Production authenticator backed by an opaque native credential handle.
///
/// This object never disposes [credential]. The caller may dispose that handle
/// after [PasswordVaultV1Store.prepareEncryptedImport] completes.
final class PasswordVaultV1NativeImportAuthenticator
    implements PasswordVaultV1ImportAuthenticator {
  const PasswordVaultV1NativeImportAuthenticator(
    this.credential, {
    this.reportWorkspace,
  });
  final void Function(CryptoNativeMemoryProtection)? reportWorkspace;

  final CryptoNativeCredentialHandle credential;

  @override
  Future<PasswordVaultV1Lineage> authenticate(
    Uint8List encryptedContainer,
  ) async {
    PasswordVaultV1OpenResult? opened;
    try {
      opened = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: encryptedContainer,
        credential: credential,
      );
      reportWorkspace?.call(opened.workspaceProtection);
      return opened.session.lineage();
    } finally {
      opened?.session.dispose();
    }
  }
}

final class PasswordVaultV1ImportReceipt {
  PasswordVaultV1ImportReceipt._({
    required this.lineage,
    required this.sourceVersion,
    required this.conflict,
    required this.existingEntry,
    required this._source,
    required this._expectedTarget,
    required this._encryptedContainer,
    required this._owner,
  });

  final PasswordVaultV1Lineage lineage;
  final ToolboxPasswordVaultFileVersion sourceVersion;
  final PasswordVaultV1ImportConflict conflict;
  final PasswordVaultV1LocalEntry? existingEntry;
  final File _source;
  final ToolboxPasswordVaultFileVersion? _expectedTarget;
  final Object _owner;
  Uint8List? _encryptedContainer;

  String get containerVaultId => lineage.vaultId;

  bool get isDisposed => _encryptedContainer == null;

  /// Wipes the retained ciphertext when the caller abandons an import.
  void dispose() {
    _wipePasswordVaultTransferBytes(_encryptedContainer);
    _encryptedContainer = null;
  }
}

final class PasswordVaultV1ExportReceipt {
  PasswordVaultV1ExportReceipt._({
    required this.entry,
    required this.version,
    required this.suggestedFileName,
    required this._encryptedContainer,
  });

  final PasswordVaultV1LocalEntry entry;
  final ToolboxPasswordVaultFileVersion version;
  final String suggestedFileName;
  Uint8List? _encryptedContainer;

  int get encryptedLength => version.length;
  bool get isConsumed => _encryptedContainer == null;

  /// Transfers ownership of the exact encrypted v1 bytes to the caller.
  ///
  /// The returned bytes are ciphertext, never credential or record plaintext.
  /// The caller owns the returned buffer and should wipe it after the platform
  /// document writer finishes. This receipt becomes unusable after the call.
  Uint8List takeEncryptedContainer() {
    final bytes = _encryptedContainer;
    if (bytes == null) {
      throw const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.staleReceipt,
        'Password Vault export receipt is no longer available.',
      );
    }
    _encryptedContainer = null;
    return bytes;
  }

  /// Wipes retained ciphertext when export is cancelled before ownership is
  /// transferred with [takeEncryptedContainer].
  void dispose() {
    _wipePasswordVaultTransferBytes(_encryptedContainer);
    _encryptedContainer = null;
  }
}

final class PasswordVaultV1ImportCommitResult {
  const PasswordVaultV1ImportCommitResult({
    required this.entry,
    required this.commit,
    required this.replacedExisting,
  });

  final PasswordVaultV1LocalEntry entry;
  final PasswordVaultV1FileCommitResult commit;
  final bool replacedExisting;
}

extension PasswordVaultV1TransferStore on PasswordVaultV1Store {
  /// Reads a managed vault at an exact caller-observed version and returns its
  /// raw encrypted container. No external destination path is accepted here.
  Future<PasswordVaultV1ExportReceipt> prepareEncryptedExport({
    required PasswordVaultV1LocalEntry entry,
    required ToolboxPasswordVaultFileVersion expectedVersion,
  }) async {
    Uint8List? bytes;
    try {
      final managed = await requireManagedEntryForExtensions(entry.vaultId);
      bytes = await _readFileAtVersion(managed.file, expectedVersion);
      validateContainerForExtensions(bytes);
      final claimed =
          PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(bytes);
      if (claimed != managed.containerVaultId) {
        throw _identityMismatch();
      }
      final receipt = PasswordVaultV1ExportReceipt._(
        entry: managed,
        version: expectedVersion,
        suggestedFileName: 'cipher_vault_${managed.containerVaultId}.vspvault',
        encryptedContainer: bytes,
      );
      bytes = null;
      return receipt;
    } on PasswordVaultV1TransferException {
      rethrow;
    } on Object catch (error) {
      throw _mapTransferError(error);
    } finally {
      _wipePasswordVaultTransferBytes(bytes);
    }
  }

  /// Authenticates an external v1 file and returns a one-use import receipt.
  ///
  /// The receipt is bound to this Store instance, the exact source version,
  /// authenticated lineage, conflict snapshot, and retained ciphertext. The
  /// source path is never used as a managed destination path.
  Future<PasswordVaultV1ImportReceipt> prepareEncryptedImport({
    required File source,
    required PasswordVaultV1ImportAuthenticator authenticator,
  }) async {
    Uint8List? bytes;
    try {
      final normalizedSource = File(path.normalize(source.absolute.path));
      final sourceVersion = await fileStoreForExtensions
          .vaultInspectVersionUnlocked(normalizedSource);
      bytes = await _readFileAtVersion(normalizedSource, sourceVersion);
      validateContainerForExtensions(bytes);
      final claimed =
          PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(bytes);
      final lineage = await _authenticateImport(authenticator, bytes);
      _validateImportLineage(lineage, bytes.length);
      if (claimed != lineage.vaultId) {
        throw _identityMismatch();
      }
      await _requireFileVersion(normalizedSource, sourceVersion);
      final conflict = await _inspectImportConflict(lineage.vaultId, bytes);
      await _requireFileVersion(normalizedSource, sourceVersion);
      final receipt = PasswordVaultV1ImportReceipt._(
        lineage: lineage,
        sourceVersion: sourceVersion,
        conflict: conflict.kind,
        existingEntry: conflict.entry,
        source: normalizedSource,
        expectedTarget: conflict.targetVersion,
        encryptedContainer: bytes,
        owner: transferReceiptOwnerForExtensions,
      );
      bytes = null;
      return receipt;
    } on PasswordVaultV1TransferException {
      rethrow;
    } on Object catch (error) {
      throw _mapTransferError(error);
    } finally {
      _wipePasswordVaultTransferBytes(bytes);
    }
  }

  /// Commits an authenticated import that had no identity conflict.
  Future<PasswordVaultV1ImportCommitResult> commitNewEncryptedImport({
    required PasswordVaultV1ImportReceipt receipt,
    required String displayName,
    required String passwordHint,
  }) async {
    _requireImportReceipt(receipt, PasswordVaultV1ImportConflict.none);
    final bytes = _consumeImportReceipt(receipt);
    try {
      await _requireFileVersion(receipt._source, receipt.sourceVersion);
      await _requireContainerIdentityAbsent(receipt.containerVaultId);
      final created = await create(
        displayName: displayName,
        passwordHint: passwordHint,
        encryptedContainer: bytes,
      );
      if (created.entry.containerVaultId != receipt.containerVaultId) {
        throw _identityMismatch();
      }
      return PasswordVaultV1ImportCommitResult(
        entry: created.entry,
        commit: created.commit,
        replacedExisting: false,
      );
    } on PasswordVaultV1TransferException {
      rethrow;
    } on Object catch (error) {
      throw await _mapCommitError(error, receipt.containerVaultId);
    } finally {
      _wipePasswordVaultTransferBytes(bytes);
    }
  }

  /// Explicitly replaces the existing local snapshot for the same authenticated
  /// container identity. A replacement receipt cannot silently create or
  /// redirect a different local vault.
  Future<PasswordVaultV1ImportCommitResult> replaceWithEncryptedImport({
    required PasswordVaultV1ImportReceipt receipt,
    required bool userAuthorized,
  }) async {
    if (!userAuthorized) {
      throw const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.unauthorized,
        'Password Vault import replacement was not authorized.',
      );
    }
    _requireImportReceipt(
      receipt,
      PasswordVaultV1ImportConflict.replacementRequired,
    );
    final bytes = _consumeImportReceipt(receipt);
    try {
      await _requireFileVersion(receipt._source, receipt.sourceVersion);
      final existing = await _requireReplacementEntry(receipt);
      final expectedTarget = receipt._expectedTarget!;
      final result = await writeAtomicallyForExtensions(
        file: existing.file,
        bytes: bytes,
        expectedSha256: expectedTarget.sha256Hex,
        validator: validateContainerForExtensions,
      );
      return PasswordVaultV1ImportCommitResult(
        entry: existing,
        commit: commitResultForExtensions(result),
        replacedExisting: true,
      );
    } on PasswordVaultV1TransferException {
      rethrow;
    } on Object catch (error) {
      throw _mapTransferError(error);
    } finally {
      _wipePasswordVaultTransferBytes(bytes);
    }
  }

  Future<Uint8List> _readFileAtVersion(
    File file,
    ToolboxPasswordVaultFileVersion expected,
  ) async {
    final before = await fileStoreForExtensions.vaultInspectVersionUnlocked(
      file,
    );
    if (!before.matches(expected)) {
      throw _staleReceipt();
    }
    Uint8List? bytes;
    try {
      bytes = await fileStoreForExtensions.vaultReadBounded(file);
      final actual = ToolboxPasswordVaultFileVersion.fromBytes(bytes);
      if (!actual.matches(expected)) {
        throw _staleReceipt();
      }
      final after = await fileStoreForExtensions.vaultInspectVersionUnlocked(
        file,
      );
      if (!after.matches(expected)) {
        throw _staleReceipt();
      }
      final result = bytes;
      bytes = null;
      return result;
    } finally {
      _wipePasswordVaultTransferBytes(bytes);
    }
  }

  Future<PasswordVaultV1Lineage> _authenticateImport(
    PasswordVaultV1ImportAuthenticator authenticator,
    Uint8List encryptedContainer,
  ) async {
    final authenticationCopy = Uint8List.fromList(encryptedContainer);
    try {
      return await authenticator.authenticate(authenticationCopy);
    } on CryptoNativeException catch (error) {
      if (error.isMemoryLockUnavailable) {
        throw const PasswordVaultV1TransferException(
          PasswordVaultV1TransferError.memoryProtectionUnavailable,
          'Password Vault import requires protected native memory.',
        );
      }
      throw const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.authenticationFailed,
        'Password Vault import authentication failed.',
      );
    } on Object {
      throw const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.authenticationFailed,
        'Password Vault import authentication failed.',
      );
    } finally {
      _wipePasswordVaultTransferBytes(authenticationCopy);
    }
  }

  void _validateImportLineage(PasswordVaultV1Lineage lineage, int length) {
    const maximumCounter = 0x1fffffffffffff;
    final idPattern = RegExp(r'^[A-Za-z0-9_-]{22}$');
    final digestPattern = RegExp(r'^[0-9a-f]{64}$');
    final isOrigin =
        lineage.generation == 1 && lineage.credentialGeneration == 1;
    if (!idPattern.hasMatch(lineage.vaultId) ||
        !idPattern.hasMatch(lineage.viewId) ||
        lineage.generation < 1 ||
        lineage.generation > maximumCounter ||
        lineage.credentialGeneration < 1 ||
        lineage.credentialGeneration > maximumCounter ||
        !digestPattern.hasMatch(lineage.commitIdHex) ||
        (lineage.parentCommitIdHex != null &&
            !digestPattern.hasMatch(lineage.parentCommitIdHex!)) ||
        (lineage.parentCommitIdHex == null) != isOrigin ||
        !digestPattern.hasMatch(lineage.partitionRootHex) ||
        lineage.partitionLength <= 0 ||
        lineage.partitionLength > length) {
      throw _identityMismatch();
    }
  }

  Future<
    ({
      PasswordVaultV1ImportConflict kind,
      PasswordVaultV1LocalEntry? entry,
      ToolboxPasswordVaultFileVersion? targetVersion,
    })
  >
  _inspectImportConflict(String containerVaultId, Uint8List candidate) async {
    final inventory = await inspectCatalogStorage();
    final matches = inventory.items
        .where((item) => item.entry.containerVaultId == containerVaultId)
        .toList(growable: false);
    if (matches.isEmpty ||
        matches.single.status == PasswordVaultV1LocalStorageStatus.missing) {
      return (
        kind: PasswordVaultV1ImportConflict.none,
        entry: null,
        targetVersion: null,
      );
    }
    final match = matches.single;
    if (match.status != PasswordVaultV1LocalStorageStatus.available) {
      throw const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.unavailable,
        'Existing Password Vault storage requires recovery first.',
      );
    }
    final version = await fileStoreForExtensions.inspectTargetVersion(
      match.entry.file,
    );
    final candidateVersion = ToolboxPasswordVaultFileVersion.fromBytes(
      candidate,
    );
    return (
      kind: candidateVersion.matches(version)
          ? PasswordVaultV1ImportConflict.identicalContainer
          : PasswordVaultV1ImportConflict.replacementRequired,
      entry: match.entry,
      targetVersion: version,
    );
  }

  Future<void> _requireFileVersion(
    File file,
    ToolboxPasswordVaultFileVersion expected,
  ) async {
    final actual = await fileStoreForExtensions.vaultInspectVersionUnlocked(
      file,
    );
    if (!actual.matches(expected)) {
      throw _staleReceipt();
    }
  }

  void _requireImportReceipt(
    PasswordVaultV1ImportReceipt receipt,
    PasswordVaultV1ImportConflict expectedConflict,
  ) {
    if (!identical(receipt._owner, transferReceiptOwnerForExtensions) ||
        receipt.isDisposed ||
        receipt.conflict != expectedConflict) {
      throw _staleReceipt();
    }
  }

  Uint8List _consumeImportReceipt(PasswordVaultV1ImportReceipt receipt) {
    final bytes = receipt._encryptedContainer;
    if (bytes == null) {
      throw _staleReceipt();
    }
    receipt._encryptedContainer = null;
    return bytes;
  }

  Future<void> _requireContainerIdentityAbsent(String containerVaultId) async {
    final entries = await catalogStoreForExtensions.readEntries();
    if (entries.values.any(
      (entry) => entry.containerVaultId == containerVaultId,
    )) {
      throw const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.conflict,
        'Password Vault container identity already exists.',
      );
    }
  }

  Future<PasswordVaultV1LocalEntry> _requireReplacementEntry(
    PasswordVaultV1ImportReceipt receipt,
  ) async {
    final receiptEntry = receipt.existingEntry;
    final expectedTarget = receipt._expectedTarget;
    if (receiptEntry == null || expectedTarget == null) {
      throw _staleReceipt();
    }
    final managed = await requireManagedEntryForExtensions(
      receiptEntry.vaultId,
    );
    if (managed.containerVaultId != receipt.containerVaultId) {
      throw _staleReceipt();
    }
    await _requireFileVersion(managed.file, expectedTarget);
    return managed;
  }

  Future<PasswordVaultV1TransferException> _mapCommitError(
    Object error,
    String containerVaultId,
  ) async {
    if (error is ToolboxPasswordVaultException) {
      try {
        final entries = await catalogStoreForExtensions.readEntries();
        if (entries.values.any(
          (entry) => entry.containerVaultId == containerVaultId,
        )) {
          return const PasswordVaultV1TransferException(
            PasswordVaultV1TransferError.conflict,
            'Password Vault container identity already exists.',
          );
        }
      } on Object {
        // The redacted catalog failure below is the authoritative outcome.
      }
      return const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.catalogFailed,
        'Password Vault import catalog update failed.',
      );
    }
    return _mapTransferError(error);
  }

  PasswordVaultV1TransferException _mapTransferError(Object error) {
    if (error is PasswordVaultV1TransferException) {
      return error;
    }
    if (error is FormatException) {
      return const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.corruptContainer,
        'Password Vault v1 encrypted container is invalid.',
      );
    }
    if (error is ToolboxPasswordVaultFileStoreException) {
      return _mapFileStoreTransferError(error.code);
    }
    if (error is ToolboxPasswordVaultException) {
      return const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.catalogFailed,
        'Password Vault catalog is unavailable.',
      );
    }
    return const PasswordVaultV1TransferException(
      PasswordVaultV1TransferError.unavailable,
      'Password Vault encrypted transfer is unavailable.',
    );
  }

  PasswordVaultV1TransferException _mapFileStoreTransferError(
    ToolboxPasswordVaultFileStoreError code,
  ) {
    return switch (code) {
      ToolboxPasswordVaultFileStoreError.invalidInput =>
        const PasswordVaultV1TransferException(
          PasswordVaultV1TransferError.invalidInput,
          'Password Vault encrypted transfer input is invalid.',
        ),
      ToolboxPasswordVaultFileStoreError.corrupt =>
        const PasswordVaultV1TransferException(
          PasswordVaultV1TransferError.corruptContainer,
          'Password Vault v1 encrypted container is invalid.',
        ),
      ToolboxPasswordVaultFileStoreError.conflict => _staleReceipt(),
      ToolboxPasswordVaultFileStoreError.writeFailed =>
        const PasswordVaultV1TransferException(
          PasswordVaultV1TransferError.writeFailed,
          'Password Vault encrypted import could not be committed safely.',
        ),
      ToolboxPasswordVaultFileStoreError.resourceLimit ||
      ToolboxPasswordVaultFileStoreError.unavailable =>
        const PasswordVaultV1TransferException(
          PasswordVaultV1TransferError.unavailable,
          'Password Vault encrypted transfer is unavailable.',
        ),
    };
  }

  PasswordVaultV1TransferException _identityMismatch() {
    return const PasswordVaultV1TransferException(
      PasswordVaultV1TransferError.identityMismatch,
      'Password Vault authenticated container identity does not match.',
    );
  }

  PasswordVaultV1TransferException _staleReceipt() {
    return const PasswordVaultV1TransferException(
      PasswordVaultV1TransferError.staleReceipt,
      'Password Vault encrypted transfer receipt is stale.',
    );
  }
}

void _wipePasswordVaultTransferBytes(Uint8List? bytes) {
  wipeSensitiveBytes(bytes);
}
