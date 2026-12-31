// Core storage implementation. Import password_vault_v1_store.dart externally.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_container_header.dart';
import '../../../services/toolbox_password_vault_catalog.dart';
import '../../../services/toolbox_password_vault_file_store.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import 'password_vault_identifiers.dart';

final class PasswordVaultV1LocalEntry {
  const PasswordVaultV1LocalEntry({
    required this.vaultId,
    required this.containerVaultId,
    required this.displayName,
    required this.passwordHint,
    required this.file,
  });

  final String vaultId;
  final String containerVaultId;
  final String displayName;
  final String passwordHint;
  final File file;
}

final class PasswordVaultV1LoadedContainer {
  const PasswordVaultV1LoadedContainer({
    required this.bytes,
    required this.version,
  });

  final Uint8List bytes;
  final ToolboxPasswordVaultFileVersion version;
}

final class PasswordVaultV1FileCommitResult {
  const PasswordVaultV1FileCommitResult({
    required this.version,
    required this.recoveryCleanupFailed,
  });

  final ToolboxPasswordVaultFileVersion version;
  final bool recoveryCleanupFailed;
}

final class PasswordVaultV1CreatedContainer {
  const PasswordVaultV1CreatedContainer({
    required this.entry,
    required this.commit,
  });

  final PasswordVaultV1LocalEntry entry;
  final PasswordVaultV1FileCommitResult commit;

  ToolboxPasswordVaultFileVersion get version => commit.version;
  bool get recoveryCleanupFailed => commit.recoveryCleanupFailed;
}

final class PasswordVaultV1DeleteResult {
  const PasswordVaultV1DeleteResult({required this.catalogMetadataRemoved});

  final bool catalogMetadataRemoved;
}

enum PasswordVaultV1ManagedDiscardFact {
  notAttempted,
  confirmedRemoved,
  indeterminate,
}

enum PasswordVaultV1ManagedDiscardFailure { conflict, unavailable, failed }

final class PasswordVaultV1ManagedDiscardAdmission {
  const PasswordVaultV1ManagedDiscardAdmission._({
    required this.scope,
    required this._vaultId,
    required this._owner,
  });

  final ToolboxPasswordVaultDeleteScope scope;
  final String _vaultId;
  final Object _owner;
}

final class PasswordVaultV1ManagedDiscardResult {
  const PasswordVaultV1ManagedDiscardResult({
    required this.target,
    required this.canonicalSidecars,
    required this.catalogMetadata,
    this.failure,
  });

  final PasswordVaultV1ManagedDiscardFact target;
  final PasswordVaultV1ManagedDiscardFact canonicalSidecars;
  final PasswordVaultV1ManagedDiscardFact catalogMetadata;
  final PasswordVaultV1ManagedDiscardFailure? failure;

  bool get ciphertextWasConfirmedRemoved =>
      target == PasswordVaultV1ManagedDiscardFact.confirmedRemoved &&
      canonicalSidecars == PasswordVaultV1ManagedDiscardFact.confirmedRemoved;
}

final class PasswordVaultV1Store {
  PasswordVaultV1Store({
    ToolboxPasswordVaultFileStore? fileStore,
    ToolboxPasswordVaultCatalogStore? catalogStore,
    Future<Directory> Function()? applicationSupportDirectory,
    this.atomicWriteForTesting,
    this.discardCatalogRemoveForTesting,
    this.vaultIdFactory,
  }) : _fileStore =
           fileStore ??
           ToolboxPasswordVaultFileStore(maxBytes: 16 * 1024 * 1024),
       _catalogStore = catalogStore ?? ToolboxPasswordVaultCatalogStore(),
       _applicationSupportDirectory =
           applicationSupportDirectory ?? getApplicationSupportDirectory;

  // Covers the interval between catalog registration and file publication,
  // including imports and cleanup after a failed creation, across store instances.
  static final _inventoryTails = <String, Future<void>>{};

  @internal
  Future<T> withInventoryLock<T>(Future<T> Function() action) async {
    final directory = await vaultDirectoryForExtensions();
    final key = path.normalize(directory.absolute.path);
    final previous = _inventoryTails[key] ?? Future<void>.value();
    final operation = previous.then((_) => action());
    final tail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    _inventoryTails[key] = tail;
    try {
      return await operation;
    } finally {
      if (identical(_inventoryTails[key], tail)) _inventoryTails.remove(key);
    }
  }

  final ToolboxPasswordVaultFileStore _fileStore;
  final ToolboxPasswordVaultCatalogStore _catalogStore;
  final Future<Directory> Function() _applicationSupportDirectory;
  final PasswordVaultV1AtomicWrite? atomicWriteForTesting;
  final Future<void> Function(String vaultId)? discardCatalogRemoveForTesting;
  final Object _recoveryReceiptOwner = Object();
  final Object _transferReceiptOwner = Object();
  final Object _managedDiscardOwner = Object();
  final String Function()? vaultIdFactory;

  @internal
  ToolboxPasswordVaultFileStore get fileStoreForExtensions => _fileStore;

  @internal
  ToolboxPasswordVaultCatalogStore get catalogStoreForExtensions =>
      _catalogStore;

  @internal
  Object get recoveryReceiptOwnerForExtensions => _recoveryReceiptOwner;

  @internal
  Object get transferReceiptOwnerForExtensions => _transferReceiptOwner;

  @internal
  PasswordVaultV1ManagedDiscardAdmission
  createManagedDiscardAdmissionForExtensions({
    required ToolboxPasswordVaultDeleteScope scope,
    required String vaultId,
  }) => PasswordVaultV1ManagedDiscardAdmission._(
    scope: scope,
    vaultId: vaultId,
    owner: _managedDiscardOwner,
  );

  @internal
  bool ownsManagedDiscardAdmissionForExtensions(
    PasswordVaultV1ManagedDiscardAdmission admission,
    String vaultId,
  ) =>
      identical(admission._owner, _managedDiscardOwner) &&
      admission._vaultId == vaultId;

  @internal
  Future<void> removeDiscardedCatalogEntryForExtensions(String vaultId) {
    final injected = discardCatalogRemoveForTesting;
    return injected == null ? _catalogStore.remove(vaultId) : injected(vaultId);
  }

  @internal
  Future<Directory> vaultDirectoryForExtensions() async {
    final root = await _applicationSupportDirectory();
    return Directory(
      path.join(root.path, 'cipher_vault', 'password_vaults_v1'),
    );
  }

  @internal
  Future<PasswordVaultV1LocalEntry> managedEntryForExtensions(
    ToolboxPasswordVaultCatalogEntry metadata,
  ) => _managedEntry(metadata);

  @internal
  Future<PasswordVaultV1LocalEntry> requireManagedEntryForExtensions(
    String vaultId,
  ) => _requireManagedEntry(vaultId);

  @internal
  Future<ToolboxPasswordVaultFileWriteResult> writeAtomicallyForExtensions({
    required File file,
    required Uint8List bytes,
    required String? expectedSha256,
    required ToolboxPasswordVaultBytesValidator validator,
  }) => _writeAtomically(
    file: file,
    bytes: bytes,
    expectedSha256: expectedSha256,
    validator: validator,
  );

  @internal
  PasswordVaultV1FileCommitResult commitResultForExtensions(
    ToolboxPasswordVaultFileWriteResult result,
  ) => _commitResult(result);

  @internal
  void validateContainerForExtensions(Uint8List bytes) =>
      _validateContainer(bytes);

  /// Persists a container produced by a newly created native v1 session.
  /// External files must use [prepareEncryptedImport] so their public header
  /// identity is accepted only after native authentication.
  Future<PasswordVaultV1CreatedContainer> create({
    required String displayName,
    required String passwordHint,
    required Uint8List encryptedContainer,
  }) => withInventoryLock(() async {
    _validateContainer(encryptedContainer);
    final containerVaultId =
        PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(
          encryptedContainer,
        );
    final vaultId = _newVaultId();
    final file = await fileFor(vaultId);
    var catalogCreated = false;
    try {
      final catalogEntry = await _catalogStore.create(
        vaultId: vaultId,
        containerVaultId: containerVaultId,
        displayName: displayName,
        passwordHint: passwordHint,
      );
      catalogCreated = true;
      final write = await _writeAtomically(
        file: file,
        bytes: encryptedContainer,
        expectedSha256: null,
        validator: _validateContainer,
      );
      final entry = PasswordVaultV1LocalEntry(
        vaultId: vaultId,
        containerVaultId: catalogEntry.containerVaultId,
        displayName: catalogEntry.displayName,
        passwordHint: catalogEntry.passwordHint,
        file: file,
      );
      return PasswordVaultV1CreatedContainer(
        entry: entry,
        commit: _commitResult(write),
      );
    } catch (_) {
      if (catalogCreated) {
        try {
          await _reconcileCatalogAfterIncompleteCreate(vaultId);
        } on Object {
          // An incomplete storage observation cannot prove that metadata is
          // stale. Preserve it for the next bounded reconciliation.
        }
      }
      rethrow;
    }
  });

  Future<PasswordVaultV1LoadedContainer> read(
    PasswordVaultV1LocalEntry entry,
  ) async {
    final managed = await _requireManagedEntry(entry.vaultId);
    final before = await _fileStore.vaultInspectVersionUnlocked(managed.file);
    final bytes = await _fileStore.vaultReadBounded(managed.file);
    try {
      final after = ToolboxPasswordVaultFileVersion.fromBytes(bytes);
      if (!after.matches(before)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed while it was being read.',
        );
      }
      _validateContainer(bytes);
      _requireContainerIdentity(bytes, managed.containerVaultId);
      return PasswordVaultV1LoadedContainer(bytes: bytes, version: before);
    } catch (_) {
      wipeSensitiveBytes(bytes);
      rethrow;
    }
  }

  Future<PasswordVaultV1LocalEntry> updateMetadata({
    required PasswordVaultV1LocalEntry entry,
    required String displayName,
    required String passwordHint,
  }) async {
    final managed = await _requireManagedEntry(entry.vaultId);
    final updated = await _catalogStore.update(
      vaultId: managed.vaultId,
      displayName: displayName,
      passwordHint: passwordHint,
    );
    return _managedEntry(updated);
  }

  /// Commits ciphertext serialized by the currently authenticated native
  /// session while preserving the catalog-bound container identity.
  Future<PasswordVaultV1FileCommitResult> write({
    required PasswordVaultV1LocalEntry entry,
    required Uint8List encryptedContainer,
    required ToolboxPasswordVaultFileVersion expectedVersion,
  }) async {
    _validateContainer(encryptedContainer);
    final managed = await _requireManagedEntry(entry.vaultId);
    _requireContainerIdentity(encryptedContainer, managed.containerVaultId);
    final result = await _writeAtomically(
      file: managed.file,
      bytes: encryptedContainer,
      expectedSha256: expectedVersion.sha256Hex,
      validator: _validateContainer,
    );
    return _commitResult(result);
  }

  Future<ToolboxPasswordVaultDeleteScope> inspectDeleteScope({
    required PasswordVaultV1LocalEntry entry,
    required ToolboxPasswordVaultFileVersion expectedVersion,
  }) async {
    final managed = await _requireManagedEntry(entry.vaultId);
    final scope = await _fileStore.inspectDeleteScope(file: managed.file);
    if (!scope.targetVersion.matches(expectedVersion)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault file changed before deletion confirmation.',
      );
    }
    return scope;
  }

  Future<PasswordVaultV1DeleteResult> delete({
    required PasswordVaultV1LocalEntry entry,
    required ToolboxPasswordVaultDeleteScope expectedScope,
  }) async {
    final managed = await _requireManagedEntry(entry.vaultId);
    await _fileStore.deleteWithCas(
      file: managed.file,
      expectedScope: expectedScope,
      validator: _validateContainer,
    );
    try {
      await _catalogStore.remove(managed.vaultId);
      return const PasswordVaultV1DeleteResult(catalogMetadataRemoved: true);
    } on Object {
      // The authenticated encrypted target and every recovery sidecar are
      // already gone. A later list() call self-heals the stale local label.
      return const PasswordVaultV1DeleteResult(catalogMetadataRemoved: false);
    }
  }

  Future<File> fileFor(String vaultId) async {
    _validateVaultId(vaultId);
    final directory = await vaultDirectoryForExtensions();
    return File(
      resolvePasswordVaultLocalFilePath(
        vaultDirectoryPath: directory.path,
        vaultId: vaultId,
      ),
    );
  }

  Future<PasswordVaultV1LocalEntry> _managedEntry(
    ToolboxPasswordVaultCatalogEntry metadata,
  ) async {
    return PasswordVaultV1LocalEntry(
      vaultId: metadata.vaultId,
      containerVaultId: metadata.containerVaultId,
      displayName: metadata.displayName,
      passwordHint: metadata.passwordHint,
      file: await fileFor(metadata.vaultId),
    );
  }

  Future<void> _reconcileCatalogAfterIncompleteCreate(String vaultId) async {
    final catalog = await _catalogStore.readEntries();
    final directory = await vaultDirectoryForExtensions();
    final presence = await _fileStore.inspectRecoveryDirectoryPresence(
      directory: directory,
    );
    final observedVaultIds = <String>{};
    for (final metadata in catalog.values) {
      final entry = await _managedEntry(metadata);
      final targetType = await FileSystemEntity.type(
        entry.file.path,
        followLinks: false,
      );
      final hasRecovery = presence.targetPaths.any(
        (targetPath) => path.equals(targetPath, entry.file.path),
      );
      if (targetType != FileSystemEntityType.notFound || hasRecovery) {
        observedVaultIds.add(entry.vaultId);
      }
    }
    await _catalogStore.reconcileVaultIds(
      inspectedVaultIds: {vaultId},
      observedVaultIds: observedVaultIds,
      observationComplete: presence.observationComplete,
    );
  }

  Future<PasswordVaultV1LocalEntry> _requireManagedEntry(String vaultId) async {
    _validateVaultId(vaultId);
    final metadata = (await _catalogStore.readEntries())[vaultId];
    if (metadata == null) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Password Vault local entry is not managed by this Store.',
      );
    }
    return _managedEntry(metadata);
  }

  Future<ToolboxPasswordVaultFileWriteResult> _writeAtomically({
    required File file,
    required Uint8List bytes,
    required String? expectedSha256,
    required ToolboxPasswordVaultBytesValidator validator,
  }) {
    final injected = atomicWriteForTesting;
    if (injected != null) {
      return injected(
        file: file,
        bytes: bytes,
        expectedSha256: expectedSha256,
        validator: validator,
      );
    }
    return _fileStore.writeAtomically(
      file: file,
      bytes: bytes,
      expectedSha256: expectedSha256,
      validator: validator,
    );
  }

  PasswordVaultV1FileCommitResult _commitResult(
    ToolboxPasswordVaultFileWriteResult result,
  ) {
    return PasswordVaultV1FileCommitResult(
      version: ToolboxPasswordVaultFileVersion(
        length: result.length,
        sha256Hex: result.sha256Hex,
      ),
      recoveryCleanupFailed: result.transactionRecoveryCleanupFailed,
    );
  }

  String _newVaultId() {
    final injected = vaultIdFactory?.call();
    if (injected != null) {
      _validateVaultId(injected);
      return injected;
    }
    final random = CryptoNative.randomBytes(16);
    return base64Url.encode(random).replaceAll('=', '');
  }

  void _validateVaultId(String value) {
    if (!RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(value)) {
      throw ArgumentError.value(value, 'vaultIdFactory');
    }
  }

  void _validateContainer(Uint8List bytes) {
    if (bytes.length <= ToolboxPasswordVaultV1.magic.length ||
        bytes.length > 16 * 1024 * 1024) {
      throw const FormatException('Password Vault v1 size is invalid.');
    }
    for (var index = 0; index < ToolboxPasswordVaultV1.magic.length; index++) {
      if (bytes[index] != ToolboxPasswordVaultV1.magic[index]) {
        throw const FormatException('Only Password Vault v1 is supported.');
      }
    }
    PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(bytes);
  }

  void _requireContainerIdentity(Uint8List bytes, String expectedVaultId) {
    if (PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(bytes) !=
        expectedVaultId) {
      throw const FormatException(
        'Password Vault v1 container identity does not match the catalog.',
      );
    }
  }
}

typedef PasswordVaultV1AtomicWrite =
    Future<ToolboxPasswordVaultFileWriteResult> Function({
      required File file,
      required Uint8List bytes,
      required String? expectedSha256,
      required ToolboxPasswordVaultBytesValidator validator,
    });
