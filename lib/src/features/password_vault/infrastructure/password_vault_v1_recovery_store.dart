import 'dart:io';

import 'package:path/path.dart' as path;

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../../services/toolbox_password_vault_file_store.dart';
import 'password_vault_v1_store_base.dart';

enum PasswordVaultV1LocalStorageStatus {
  available,
  recoveryRequired,
  missing,
  inventoryIncomplete,
  invalidTarget,
}

final class PasswordVaultV1CatalogStorageItem {
  const PasswordVaultV1CatalogStorageItem({
    required this.entry,
    required this.status,
    required this.hasRecoveryCandidates,
  });

  final PasswordVaultV1LocalEntry entry;
  final PasswordVaultV1LocalStorageStatus status;
  final bool hasRecoveryCandidates;
}

final class PasswordVaultV1CatalogStorageInventory {
  const PasswordVaultV1CatalogStorageInventory({
    required this.items,
    required this.recoveryIssues,
    required this.discoveredRecoveryCandidateCount,
    required this.removedCatalogVaultIds,
  });

  final List<PasswordVaultV1CatalogStorageItem> items;
  final Set<ToolboxPasswordVaultRecoveryInventoryIssue> recoveryIssues;
  final int discoveredRecoveryCandidateCount;
  final Set<String> removedCatalogVaultIds;

  bool get observationComplete => recoveryIssues.isEmpty;
}

final class PasswordVaultV1RecoveryCandidateReceipt {
  const PasswordVaultV1RecoveryCandidateReceipt._({
    required this.candidateId,
    required this.kind,
    required this.authentication,
    required this.version,
    required this._vaultId,
    required this._leafName,
    required this._expectedTarget,
    required this._owner,
  });

  final String candidateId;
  final ToolboxPasswordVaultRecoveryCandidateKind kind;
  final ToolboxPasswordVaultCandidateAuthentication authentication;
  final ToolboxPasswordVaultFileVersion? version;
  final String _vaultId;
  final String _leafName;
  final ToolboxPasswordVaultFileVersion? _expectedTarget;
  final Object _owner;
}

final class PasswordVaultV1RecoveryInventory {
  const PasswordVaultV1RecoveryInventory({
    required this.entry,
    required this.status,
    required this.targetVersion,
    required this.candidates,
  });

  final PasswordVaultV1LocalEntry entry;
  final PasswordVaultV1LocalStorageStatus status;
  final ToolboxPasswordVaultFileVersion? targetVersion;
  final List<PasswordVaultV1RecoveryCandidateReceipt> candidates;
}

final class PasswordVaultV1RecoveryPurgeResult {
  const PasswordVaultV1RecoveryPurgeResult({
    required this.kind,
    required this.deletedVersion,
    required this.catalogMetadataRemoved,
    required this.catalogReconcileFailed,
  });

  final ToolboxPasswordVaultRecoveryCandidateKind kind;
  final ToolboxPasswordVaultFileVersion deletedVersion;
  final bool catalogMetadataRemoved;
  final bool catalogReconcileFailed;
}

extension PasswordVaultV1RecoveryStore on PasswordVaultV1Store {
  Future<List<PasswordVaultV1LocalEntry>> list() async {
    final inventory = await inspectCatalogStorage();
    return List<PasswordVaultV1LocalEntry>.unmodifiable(
      inventory.items
          .where(
            (item) =>
                item.status == PasswordVaultV1LocalStorageStatus.available,
          )
          .map((item) => item.entry),
    );
  }

  /// Admits explicit disposal of a locked or corrupt app-managed local vault.
  ///
  /// This operation deliberately does not authenticate container bytes: it is
  /// the escape hatch for ciphertext that cannot be opened. Admission requires
  /// a complete storage observation and a regular managed target, then binds
  /// the exact target version and every canonical recovery sidecar into an
  /// owner-scoped receipt.
  Future<PasswordVaultV1ManagedDiscardAdmission>
  inspectManagedLocalVaultDiscard({
    required PasswordVaultV1LocalEntry entry,
  }) async {
    final inventory = await inspectCatalogStorage();
    if (!inventory.observationComplete) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.unavailable,
        'Managed vault storage observation is incomplete.',
      );
    }
    final item = inventory.items
        .where((candidate) => candidate.entry.vaultId == entry.vaultId)
        .firstOrNull;
    if (item == null ||
        item.status != PasswordVaultV1LocalStorageStatus.available) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Only a regular app-managed vault target can be discarded.',
      );
    }
    final managed = await requireManagedEntryForExtensions(entry.vaultId);
    final scope = await fileStoreForExtensions.inspectDeleteScope(
      file: managed.file,
    );
    return createManagedDiscardAdmissionForExtensions(
      scope: scope,
      vaultId: managed.vaultId,
    );
  }

  Future<PasswordVaultV1ManagedDiscardResult> discardManagedLocalVault({
    required PasswordVaultV1LocalEntry entry,
    required PasswordVaultV1ManagedDiscardAdmission admission,
    required bool userAuthorized,
  }) async {
    if (!userAuthorized ||
        !ownsManagedDiscardAdmissionForExtensions(admission, entry.vaultId)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Managed vault discard is not explicitly authorized.',
      );
    }
    final managed = await requireManagedEntryForExtensions(entry.vaultId);
    try {
      await fileStoreForExtensions.discardManagedWithCas(
        file: managed.file,
        expectedScope: admission.scope,
        userAuthorized: userAuthorized,
      );
    } on ToolboxPasswordVaultFileStoreException catch (error) {
      return PasswordVaultV1ManagedDiscardResult(
        target: PasswordVaultV1ManagedDiscardFact.indeterminate,
        canonicalSidecars: PasswordVaultV1ManagedDiscardFact.indeterminate,
        catalogMetadata: PasswordVaultV1ManagedDiscardFact.notAttempted,
        failure: switch (error.code) {
          ToolboxPasswordVaultFileStoreError.conflict =>
            PasswordVaultV1ManagedDiscardFailure.conflict,
          ToolboxPasswordVaultFileStoreError.unavailable ||
          ToolboxPasswordVaultFileStoreError.resourceLimit =>
            PasswordVaultV1ManagedDiscardFailure.unavailable,
          _ => PasswordVaultV1ManagedDiscardFailure.failed,
        },
      );
    }
    try {
      await removeDiscardedCatalogEntryForExtensions(managed.vaultId);
      return const PasswordVaultV1ManagedDiscardResult(
        target: PasswordVaultV1ManagedDiscardFact.confirmedRemoved,
        canonicalSidecars: PasswordVaultV1ManagedDiscardFact.confirmedRemoved,
        catalogMetadata: PasswordVaultV1ManagedDiscardFact.confirmedRemoved,
      );
    } on Object {
      return const PasswordVaultV1ManagedDiscardResult(
        target: PasswordVaultV1ManagedDiscardFact.confirmedRemoved,
        canonicalSidecars: PasswordVaultV1ManagedDiscardFact.confirmedRemoved,
        catalogMetadata: PasswordVaultV1ManagedDiscardFact.indeterminate,
        failure: PasswordVaultV1ManagedDiscardFailure.failed,
      );
    }
  }

  Future<PasswordVaultV1CatalogStorageInventory> inspectCatalogStorage() =>
      withInventoryLock(() async {
        final catalog = await catalogStoreForExtensions.readEntries();
        final directory = await vaultDirectoryForExtensions();
        final presence = await _inspectRecoveryPresence(directory);
        final items = <PasswordVaultV1CatalogStorageItem>[];
        final observedVaultIds = <String>{};
        for (final metadata in catalog.values) {
          final entry = await managedEntryForExtensions(metadata);
          final targetType = await _managedEntityType(entry.file);
          final hasRecovery = presence.targetPaths.any(
            (targetPath) => path.equals(targetPath, entry.file.path),
          );
          final status = _catalogStatus(
            targetType: targetType,
            hasRecovery: hasRecovery,
            observationComplete: presence.observationComplete,
          );
          if (status != PasswordVaultV1LocalStorageStatus.missing) {
            observedVaultIds.add(entry.vaultId);
          }
          items.add(
            PasswordVaultV1CatalogStorageItem(
              entry: entry,
              status: status,
              hasRecoveryCandidates: hasRecovery,
            ),
          );
        }
        // A missing target may have reappeared during the directory scan.
        if (presence.observationComplete &&
            observedVaultIds.length < catalog.length) {
          final latest = await _inspectRecoveryPresence(directory);
          for (final item in items) {
            if (item.status != PasswordVaultV1LocalStorageStatus.missing) {
              continue;
            }
            final file = item.entry.file;
            if (!latest.observationComplete ||
                latest.targetPaths.any(
                  (target) => path.equals(target, file.path),
                ) ||
                await _managedEntityType(file) !=
                    FileSystemEntityType.notFound) {
              observedVaultIds.add(item.entry.vaultId);
            }
          }
        }
        final reconciled = await catalogStoreForExtensions.reconcileVaultIds(
          inspectedVaultIds: catalog.keys.toSet(),
          observedVaultIds: observedVaultIds,
          observationComplete: presence.observationComplete,
        );
        items.sort(_compareCatalogItems);
        return PasswordVaultV1CatalogStorageInventory(
          items: List<PasswordVaultV1CatalogStorageItem>.unmodifiable(items),
          recoveryIssues: presence.issues,
          discoveredRecoveryCandidateCount: presence.discoveredCandidateCount,
          removedCatalogVaultIds: reconciled.removedVaultIds,
        );
      });

  Future<PasswordVaultV1RecoveryInventory> inspectRecovery({
    required PasswordVaultV1LocalEntry entry,
  }) async {
    final managed = await requireManagedEntryForExtensions(entry.vaultId);
    final targetType = await _managedEntityType(managed.file);
    final targetVersion = await _inspectExpectedTarget(
      managed.file,
      targetType,
    );
    final candidates = await fileStoreForExtensions.inspectRecoveryCandidates(
      file: managed.file,
    );
    final receipts = <PasswordVaultV1RecoveryCandidateReceipt>[];
    for (var index = 0; index < candidates.length; index++) {
      receipts.add(
        _candidateReceipt(
          vaultId: managed.vaultId,
          candidate: candidates[index],
          expectedTarget: targetVersion,
          index: index,
        ),
      );
    }
    return PasswordVaultV1RecoveryInventory(
      entry: managed,
      status: _detailedRecoveryStatus(targetType, receipts.isNotEmpty),
      targetVersion: targetVersion,
      candidates: List<PasswordVaultV1RecoveryCandidateReceipt>.unmodifiable(
        receipts,
      ),
    );
  }

  Future<PasswordVaultV1KdfParameters> inspectRecoveryCandidateKdf({
    required PasswordVaultV1LocalEntry entry,
    required PasswordVaultV1RecoveryCandidateReceipt candidate,
  }) async {
    final resolved = await _resolveCandidate(entry, candidate);
    final expected = candidate.version;
    if (expected == null) {
      throw _invalidRecoveryReceipt();
    }
    final before = await fileStoreForExtensions.inspectTargetVersion(
      resolved.candidate,
    );
    if (!before.matches(expected)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Recovery candidate changed before KDF inspection.',
      );
    }
    final bytes = await fileStoreForExtensions.vaultReadBounded(
      resolved.candidate,
    );
    try {
      final after = ToolboxPasswordVaultFileVersion.fromBytes(bytes);
      if (!after.matches(expected)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Recovery candidate changed during KDF inspection.',
        );
      }
      validateContainerForExtensions(bytes);
      return ToolboxPasswordVaultV1.inspectKdfParameters(bytes);
    } finally {
      wipeSensitiveBytes(bytes);
    }
  }

  Future<PasswordVaultV1FileCommitResult> promoteRecoveryCandidate({
    required PasswordVaultV1LocalEntry entry,
    required PasswordVaultV1RecoveryCandidateReceipt candidate,
    required ToolboxPasswordVaultBytesValidator authenticator,
    required bool userAuthorized,
  }) async {
    final resolved = await _resolveCandidate(entry, candidate);
    final version = candidate.version;
    if (version == null) {
      throw _invalidRecoveryReceipt();
    }
    final promoted = await fileStoreForExtensions
        .promoteAuthenticatedRecoveryCandidate(
          target: resolved.target,
          candidate: resolved.candidate,
          expectedCandidate: version,
          expectedTarget: candidate._expectedTarget,
          authenticator: _v1RecoveryAuthenticator(authenticator),
          userAuthorized: userAuthorized,
        );
    return PasswordVaultV1FileCommitResult(
      version: promoted,
      recoveryCleanupFailed: false,
    );
  }

  Future<PasswordVaultV1RecoveryPurgeResult> purgeRecoveryCandidate({
    required PasswordVaultV1LocalEntry entry,
    required PasswordVaultV1RecoveryCandidateReceipt candidate,
    required ToolboxPasswordVaultBytesValidator authenticator,
    required bool userAuthorized,
  }) async {
    final resolved = await _resolveCandidate(entry, candidate);
    final version = candidate.version;
    if (version == null) {
      throw _invalidRecoveryReceipt();
    }
    final purged = await fileStoreForExtensions.purgeRecoveryCandidate(
      target: resolved.target,
      candidate: resolved.candidate,
      expectedCandidate: version,
      expectedTarget: candidate._expectedTarget,
      authenticator: _v1RecoveryAuthenticator(authenticator),
      userAuthorized: userAuthorized,
    );
    var metadataRemoved = false;
    var reconcileFailed = false;
    try {
      final inventory = await inspectCatalogStorage();
      metadataRemoved = inventory.removedCatalogVaultIds.contains(
        entry.vaultId,
      );
    } on Object {
      reconcileFailed = true;
    }
    return PasswordVaultV1RecoveryPurgeResult(
      kind: purged.kind,
      deletedVersion: purged.deletedVersion,
      catalogMetadataRemoved: metadataRemoved,
      catalogReconcileFailed: reconcileFailed,
    );
  }

  Future<ToolboxPasswordVaultRecoveryPresenceInventory>
  _inspectRecoveryPresence(Directory directory) {
    return fileStoreForExtensions.inspectRecoveryDirectoryPresence(
      directory: directory,
    );
  }

  PasswordVaultV1LocalStorageStatus _catalogStatus({
    required FileSystemEntityType targetType,
    required bool hasRecovery,
    required bool observationComplete,
  }) {
    if (targetType == FileSystemEntityType.file) {
      return PasswordVaultV1LocalStorageStatus.available;
    }
    if (targetType != FileSystemEntityType.notFound) {
      return PasswordVaultV1LocalStorageStatus.invalidTarget;
    }
    if (hasRecovery) {
      return PasswordVaultV1LocalStorageStatus.recoveryRequired;
    }
    return observationComplete
        ? PasswordVaultV1LocalStorageStatus.missing
        : PasswordVaultV1LocalStorageStatus.inventoryIncomplete;
  }

  PasswordVaultV1LocalStorageStatus _detailedRecoveryStatus(
    FileSystemEntityType targetType,
    bool hasRecovery,
  ) {
    if (targetType == FileSystemEntityType.file) {
      return PasswordVaultV1LocalStorageStatus.available;
    }
    if (targetType != FileSystemEntityType.notFound) {
      return PasswordVaultV1LocalStorageStatus.invalidTarget;
    }
    return hasRecovery
        ? PasswordVaultV1LocalStorageStatus.recoveryRequired
        : PasswordVaultV1LocalStorageStatus.missing;
  }

  Future<FileSystemEntityType> _managedEntityType(File file) async {
    try {
      return await FileSystemEntity.type(file.path, followLinks: false);
    } on FileSystemException {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.unavailable,
        'Vault storage inventory is unavailable.',
      );
    }
  }

  Future<ToolboxPasswordVaultFileVersion?> _inspectExpectedTarget(
    File target,
    FileSystemEntityType type,
  ) async {
    if (type == FileSystemEntityType.notFound) {
      return null;
    }
    if (type != FileSystemEntityType.file) {
      throw _invalidRecoveryReceipt();
    }
    return fileStoreForExtensions.inspectTargetVersion(target);
  }

  PasswordVaultV1RecoveryCandidateReceipt _candidateReceipt({
    required String vaultId,
    required ToolboxPasswordVaultRecoveryCandidate candidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required int index,
  }) {
    final leafName = path.basename(candidate.path);
    if (leafName.isEmpty || path.basename(leafName) != leafName) {
      throw _invalidRecoveryReceipt();
    }
    return PasswordVaultV1RecoveryCandidateReceipt._(
      candidateId: '${candidate.kind.name}:$index',
      kind: candidate.kind,
      authentication: candidate.authentication,
      version: candidate.version,
      vaultId: vaultId,
      leafName: leafName,
      expectedTarget: expectedTarget,
      owner: recoveryReceiptOwnerForExtensions,
    );
  }

  Future<({File target, File candidate})> _resolveCandidate(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1RecoveryCandidateReceipt receipt,
  ) async {
    if (!identical(receipt._owner, recoveryReceiptOwnerForExtensions) ||
        receipt._vaultId != entry.vaultId ||
        receipt._leafName.isEmpty ||
        path.basename(receipt._leafName) != receipt._leafName) {
      throw _invalidRecoveryReceipt();
    }
    final managed = await requireManagedEntryForExtensions(entry.vaultId);
    return (
      target: managed.file,
      candidate: File(path.join(managed.file.parent.path, receipt._leafName)),
    );
  }

  ToolboxPasswordVaultBytesValidator _v1RecoveryAuthenticator(
    ToolboxPasswordVaultBytesValidator authenticator,
  ) {
    return (bytes) async {
      validateContainerForExtensions(bytes);
      await Future<void>.sync(() => authenticator(bytes));
    };
  }

  ToolboxPasswordVaultFileStoreException _invalidRecoveryReceipt() {
    return const ToolboxPasswordVaultFileStoreException(
      ToolboxPasswordVaultFileStoreError.invalidInput,
      'Password Vault v1 recovery receipt is invalid.',
    );
  }

  int _compareCatalogItems(
    PasswordVaultV1CatalogStorageItem left,
    PasswordVaultV1CatalogStorageItem right,
  ) {
    return left.entry.displayName.toLowerCase().compareTo(
      right.entry.displayName.toLowerCase(),
    );
  }
}
