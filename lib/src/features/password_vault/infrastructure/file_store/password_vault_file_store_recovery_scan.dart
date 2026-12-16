import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as path;

import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_recovery_commit.dart';
import 'password_vault_file_store_validation.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreRecoveryScan
    on PasswordVaultFileStoreRecoveryCommit {
  Future<ToolboxPasswordVaultRecoveryResult> recover({
    required File file,
    required ToolboxPasswordVaultBytesValidator validator,
  }) async {
    vaultValidateConfiguration();
    try {
      return await vaultRecoverWithBudget(
        file: file,
        validator: validator,
        recoveryBudget: PasswordVaultRecoveryScanBudget(maxRecoveryScanBytes),
      );
    } on PasswordVaultRecoveryScanBudgetExceeded {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.resourceLimit,
        'Vault recovery aggregate byte budget is exceeded.',
      );
    }
  }

  Future<ToolboxPasswordVaultRecoveryResult> vaultRecoverWithBudget({
    required File file,
    required ToolboxPasswordVaultBytesValidator validator,
    required PasswordVaultRecoveryScanBudget recoveryBudget,
  }) async {
    await file.parent.create(recursive: true);
    final lock = await vaultOpenLock(file);
    try {
      await vaultAcquireLock(lock);
      return await vaultRecoverUnlocked(
        file: file,
        validator: validator,
        recoveryBudget: recoveryBudget,
      );
    } finally {
      await vaultReleaseLock(lock);
    }
  }

  /// Inspects the exact app-managed ciphertext copies covered by an explicit
  /// vault deletion. The aggregate sidecar byte budget is intentionally not
  /// applied: inspection and deletion must remain available when abandoned
  /// recovery copies have already exhausted the write budget.

  Future<void> recoverDirectory({
    required Directory directory,
    required ToolboxPasswordVaultBytesValidator validator,
    String vaultExtension = '.vspvault',
  }) async {
    vaultValidateConfiguration();
    if (!await directory.exists()) {
      return;
    }
    final targets = <String>{};
    var directoryEntries = 0;
    await for (final entity in directory.list(followLinks: false)) {
      directoryEntries += 1;
      if (directoryEntries > maxRecoveryDirectoryEntries) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery directory entry count exceeds the safety limit.',
        );
      }
      if (entity is! File) {
        continue;
      }
      final name = path.basename(entity.path);
      if (name.endsWith(vaultExtension)) {
        targets.add(entity.path);
      } else {
        final targetPath = vaultTargetPathForSidecar(
          entity.path,
          vaultExtension: vaultExtension,
        );
        if (targetPath != null) {
          targets.add(targetPath);
        }
      }
      if (targets.length > maxRecoveryCandidates) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery target count exceeds the safety limit.',
        );
      }
    }
    // Each target gets its own scan budget. Sharing one directory-wide byte
    // budget across many full-size vaults (1-16 MiB each) incorrectly blocked
    // ordinary refresh/create once a few recovery copies existed.
    for (final target in targets) {
      try {
        await vaultRecoverWithBudget(
          file: File(target),
          validator: validator,
          recoveryBudget: PasswordVaultRecoveryScanBudget(maxRecoveryScanBytes),
        );
      } on PasswordVaultRecoveryScanBudgetExceeded {
        // Leave oversized/corrupt target clusters for explicit recovery UI.
      } on ToolboxPasswordVaultFileStoreException {
        // Keep ambiguous/corrupt candidates for explicit user recovery.
      }
    }
  }

  Future<List<ToolboxPasswordVaultRecoveryCandidate>>
  inspectRecoveryCandidates({
    required File file,
    ToolboxPasswordVaultBytesValidator? authenticator,
  }) async {
    vaultValidateConfiguration();
    if (!await file.parent.exists()) {
      return const <ToolboxPasswordVaultRecoveryCandidate>[];
    }
    final sidecars =
        <({File file, ToolboxPasswordVaultRecoveryCandidateKind kind})>[];
    var directoryEntries = 0;
    await for (final entity in file.parent.list(followLinks: false)) {
      directoryEntries += 1;
      if (directoryEntries > maxRecoveryDirectoryEntries) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery directory entry count exceeds the safety limit.',
        );
      }
      if (entity is! File) {
        continue;
      }
      final kind = vaultSidecarKind(file, entity);
      if (kind == null) {
        continue;
      }
      sidecars.add((file: entity, kind: kind));
      if (sidecars.length > maxRecoveryCandidates) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery candidate count exceeds the safety limit.',
        );
      }
    }
    sidecars.sort((left, right) => left.file.path.compareTo(right.file.path));
    return vaultInspectRecoverySidecars(
      sidecars: sidecars,
      authenticator: authenticator,
      recoveryBudget: PasswordVaultRecoveryScanBudget(maxRecoveryScanBytes),
    );
  }

  Future<List<ToolboxPasswordVaultRecoveryCandidate>>
  vaultInspectRecoverySidecars({
    required List<({File file, ToolboxPasswordVaultRecoveryCandidateKind kind})>
    sidecars,
    required ToolboxPasswordVaultBytesValidator? authenticator,
    required PasswordVaultRecoveryScanBudget recoveryBudget,
  }) async {
    if (authenticator != null &&
        sidecars.length > maxRecoveryAuthenticationAttempts) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.resourceLimit,
        'Vault recovery authentication attempt budget is exceeded.',
      );
    }
    final output = <ToolboxPasswordVaultRecoveryCandidate>[];
    for (final sidecar in sidecars) {
      Uint8List? bytes;
      try {
        if (authenticator == null) {
          final version = await vaultInspectVersionUnlocked(
            sidecar.file,
            recoveryBudget: recoveryBudget,
          );
          output.add(
            ToolboxPasswordVaultRecoveryCandidate(
              path: sidecar.file.path,
              kind: sidecar.kind,
              authentication:
                  ToolboxPasswordVaultCandidateAuthentication.notAttempted,
              version: version,
            ),
          );
        } else {
          bytes = await vaultReadBounded(
            sidecar.file,
            recoveryBudget: recoveryBudget,
          );
          final version = ToolboxPasswordVaultFileVersion.fromBytes(bytes);
          var authentication =
              ToolboxPasswordVaultCandidateAuthentication.notAttempted;
          try {
            await vaultValidateBytes(bytes, authenticator);
            authentication =
                ToolboxPasswordVaultCandidateAuthentication.authenticated;
          } on ToolboxPasswordVaultFileStoreException {
            authentication =
                ToolboxPasswordVaultCandidateAuthentication.rejected;
          }
          output.add(
            ToolboxPasswordVaultRecoveryCandidate(
              path: sidecar.file.path,
              kind: sidecar.kind,
              authentication: authentication,
              version: version,
            ),
          );
        }
      } on PasswordVaultRecoveryScanBudgetExceeded {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery aggregate byte budget is exceeded.',
        );
      } on ToolboxPasswordVaultFileStoreException catch (error) {
        output.add(
          ToolboxPasswordVaultRecoveryCandidate(
            path: sidecar.file.path,
            kind: sidecar.kind,
            authentication:
                error.code == ToolboxPasswordVaultFileStoreError.resourceLimit
                ? ToolboxPasswordVaultCandidateAuthentication.resourceRejected
                : ToolboxPasswordVaultCandidateAuthentication.rejected,
            version: null,
          ),
        );
      } finally {
        vaultWipe(bytes);
      }
    }
    return List<ToolboxPasswordVaultRecoveryCandidate>.unmodifiable(output);
  }

  Future<List<ToolboxPasswordVaultRecoveryGroup>> inspectRecoveryDirectory({
    required Directory directory,
    String vaultExtension = '.vspvault',
  }) async {
    final inventory = await _vaultInspectRecoveryDirectory(
      directory: directory,
      vaultExtension: vaultExtension,
      degradeDirectoryLimits: false,
    );
    return inventory.groups;
  }

  Future<ToolboxPasswordVaultRecoveryInventory>
  inspectRecoveryDirectoryInventory({
    required Directory directory,
    String vaultExtension = '.vspvault',
  }) {
    return _vaultInspectRecoveryDirectory(
      directory: directory,
      vaultExtension: vaultExtension,
      degradeDirectoryLimits: true,
    );
  }

  /// Lists targets owning canonical app-managed sidecars without reading any
  /// candidate ciphertext. This is suitable for catalog reconciliation.
  Future<ToolboxPasswordVaultRecoveryPresenceInventory>
  inspectRecoveryDirectoryPresence({
    required Directory directory,
    String vaultExtension = '.vspvault',
  }) async {
    vaultValidateConfiguration();
    try {
      final directoryType = await FileSystemEntity.type(
        directory.path,
        followLinks: false,
      );
      if (directoryType == FileSystemEntityType.notFound) {
        return ToolboxPasswordVaultRecoveryPresenceInventory(
          targetPaths: const <String>{},
          issues: const <ToolboxPasswordVaultRecoveryInventoryIssue>{},
          discoveredCandidateCount: 0,
        );
      }
      if (directoryType != FileSystemEntityType.directory) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.unavailable,
          'Vault recovery presence directory is unavailable.',
        );
      }
      final scan = await _vaultCollectRecoveryDirectory(
        directory: directory,
        vaultExtension: vaultExtension,
        degradeDirectoryLimits: true,
      );
      return ToolboxPasswordVaultRecoveryPresenceInventory(
        targetPaths: scan.sidecarsByTarget.keys.toSet(),
        issues: scan.issues,
        discoveredCandidateCount: scan.discoveredCandidateCount,
      );
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on FileSystemException {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.unavailable,
        'Vault recovery presence inventory is unavailable.',
      );
    }
  }

  Future<ToolboxPasswordVaultRecoveryInventory> _vaultInspectRecoveryDirectory({
    required Directory directory,
    required String vaultExtension,
    required bool degradeDirectoryLimits,
  }) async {
    vaultValidateConfiguration();
    if (!await directory.exists()) {
      return ToolboxPasswordVaultRecoveryInventory(
        groups: const <ToolboxPasswordVaultRecoveryGroup>[],
        issues: const <ToolboxPasswordVaultRecoveryInventoryIssue>{},
        discoveredCandidateCount: 0,
        skippedTargetCount: 0,
        scanByteLimit: maxRecoveryScanBytes,
      );
    }
    final scan = await _vaultCollectRecoveryDirectory(
      directory: directory,
      vaultExtension: vaultExtension,
      degradeDirectoryLimits: degradeDirectoryLimits,
    );
    return _vaultInspectCollectedRecoveryTargets(scan);
  }

  Future<_PasswordVaultRecoveryDirectoryScan> _vaultCollectRecoveryDirectory({
    required Directory directory,
    required String vaultExtension,
    required bool degradeDirectoryLimits,
  }) async {
    final issues = <ToolboxPasswordVaultRecoveryInventoryIssue>{};
    final sidecarsByTarget = <String, List<_PasswordVaultRecoverySidecar>>{};
    var directoryEntries = 0;
    var candidateCount = 0;
    await for (final entity in directory.list(followLinks: false)) {
      directoryEntries += 1;
      if (directoryEntries > maxRecoveryDirectoryEntries) {
        if (degradeDirectoryLimits) {
          issues.add(
            ToolboxPasswordVaultRecoveryInventoryIssue.directoryEntryLimit,
          );
          break;
        }
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery directory entry count exceeds the safety limit.',
        );
      }
      if (entity is! File) {
        continue;
      }
      final targetPath = vaultTargetPathForSidecar(
        entity.path,
        vaultExtension: vaultExtension,
      );
      if (targetPath == null) {
        continue;
      }
      final kind = vaultSidecarKind(File(targetPath), entity);
      if (kind == null) {
        continue;
      }
      candidateCount += 1;
      if (candidateCount > maxRecoveryCandidates) {
        if (degradeDirectoryLimits) {
          issues.add(
            ToolboxPasswordVaultRecoveryInventoryIssue.candidateCountLimit,
          );
          break;
        }
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.resourceLimit,
          'Vault recovery candidate count exceeds the safety limit.',
        );
      }
      sidecarsByTarget
          .putIfAbsent(targetPath, () => <_PasswordVaultRecoverySidecar>[])
          .add((file: entity, kind: kind));
    }
    return _PasswordVaultRecoveryDirectoryScan(
      sidecarsByTarget: sidecarsByTarget,
      issues: issues,
      discoveredCandidateCount: candidateCount,
    );
  }

  Future<ToolboxPasswordVaultRecoveryInventory>
  _vaultInspectCollectedRecoveryTargets(
    _PasswordVaultRecoveryDirectoryScan scan,
  ) async {
    final targets = scan.sidecarsByTarget.keys.toList()..sort();
    final groups = <ToolboxPasswordVaultRecoveryGroup>[];
    var skippedTargetCount = 0;
    for (final target in targets) {
      final sidecars = scan.sidecarsByTarget[target]!;
      sidecars.sort((left, right) => left.file.path.compareTo(right.file.path));
      try {
        final candidates = await vaultInspectRecoverySidecars(
          sidecars: sidecars,
          authenticator: null,
          // Per-target budget: directory listing must not fail because the
          // sum of unrelated vault recovery copies exceeds one shared limit.
          recoveryBudget: PasswordVaultRecoveryScanBudget(maxRecoveryScanBytes),
        );
        if (candidates.isNotEmpty) {
          groups.add(
            ToolboxPasswordVaultRecoveryGroup(
              targetPath: target,
              candidates: candidates,
            ),
          );
        }
      } on PasswordVaultRecoveryScanBudgetExceeded {
        scan.issues.add(
          ToolboxPasswordVaultRecoveryInventoryIssue.scanByteLimit,
        );
        skippedTargetCount += 1;
      } on ToolboxPasswordVaultFileStoreException catch (error) {
        if (error.code == ToolboxPasswordVaultFileStoreError.resourceLimit) {
          scan.issues.add(
            ToolboxPasswordVaultRecoveryInventoryIssue.scanByteLimit,
          );
          skippedTargetCount += 1;
          continue;
        }
        rethrow;
      }
    }
    return ToolboxPasswordVaultRecoveryInventory(
      groups: List<ToolboxPasswordVaultRecoveryGroup>.unmodifiable(groups),
      issues: Set<ToolboxPasswordVaultRecoveryInventoryIssue>.unmodifiable(
        scan.issues,
      ),
      discoveredCandidateCount: scan.discoveredCandidateCount,
      skippedTargetCount: skippedTargetCount,
      scanByteLimit: maxRecoveryScanBytes,
    );
  }
}

typedef _PasswordVaultRecoverySidecar = ({
  File file,
  ToolboxPasswordVaultRecoveryCandidateKind kind,
});

final class _PasswordVaultRecoveryDirectoryScan {
  const _PasswordVaultRecoveryDirectoryScan({
    required this.sidecarsByTarget,
    required this.issues,
    required this.discoveredCandidateCount,
  });

  final Map<String, List<_PasswordVaultRecoverySidecar>> sidecarsByTarget;
  final Set<ToolboxPasswordVaultRecoveryInventoryIssue> issues;
  final int discoveredCandidateCount;
}
