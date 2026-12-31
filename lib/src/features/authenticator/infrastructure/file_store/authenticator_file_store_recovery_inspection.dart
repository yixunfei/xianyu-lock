import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_internal.dart';
import 'authenticator_file_store_purge_support.dart';

@internal
mixin AuthenticatorFileStoreRecoveryInspection
    on AuthenticatorFileStorePurgeSupport {
  Future<List<ToolboxAuthenticatorRepositoryRecoveryCandidate>>
  inspectRecoveryCandidates({
    required File file,
    ToolboxAuthenticatorRepositoryFileAuthenticator? authenticator,
  }) async {
    authFileValidateConfiguration();
    if (!await file.parent.exists()) {
      return const <ToolboxAuthenticatorRepositoryRecoveryCandidate>[];
    }
    return authFileWithLock(file, () async {
      final sidecars =
          <
            ({
              File file,
              ToolboxAuthenticatorRepositoryRecoveryCandidateKind kind,
            })
          >[];
      for (final sidecar in await authFileSidecarFiles(file)) {
        final kind = authFileSidecarKind(file, sidecar);
        if (kind == null) {
          throw const ToolboxAuthenticatorRepositoryFileStoreException(
            ToolboxAuthenticatorRepositoryFileStoreError.conflict,
            'Authenticator recovery sidecar changed during inspection.',
          );
        }
        sidecars.add((file: sidecar, kind: kind));
      }
      sidecars.sort((left, right) => left.file.path.compareTo(right.file.path));
      if (authenticator != null &&
          sidecars.length > maxRecoveryAuthenticationAttempts) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery authentication attempt budget is exceeded.',
        );
      }
      return authFileInspectRecoverySidecars(sidecars, authenticator);
    });
  }

  Future<List<ToolboxAuthenticatorRepositoryRecoveryCandidate>>
  authFileInspectRecoverySidecars(
    List<
      ({File file, ToolboxAuthenticatorRepositoryRecoveryCandidateKind kind})
    >
    sidecars,
    ToolboxAuthenticatorRepositoryFileAuthenticator? authenticator,
  ) async {
    final budget = AuthenticatorRecoveryScanBudget(maxRecoveryScanBytes);
    final output = <ToolboxAuthenticatorRepositoryRecoveryCandidate>[];
    for (final sidecar in sidecars) {
      try {
        output.add(
          await authFileInspectRecoverySidecar(sidecar, authenticator, budget),
        );
      } on AuthenticatorRecoveryScanBudgetExceeded {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery aggregate byte budget is exceeded.',
        );
      }
    }
    return List<ToolboxAuthenticatorRepositoryRecoveryCandidate>.unmodifiable(
      output,
    );
  }

  Future<ToolboxAuthenticatorRepositoryRecoveryCandidate>
  authFileInspectRecoverySidecar(
    ({File file, ToolboxAuthenticatorRepositoryRecoveryCandidateKind kind})
    sidecar,
    ToolboxAuthenticatorRepositoryFileAuthenticator? authenticator,
    AuthenticatorRecoveryScanBudget budget,
  ) async {
    try {
      if (authenticator == null) {
        return ToolboxAuthenticatorRepositoryRecoveryCandidate(
          path: sidecar.file.path,
          kind: sidecar.kind,
          authentication: ToolboxAuthenticatorRepositoryCandidateAuthentication
              .notAttempted,
          version: await authFileReadVersion(
            sidecar.file,
            recoveryBudget: budget,
          ),
        );
      }
      final snapshot = await authFileReadSnapshot(
        sidecar.file,
        recoveryBudget: budget,
      );
      try {
        var status =
            ToolboxAuthenticatorRepositoryCandidateAuthentication.notAttempted;
        try {
          await authFileAuthenticate(
            snapshot.bytes,
            authenticator,
            phase: 'recovery candidate',
          );
          status = ToolboxAuthenticatorRepositoryCandidateAuthentication
              .authenticated;
        } on ToolboxAuthenticatorRepositoryFileStoreException {
          status =
              ToolboxAuthenticatorRepositoryCandidateAuthentication.rejected;
        }
        return ToolboxAuthenticatorRepositoryRecoveryCandidate(
          path: sidecar.file.path,
          kind: sidecar.kind,
          authentication: status,
          version: snapshot.version,
        );
      } finally {
        snapshot.wipe();
      }
    } on AuthenticatorRecoveryScanBudgetExceeded {
      rethrow;
    } on ToolboxAuthenticatorRepositoryFileStoreException catch (error) {
      return ToolboxAuthenticatorRepositoryRecoveryCandidate(
        path: sidecar.file.path,
        kind: sidecar.kind,
        authentication:
            error.code ==
                ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit
            ? ToolboxAuthenticatorRepositoryCandidateAuthentication
                  .resourceRejected
            : ToolboxAuthenticatorRepositoryCandidateAuthentication.rejected,
        version: null,
      );
    }
  }

  Future<ToolboxAuthenticatorRepositoryDirectorySyncStatus>
  deleteAuthenticatedRecoveryCandidate({
    required File target,
    required File candidate,
    required ToolboxAuthenticatorRepositoryFileVersion expectedCandidate,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
    required bool userAuthorized,
  }) async {
    authFileValidateConfiguration();
    if (!userAuthorized ||
        !path.equals(target.parent.path, candidate.parent.path) ||
        authFileSidecarKind(target, candidate) == null) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator recovery deletion is not explicitly authorized.',
      );
    }
    final directoryLock = await authFileOpenDirectoryLock(target.parent);
    RandomAccessFile? lock;
    try {
      await authFileAcquireLock(directoryLock);
      lock = await authFileOpenLock(target);
      await authFileAcquireLock(lock);
      final firstRead = await authFileReadSnapshot(candidate);
      try {
        if (!firstRead.version.matches(expectedCandidate)) {
          throw const ToolboxAuthenticatorRepositoryFileStoreException(
            ToolboxAuthenticatorRepositoryFileStoreError.conflict,
            'Authenticator recovery candidate changed before deletion.',
          );
        }
        await authFileAuthenticate(
          firstRead.bytes,
          authenticator,
          phase: 'recovery deletion',
        );
      } finally {
        firstRead.wipe();
      }
      if (!(await authFileReadVersion(candidate)).matches(expectedCandidate)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery candidate changed during deletion.',
        );
      }
      await candidate.delete();
      return ToolboxAuthenticatorRepositoryDirectorySyncStatus
          .unavailableInDartIo;
    } finally {
      if (lock != null) {
        await authFileReleaseLock(lock);
      }
      await authFileReleaseLock(directoryLock);
    }
  }

  Future<ToolboxAuthenticatorRepositoryAuthenticatedFile> readAuthenticated({
    required File file,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
  }) async {
    authFileValidateConfiguration();
    final lock = await authFileOpenLock(file);
    ToolboxAuthenticatorRepositoryAuthenticatedFile? snapshot;
    try {
      await authFileAcquireLock(lock);
      snapshot = await authFileReadSnapshot(file);
      await authFileAuthenticate(snapshot.bytes, authenticator, phase: 'read');
      final result = snapshot;
      snapshot = null;
      return result;
    } finally {
      snapshot?.wipe();
      await authFileReleaseLock(lock);
    }
  }

  Future<ToolboxAuthenticatorRepositoryFileVersion?> inspectTargetVersion({
    required File file,
  }) async {
    authFileValidateConfiguration();
    if (!await file.exists()) {
      return null;
    }
    final lock = await authFileOpenLock(file);
    try {
      await authFileAcquireLock(lock);
      return await authFileReadVersion(file);
    } finally {
      await authFileReleaseLock(lock);
    }
  }

  Future<ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope>
  inspectRecoverySidecarPurgeScope({
    required File file,
    bool historyOnly = false,
  }) async {
    authFileValidateConfiguration();
    if (!await file.parent.exists()) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator recovery directory does not exist.',
      );
    }
    final directoryLock = await authFileOpenDirectoryLock(file.parent);
    RandomAccessFile? targetLock;
    try {
      await authFileAcquireLock(directoryLock);
      targetLock = await authFileOpenLock(file);
      await authFileAcquireLock(targetLock);
      final targetVersion = await authFileReadVersion(file);
      final sidecars = await authFileInspectCanonicalSidecarsForPurge(
        file,
        historyTarget: historyOnly ? targetVersion : null,
      );
      return authFileBuildPurgeScope(
        target: file,
        targetVersion: targetVersion,
        sidecars: sidecars,
      );
    } finally {
      if (targetLock != null) {
        await authFileReleaseLock(targetLock);
      }
      await authFileReleaseLock(directoryLock);
    }
  }
}
