import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import '../../../../services/crypto_native/crypto_native.dart';
import '../access/veracrypt_container_access.dart';
import '../fat32/veracrypt_fat32_entries.dart';
import '../fat32/veracrypt_fat32_errors.dart';
import '../fat32/veracrypt_fat32_types.dart';
import '../fat32/veracrypt_fat32_volume.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_policy.dart';
import 'veracrypt_secure_cleanup.dart';
import 'veracrypt_workspace_models.dart';
import 'veracrypt_workspace_platform.dart';
import 'veracrypt_workspace_store.dart';
import 'veracrypt_workspace_staging.dart';

final class ToolboxVeraCryptWorkspaceUnlockRequest {
  const ToolboxVeraCryptWorkspaceUnlockRequest({
    required this.file,
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.volumeTarget,
    required this.cancellationToken,
  });

  final File file;
  final CryptoNativeCredentialHandle? credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final ToolboxVeraCryptCancellationToken? cancellationToken;
}

final class ToolboxVeraCryptWorkspaceLeaseUnlockRequest {
  const ToolboxVeraCryptWorkspaceLeaseUnlockRequest({
    required this.lease,
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.volumeTarget,
    required this.cancellationToken,
  });

  final VeraCryptContainerAccessLease lease;
  final CryptoNativeCredentialHandle? credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final ToolboxVeraCryptCancellationToken? cancellationToken;
}

typedef ToolboxVeraCryptWorkspaceSessionOpener =
    Future<ToolboxVeraCryptSessionOpenResult> Function(
      ToolboxVeraCryptWorkspaceUnlockRequest request,
    );

typedef ToolboxVeraCryptWorkspaceLeaseOpener =
    Future<VeraCryptContainerAccessLease> Function(String absolutePath);

typedef ToolboxVeraCryptWorkspaceLeaseSessionOpener =
    Future<ToolboxVeraCryptSessionOpenResult> Function(
      ToolboxVeraCryptWorkspaceLeaseUnlockRequest request,
    );

/// Coordinates app-private external editing and digest-bound container commit.
///
/// The manager never persists unlock material. A staged plaintext snapshot is
/// copied into a second app-private pending file immediately before commit so
/// an editor can continue writing the provider-visible file without changing
/// the byte stream being encrypted into the container.
final class ToolboxVeraCryptWorkspaceManager {
  ToolboxVeraCryptWorkspaceManager({
    required this.sessionOpener,
    this.leaseOpener,
    this.leaseSessionOpener,
    ToolboxVeraCryptWorkspaceStore? store,
    ToolboxVeraCryptWorkspacePlatform? platform,
    DateTime Function()? clock,
  }) : _platform = platform ?? ToolboxVeraCryptWorkspacePlatform(),
       _clock = clock ?? DateTime.now,
       _store =
           store ??
           ToolboxVeraCryptWorkspaceStore(
             platform: platform ?? ToolboxVeraCryptWorkspacePlatform(),
           );

  static const Duration defaultTimeToLive = veracryptWorkspaceDefaultTimeToLive;
  static const Duration maximumTimeToLive = veracryptWorkspaceMaximumTimeToLive;
  static const int ioChunkBytes = 256 * 1024;

  final ToolboxVeraCryptWorkspaceSessionOpener sessionOpener;
  final ToolboxVeraCryptWorkspaceLeaseOpener? leaseOpener;
  final ToolboxVeraCryptWorkspaceLeaseSessionOpener? leaseSessionOpener;
  final ToolboxVeraCryptWorkspaceStore _store;
  final ToolboxVeraCryptWorkspacePlatform _platform;
  final DateTime Function() _clock;
  final Map<String, Future<void>> _workspaceMutationTails =
      <String, Future<void>>{};
  final Map<String, Future<void>> _containerMutationTails =
      <String, Future<void>>{};
  final Map<String, int> _containerMutationGenerations = <String, int>{};
  final Map<String, _WorkspaceContainerBaseline> _workspaceContainerBaselines =
      <String, _WorkspaceContainerBaseline>{};

  ToolboxVeraCryptWorkspaceStore get store => _store;

  Future<int> cleanupOrphanedCache() async {
    var removed = 0;
    for (final manifest in await _store.list()) {
      if (manifest.hasPendingCommit) continue;
      try {
        if (await abandonIfSafe(manifest.workspaceId)) removed++;
      } on Object {
        // Retry files still held by an editor during the periodic sweep.
      }
    }
    return removed;
  }

  Future<void> cleanupExpiredWorkspaces() async {
    for (final manifest in await _store.list()) {
      if (!manifest.hasPendingCommit &&
          manifest.expiresMicrosUtc <=
              _clock().toUtc().microsecondsSinceEpoch) {
        // Recheck under the same lock as commit: an expired snapshot must
        // never delete a journal created while this cleanup was queued.
        await _serializeWorkspaceMutation(manifest.workspaceId, () async {
          final current = await _store.read(manifest.workspaceId);
          if (current == null ||
              current.hasPendingCommit ||
              !_isExpired(current)) {
            return;
          }
          await _platform.revokeWorkspace(current.workspaceId);
          await _store.deleteWorkspace(current.workspaceId);
          _workspaceContainerBaselines.remove(current.workspaceId);
        });
      }
    }
    // Report unreadable directories after processing the healthy siblings.
    await _store.list(requireComplete: true);
  }

  Future<List<ToolboxVeraCryptWorkspaceManifest>>
  pendingCommitJournals() async {
    return List<ToolboxVeraCryptWorkspaceManifest>.unmodifiable(
      (await _store.list(requireComplete: true))
          .where((manifest) => manifest.hasPendingCommit),
    );
  }

  /// Finds the single durable reconciliation journal belonging to [file].
  ///
  /// The external path itself is never persisted. Recovery is activated only
  /// after the user selects a container whose size and header-window digest
  /// match a pending journal. Ambiguous matches fail closed.
  Future<ToolboxVeraCryptWorkspaceManifest?> findPendingCommitForContainer(
    File file,
  ) async {
    final matches = <ToolboxVeraCryptWorkspaceManifest>[];
    for (final manifest in await pendingCommitJournals()) {
      final identity = await _captureContainerIdentity(
        file,
        manifest.headerWindowKind,
      );
      if (_containerMatches(manifest, identity)) {
        matches.add(manifest);
      }
    }
    if (matches.length > 1) {
      throw const FileSystemException(
        'VeraCrypt pending commit journal is ambiguous.',
      );
    }
    return matches.isEmpty ? null : matches.single;
  }

  Future<ToolboxVeraCryptWorkspace> stageFile({
    required File containerFile,
    required ToolboxVeraCryptUnlockedSession session,
    required ToolboxVeraCryptFat32Entry entry,
    required List<String> pathSegments,
    String? mimeType,
    bool publishToPlatformProvider = true,
    Duration timeToLive = defaultTimeToLive,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) =>
      ToolboxVeraCryptWorkspaceStagingCoordinator(
        store: _store,
        platform: _platform,
        clock: _clock,
      ).stageFile(
        containerFile: containerFile,
        session: session,
        entry: entry,
        pathSegments: pathSegments,
        mimeType: mimeType,
        publishToPlatformProvider: publishToPlatformProvider,
        timeToLive: timeToLive,
        cancellationToken: cancellationToken,
        rememberWorkspaceContainer: _rememberWorkspaceContainer,
      );

  Future<ToolboxVeraCryptWorkspaceManifest> _publishStagedWorkspace(
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) => ToolboxVeraCryptWorkspaceStagingCoordinator(
    store: _store,
    platform: _platform,
    clock: _clock,
  ).publishStagedWorkspace(manifest);

  Future<ToolboxVeraCryptWorkspaceChangeResult> detectChanges(
    String workspaceId,
  ) => _serializeWorkspaceMutation(
    workspaceId,
    () => _detectChangesUnlocked(workspaceId),
  );

  Future<ToolboxVeraCryptWorkspaceChangeResult> _detectChangesUnlocked(
    String workspaceId,
  ) async {
    var manifest = await _requireManifest(workspaceId);
    if (_isExpired(manifest)) {
      manifest = await _store.save(
        manifest.copyWith(
          updatedMicrosUtc: _nowMicros(),
          status: manifest.hasPendingCommit
              ? manifest.status
              : ToolboxVeraCryptWorkspaceStatus.expired,
        ),
      );
      return ToolboxVeraCryptWorkspaceChangeResult(
        status: ToolboxVeraCryptWorkspaceChangeStatus.expired,
        manifest: manifest,
        currentSize: 0,
        currentSha256: '',
      );
    }
    final stage = await _store.stageFile(manifest);
    if (await FileSystemEntity.type(stage.path, followLinks: false) !=
        FileSystemEntityType.file) {
      return ToolboxVeraCryptWorkspaceChangeResult(
        status: ToolboxVeraCryptWorkspaceChangeStatus.missingStage,
        manifest: manifest,
        currentSize: 0,
        currentSha256: '',
      );
    }
    final snapshot = await _waitForStableHash(stage);
    final dirty =
        snapshot.size != manifest.baselineSize ||
        snapshot.sha256 != manifest.baselineSha256 ||
        await _store.hasDirtyMarker(workspaceId);
    final desiredStatus = dirty
        ? ToolboxVeraCryptWorkspaceStatus.dirty
        : ToolboxVeraCryptWorkspaceStatus.ready;
    if (!manifest.hasPendingCommit && manifest.status != desiredStatus) {
      manifest = await _store.save(
        manifest.copyWith(
          updatedMicrosUtc: _nowMicros(),
          status: desiredStatus,
        ),
      );
    }
    return ToolboxVeraCryptWorkspaceChangeResult(
      status: dirty
          ? ToolboxVeraCryptWorkspaceChangeStatus.dirty
          : ToolboxVeraCryptWorkspaceChangeStatus.unchanged,
      manifest: manifest,
      currentSize: snapshot.size,
      currentSha256: snapshot.sha256,
    );
  }

  Future<bool> openExternalEditor(String workspaceId) async {
    final manifest = await _requireManifest(workspaceId);
    if (!manifest.providerEnabled || _isExpired(manifest)) {
      return false;
    }
    return _platform.openExternalEditor(workspaceId: workspaceId);
  }

  Future<bool> revealWorkspaceLocation(String workspaceId) async {
    final manifest = await _requireManifest(workspaceId);
    if (_isExpired(manifest)) {
      return false;
    }
    final stage = await _store.stageFile(manifest);
    if (await FileSystemEntity.type(stage.path, followLinks: false) !=
        FileSystemEntityType.file) {
      return false;
    }
    return _platform.revealWorkspaceLocation(
      workspaceId: workspaceId,
      stageFile: stage,
    );
  }

  Future<ToolboxVeraCryptWorkspaceCommitResult> commit({
    required String workspaceId,
    required File containerFile,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final manifest = await _requireManifest(workspaceId);
    final openLease = leaseOpener;
    final openLeaseSession = leaseSessionOpener;
    if (openLease == null || openLeaseSession == null) {
      return _openFailure(manifest, ToolboxVeraCryptSessionStatus.unlockFailed);
    }
    return _serializeWorkspaceMutation(
      workspaceId,
      () => _serializeContainerMutation(containerFile, () async {
        VeraCryptContainerAccessLease? lease;
        try {
          lease = await openLease(containerFile.absolute.path);
          await lease.verifyIdentity();
          return await _commitUnlocked(
            workspaceId: workspaceId,
            containerFile: containerFile,
            credential: credential,
            pim: pim,
            keyFile: keyFile,
            cancellationToken: cancellationToken,
            lease: lease,
            leaseSessionOpener: openLeaseSession,
          );
        } finally {
          await lease?.close();
        }
      }),
    );
  }

  /// Exercises path-backed workspace writes in tests only.
  ///
  /// Production callers must use [commit], which fails closed until a native
  /// stable-handle access lease replaces path-derived write authority.
  @visibleForTesting
  Future<ToolboxVeraCryptWorkspaceCommitResult> commitForTesting({
    required String workspaceId,
    required File containerFile,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) {
    veracryptRejectTestOnlyApiInRelease('workspaceCommitForTesting');
    return _serializeWorkspaceMutation(
      workspaceId,
      () => _serializeContainerMutation(
        containerFile,
        () => _commitUnlocked(
          workspaceId: workspaceId,
          containerFile: containerFile,
          credential: credential,
          pim: pim,
          keyFile: keyFile,
          cancellationToken: cancellationToken,
        ),
      ),
    );
  }

  Future<void> abandon(String workspaceId) async {
    final removed = await abandonIfSafe(workspaceId);
    if (!removed) {
      throw const FileSystemException(
        'VeraCrypt pending commit must be reconciled before cleanup.',
      );
    }
  }

  /// Null means the stage was removed. Otherwise the caller must keep the
  /// returned workspace bound so the user can retry with the newer edits.
  Future<ToolboxVeraCryptWorkspaceManifest?> cleanupAfterCommit(
    ToolboxVeraCryptWorkspaceCommitResult result,
  ) async {
    final expected = result.manifest;
    if (!result.canAttemptCleanup) return expected;
    final id = expected.workspaceId;
    return _serializeWorkspaceMutation(id, () async {
      final retained = await _store.deleteCommittedWorkspace(
        expected,
        nowMicros: _nowMicros,
        revoke: () => _platform.revokeWorkspace(id),
        verifyStage: (file) async {
          try {
            final stage = await _hashStableFile(file);
            return stage.size == expected.baselineSize &&
                stage.sha256 == expected.baselineSha256;
          } on _WorkspaceConflict {
            return false;
          } on FileSystemException {
            return false;
          }
        },
      );
      if (retained == null) _workspaceContainerBaselines.remove(id);
      return retained;
    });
  }

  /// Deletes a workspace only when it is not a durable commit journal.
  Future<bool> abandonIfSafe(String workspaceId) {
    return _serializeWorkspaceMutation(workspaceId, () async {
      final manifest = await _store.read(workspaceId);
      if (manifest?.hasPendingCommit ?? false) {
        return false;
      }
      await _platform.revokeWorkspace(workspaceId);
      await _store.deleteWorkspace(workspaceId);
      _workspaceContainerBaselines.remove(workspaceId);
      return true;
    });
  }

  /// Revokes provider access and destroys every owned plaintext artifact.
  ///
  /// Unlike [abandonIfSafe], this deliberately removes a pending commit
  /// journal. It is reserved for an explicit security lock boundary where the
  /// user has accepted that all uncommitted external edits will be discarded.
  Future<void> discardForSecurityLock(String workspaceId) {
    return _serializeWorkspaceMutation(workspaceId, () async {
      await _platform.revokeWorkspace(workspaceId);
      await _store.deleteWorkspace(workspaceId);
      _workspaceContainerBaselines.remove(workspaceId);
    });
  }

  Future<ToolboxVeraCryptWorkspaceManifest> extendLifetime(
    String workspaceId, {
    Duration timeToLive = defaultTimeToLive,
  }) {
    _validateTimeToLive(timeToLive);
    return _serializeWorkspaceMutation(workspaceId, () async {
      final manifest = await _requireManifest(workspaceId);
      if (manifest.hasPendingCommit && _isExpired(manifest)) return manifest;
      final now = _clock().toUtc();
      final updated = await _store.save(
        manifest.copyWith(
          updatedMicrosUtc: now.microsecondsSinceEpoch,
          expiresMicrosUtc: now.add(timeToLive).microsecondsSinceEpoch,
          status: manifest.status == ToolboxVeraCryptWorkspaceStatus.expired
              ? ToolboxVeraCryptWorkspaceStatus.dirty
              : manifest.status,
        ),
      );
      return _publishStagedWorkspace(updated);
    });
  }

  ToolboxVeraCryptWorkspaceCommitResult _indeterminate(
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) {
    return _commitResult(
      ToolboxVeraCryptWorkspaceCommitStatus.indeterminate,
      manifest,
    );
  }

  ToolboxVeraCryptWorkspaceCommitResult _commitResult(
    ToolboxVeraCryptWorkspaceCommitStatus status,
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) {
    return ToolboxVeraCryptWorkspaceCommitResult(
      status: status,
      manifest: manifest,
    );
  }

  Future<ToolboxVeraCryptWorkspaceCommitResult> _persistConflict(
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) async {
    final persisted = await _store.save(
      manifest.copyWith(
        updatedMicrosUtc: _nowMicros(),
        status: ToolboxVeraCryptWorkspaceStatus.conflict,
      ),
    );
    return _commitResult(
      ToolboxVeraCryptWorkspaceCommitStatus.conflict,
      persisted,
    );
  }

  Future<ToolboxVeraCryptWorkspaceManifest> _requireManifest(
    String workspaceId,
  ) async {
    await _store.rootDirectory();
    final manifest = await _store.read(workspaceId);
    if (manifest == null) {
      throw const FileSystemException('VeraCrypt workspace was not found.');
    }
    return manifest;
  }

  void _validateTimeToLive(Duration value) {
    validateVeraCryptWorkspaceTimeToLive(value);
  }

  bool _isExpired(ToolboxVeraCryptWorkspaceManifest manifest) {
    return _clock().toUtc().microsecondsSinceEpoch >= manifest.expiresMicrosUtc;
  }

  int _nowMicros() => _clock().toUtc().microsecondsSinceEpoch;

  bool _sameFileStat(FileStat left, FileStat right) {
    return left.type == FileSystemEntityType.file &&
        right.type == FileSystemEntityType.file &&
        left.size == right.size &&
        left.modified.toUtc() == right.modified.toUtc();
  }

  static Future<void> _deleteRegularFile(File file) async {
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.file) {
        await VeraCryptSecureCleanup.overwriteAndDelete(file);
      } else if (type == FileSystemEntityType.link) {
        await Link(file.path).delete();
      }
    } on Object {
      // Flash/CoW secure erasure cannot be guaranteed; deletion is best effort.
    }
  }
}

extension _WorkspaceConcurrencyMethods on ToolboxVeraCryptWorkspaceManager {
  Future<T> _serializeWorkspaceMutation<T>(
    String workspaceId,
    Future<T> Function() operation,
  ) {
    return _serializeMutation(
      tails: _workspaceMutationTails,
      key: workspaceId,
      operation: operation,
    );
  }

  Future<T> _serializeContainerMutation<T>(
    File containerFile,
    Future<T> Function() operation,
  ) {
    return _serializeMutation(
      tails: _containerMutationTails,
      key: _containerMutationKey(containerFile),
      operation: operation,
    );
  }

  Future<T> _serializeMutation<T>({
    required Map<String, Future<void>> tails,
    required String key,
    required Future<T> Function() operation,
  }) {
    final previous = tails[key] ?? Future<void>.value();
    final completer = Completer<T>();
    final current = previous.catchError((Object _) {}).then<void>((_) async {
      try {
        completer.complete(await operation());
      } on Object catch (error, stackTrace) {
        completer.completeError(error, stackTrace);
      }
    });
    tails[key] = current;
    current.whenComplete(() {
      if (identical(tails[key], current)) {
        tails.remove(key);
      }
    });
    return completer.future;
  }

  void _rememberWorkspaceContainer(String workspaceId, File containerFile) {
    final key = _containerMutationKey(containerFile);
    _workspaceContainerBaselines[workspaceId] = _WorkspaceContainerBaseline(
      containerKey: key,
      generation: _containerMutationGenerations[key] ?? 0,
    );
  }

  bool _workspaceContainerGenerationMatches(
    String workspaceId,
    File containerFile,
  ) {
    final baseline = _workspaceContainerBaselines[workspaceId];
    if (baseline == null) {
      return true;
    }
    final key = _containerMutationKey(containerFile);
    return baseline.containerKey == key &&
        baseline.generation == (_containerMutationGenerations[key] ?? 0);
  }

  void _recordContainerMutation(String workspaceId, File containerFile) {
    final key = _containerMutationKey(containerFile);
    final generation = (_containerMutationGenerations[key] ?? 0) + 1;
    _containerMutationGenerations[key] = generation;
    _workspaceContainerBaselines[workspaceId] = _WorkspaceContainerBaseline(
      containerKey: key,
      generation: generation,
    );
  }

  String _containerMutationKey(File containerFile) {
    final normalized = path.normalize(containerFile.absolute.path);
    return Platform.isWindows ? normalized.toLowerCase() : normalized;
  }
}

extension _WorkspacePolicyMethods on ToolboxVeraCryptWorkspaceManager {
  int? _headerOffset(ToolboxVeraCryptHeaderWindowKind kind, int containerSize) {
    return switch (kind) {
      ToolboxVeraCryptHeaderWindowKind.primary => 0,
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate =>
        veracryptHeaderAreaSize,
      ToolboxVeraCryptHeaderWindowKind.backup =>
        containerSize >= veracryptBackupHeaderAreaSize
            ? containerSize - veracryptBackupHeaderAreaSize
            : null,
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate =>
        containerSize >= veracryptHeaderAreaSize
            ? containerSize - veracryptHeaderAreaSize
            : null,
    };
  }

  bool _containerMatches(
    ToolboxVeraCryptWorkspaceManifest manifest,
    _ContainerIdentity identity, {
    bool requireModifiedTime = true,
  }) {
    if (identity.size != manifest.containerSize ||
        identity.headerFingerprint != manifest.containerHeaderFingerprint) {
      return false;
    }
    return !requireModifiedTime ||
        manifest.hasPendingCommit ||
        identity.modifiedMicrosUtc == manifest.containerModifiedMicrosUtc;
  }

  ToolboxVeraCryptWorkspaceCommitResult _openFailure(
    ToolboxVeraCryptWorkspaceManifest manifest,
    ToolboxVeraCryptSessionStatus status,
  ) {
    return ToolboxVeraCryptWorkspaceCommitResult(
      status: ToolboxVeraCryptWorkspaceCommitStatus.unlockFailed,
      manifest: manifest,
      sessionStatus: status,
    );
  }
}

extension _WorkspaceCommitMethods on ToolboxVeraCryptWorkspaceManager {
  Future<ToolboxVeraCryptWorkspaceCommitResult> _commitUnlocked({
    required String workspaceId,
    required File containerFile,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    VeraCryptContainerAccessLease? lease,
    ToolboxVeraCryptWorkspaceLeaseSessionOpener? leaseSessionOpener,
  }) async {
    await _store.list(requireComplete: true);
    final attempt = _WorkspaceCommitAttempt(
      manifest: await _requireManifest(workspaceId),
    );
    final expired = _isExpired(attempt.manifest);
    if (expired && !attempt.manifest.hasPendingCommit) {
      return _commitResult(
        ToolboxVeraCryptWorkspaceCommitStatus.expired,
        attempt.manifest,
      );
    }
    if (!_workspaceContainerGenerationMatches(workspaceId, containerFile)) {
      return _persistConflict(attempt.manifest);
    }
    try {
      // Expired journals are verification-only and need no plaintext snapshot.
      final snapshot = expired
          ? null
          : await _prepareCommitSnapshot(attempt.manifest, cancellationToken);
      attempt.snapshot = snapshot;
      if (snapshot != null &&
          snapshot.size == attempt.manifest.baselineSize &&
          snapshot.sha256 == attempt.manifest.baselineSha256 &&
          !attempt.manifest.hasPendingCommit) {
        return await _store.confirmUnchanged(attempt.manifest, _nowMicros());
      }
      final identity = lease == null
          ? await _captureContainerIdentity(
              containerFile,
              attempt.manifest.headerWindowKind,
            )
          : await _captureLeasedContainerIdentity(
              lease,
              attempt.manifest.headerWindowKind,
            );
      if (!_containerMatches(
        attempt.manifest,
        identity,
        requireModifiedTime: lease == null,
      )) {
        return await _persistConflict(attempt.manifest);
      }
      final opened = lease == null
          ? await sessionOpener(
              ToolboxVeraCryptWorkspaceUnlockRequest(
                file: containerFile,
                credential: credential,
                pim: pim,
                keyFile: keyFile,
                volumeTarget: attempt.manifest.volumeTarget,
                cancellationToken: cancellationToken,
              ),
            )
          : await leaseSessionOpener!(
              ToolboxVeraCryptWorkspaceLeaseUnlockRequest(
                lease: lease,
                credential: credential,
                pim: pim,
                keyFile: keyFile,
                volumeTarget: attempt.manifest.volumeTarget,
                cancellationToken: cancellationToken,
              ),
            );
      attempt.session = opened.session;
      if (!opened.success || attempt.session == null) {
        return _openFailure(attempt.manifest, opened.status);
      }
      return await _commitOpenedSession(
        workspaceId: workspaceId,
        containerFile: containerFile,
        attempt: attempt,
        identity: identity,
        cancellationToken: cancellationToken,
        lease: lease,
      );
    } on _WorkspaceConflict {
      return _persistConflict(attempt.manifest);
    } on Object {
      if (attempt.commitMarkerWritten) {
        return _indeterminate(attempt.manifest);
      }
      rethrow;
    } finally {
      try {
        await attempt.session?.close();
      } finally {
        await attempt.snapshot?.dispose();
      }
    }
  }

  Future<ToolboxVeraCryptWorkspaceCommitResult> _commitOpenedSession({
    required String workspaceId,
    required File containerFile,
    required _WorkspaceCommitAttempt attempt,
    required _ContainerIdentity identity,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
    required VeraCryptContainerAccessLease? lease,
  }) async {
    final session = attempt.session!;
    final volume = await session.openFat32Volume(
      cancellationToken: cancellationToken,
    );
    final readiness = await _prepareCommitMutation(
      workspaceId: workspaceId,
      containerFile: containerFile,
      attempt: attempt,
      volume: volume,
      identity: identity,
      cancellationToken: cancellationToken,
    );
    if (readiness.completedResult != null) {
      return readiness.completedResult!;
    }
    final snapshot = attempt.snapshot;
    if (snapshot == null || _isExpired(attempt.manifest)) {
      return _commitResult(
        ToolboxVeraCryptWorkspaceCommitStatus.expired,
        attempt.manifest,
      );
    }
    attempt.manifest = await _store.save(
      attempt.manifest.copyWith(
        updatedMicrosUtc: _nowMicros(),
        status: ToolboxVeraCryptWorkspaceStatus.committing,
        pendingSize: snapshot.size,
        pendingSha256: snapshot.sha256,
      ),
    );
    attempt.commitMarkerWritten = true;
    final mutation = await _replaceFromSnapshot(
      volume: volume,
      entry: readiness.entry!,
      snapshot: snapshot,
      cancellationToken: cancellationToken,
    );
    if (mutation.sha256 != snapshot.sha256 ||
        mutation.bytesWritten != snapshot.size ||
        mutation.entry == null) {
      return _indeterminate(attempt.manifest);
    }
    await _verifyCommittedEntry(
      volume: volume,
      manifest: attempt.manifest,
      expectedEntry: mutation.entry!,
      expectedSha256: snapshot.sha256,
      expectedSize: snapshot.size,
      cancellationToken: cancellationToken,
    );
    if (lease != null) {
      await lease.verifyIdentity();
    }
    final identityAfter = lease == null
        ? await _captureContainerIdentity(
            containerFile,
            attempt.manifest.headerWindowKind,
          )
        : await _captureLeasedContainerIdentity(
            lease,
            attempt.manifest.headerWindowKind,
          );
    await session.close();
    attempt.session = null;
    _recordContainerMutation(workspaceId, containerFile);
    return _finalizeSuccessfulCommit(
      workspaceId: workspaceId,
      containerFile: containerFile,
      attempt: attempt,
      mutation: mutation,
      identityAfter: identityAfter,
    );
  }

  Future<_WorkspaceCommitReadiness> _prepareCommitMutation({
    required String workspaceId,
    required File containerFile,
    required _WorkspaceCommitAttempt attempt,
    required ToolboxVeraCryptFat32Volume volume,
    required _ContainerIdentity identity,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final currentEntry = await _findCurrentEntry(volume, attempt.manifest);
    if (currentEntry == null) {
      throw const _WorkspaceConflict();
    }
    final reconciliation = await _reconcilePendingCommit(
      manifest: attempt.manifest,
      currentEntry: currentEntry,
      volume: volume,
      snapshot: attempt.snapshot,
      identity: identity,
      cancellationToken: cancellationToken,
    );
    if (!reconciliation.alreadyCommitted &&
        (attempt.snapshot == null || _isExpired(attempt.manifest))) {
      return _WorkspaceCommitReadiness(
        completedResult: _commitResult(
          ToolboxVeraCryptWorkspaceCommitStatus.expired,
          attempt.manifest,
        ),
      );
    }
    attempt.manifest = reconciliation.manifest;
    if (reconciliation.alreadyCommitted) {
      return _WorkspaceCommitReadiness(
        completedResult: await _finishReconciledCommit(
          workspaceId,
          containerFile,
          attempt,
          reconciliation.stageMatches,
        ),
      );
    }
    final refreshedEntry = await _findCurrentEntry(volume, attempt.manifest);
    if (refreshedEntry == null ||
        !await _entryMatchesBaseline(
          volume,
          refreshedEntry,
          attempt.manifest,
          cancellationToken,
        )) {
      throw const _WorkspaceConflict();
    }
    return _WorkspaceCommitReadiness(entry: refreshedEntry);
  }

  Future<ToolboxVeraCryptWorkspaceCommitResult> _finishReconciledCommit(
    String workspaceId,
    File containerFile,
    _WorkspaceCommitAttempt attempt,
    bool stageMatches,
  ) async {
    await attempt.session!.close();
    attempt.session = null;
    _recordContainerMutation(workspaceId, containerFile);
    if (stageMatches) {
      await _store.clearDirty(workspaceId);
    } else {
      await _store.markDirty(workspaceId);
    }
    await _platform.notifyWorkspaceChanged(workspaceId);
    return _commitResult(
      ToolboxVeraCryptWorkspaceCommitStatus.committed,
      attempt.manifest,
    );
  }

  Future<ToolboxVeraCryptWorkspaceCommitResult> _finalizeSuccessfulCommit({
    required String workspaceId,
    required File containerFile,
    required _WorkspaceCommitAttempt attempt,
    required ToolboxVeraCryptFat32MutationResult mutation,
    required _ContainerIdentity identityAfter,
  }) async {
    final snapshot = attempt.snapshot!;
    final stageAfter = await _hashStableFile(
      await _store.stageFile(attempt.manifest),
    );
    final stageStillMatches =
        stageAfter.size == snapshot.size &&
        stageAfter.sha256 == snapshot.sha256;
    final nextStatus = mutation.cleanupPending
        ? ToolboxVeraCryptWorkspaceStatus.cleanupPending
        : stageStillMatches
        ? ToolboxVeraCryptWorkspaceStatus.ready
        : ToolboxVeraCryptWorkspaceStatus.dirty;
    attempt.manifest = await _store.save(
      attempt.manifest.copyWith(
        // Keep the original identity and pending digest until reclamation has
        // been verified. Published content alone does not prove a clean FAT.
        entryFirstCluster: mutation.cleanupPending
            ? null
            : mutation.entry!.firstCluster,
        baselineSize: mutation.cleanupPending ? null : snapshot.size,
        baselineSha256: mutation.cleanupPending ? null : snapshot.sha256,
        containerSize: identityAfter.size,
        containerModifiedMicrosUtc: identityAfter.modifiedMicrosUtc,
        containerHeaderFingerprint: identityAfter.headerFingerprint,
        updatedMicrosUtc: _nowMicros(),
        status: nextStatus,
        clearPending: !mutation.cleanupPending,
      ),
    );
    if (stageStillMatches) {
      await _store.clearDirty(workspaceId);
    } else {
      await _store.markDirty(workspaceId);
    }
    await _platform.notifyWorkspaceChanged(workspaceId);
    return ToolboxVeraCryptWorkspaceCommitResult(
      status: mutation.cleanupPending
          ? ToolboxVeraCryptWorkspaceCommitStatus.cleanupPending
          : ToolboxVeraCryptWorkspaceCommitStatus.committed,
      manifest: attempt.manifest,
      cleanupPending: mutation.cleanupPending,
    );
  }

  Future<_PendingCommitReconciliation> _reconcilePendingCommit({
    required ToolboxVeraCryptWorkspaceManifest manifest,
    required ToolboxVeraCryptFat32Entry currentEntry,
    required ToolboxVeraCryptFat32Volume volume,
    required _PreparedWorkspaceSnapshot? snapshot,
    required _ContainerIdentity identity,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    if (!manifest.hasPendingCommit) {
      return _PendingCommitReconciliation(
        manifest: manifest,
        alreadyCommitted: false,
        stageMatches: false,
      );
    }
    await volume.veracryptValidateForRecovery();
    final summary = await volume.readFileChunks(
      entry: currentEntry,
      cancellationToken: cancellationToken,
      onChunk: (chunk) async {},
    );
    if (summary.bytesRead == manifest.pendingSize &&
        summary.sha256 == manifest.pendingSha256) {
      return _acceptCommittedPendingState(
        manifest: manifest,
        currentEntry: currentEntry,
        snapshot: snapshot,
        identity: identity,
      );
    }
    if (summary.bytesRead == manifest.baselineSize &&
        summary.sha256 == manifest.baselineSha256) {
      return _PendingCommitReconciliation(
        manifest: manifest.copyWith(clearPending: true),
        alreadyCommitted: false,
        stageMatches: false,
      );
    }
    throw const _WorkspaceConflict();
  }

  Future<_PendingCommitReconciliation> _acceptCommittedPendingState({
    required ToolboxVeraCryptWorkspaceManifest manifest,
    required ToolboxVeraCryptFat32Entry currentEntry,
    required _PreparedWorkspaceSnapshot? snapshot,
    required _ContainerIdentity identity,
  }) async {
    final stage = snapshot == null
        ? await _hashStableFile(await _store.stageFile(manifest))
        : null;
    final stageMatches =
        (snapshot?.size ?? stage!.size) == manifest.pendingSize &&
        (snapshot?.sha256 ?? stage!.sha256) == manifest.pendingSha256;
    if (!stageMatches && (snapshot == null || _isExpired(manifest))) {
      return _PendingCommitReconciliation(
        manifest: manifest,
        alreadyCommitted: false,
        stageMatches: false,
      );
    }
    final reconciled = await _store.save(
      manifest.copyWith(
        entryFirstCluster: currentEntry.firstCluster,
        baselineSize: manifest.pendingSize,
        baselineSha256: manifest.pendingSha256,
        containerSize: identity.size,
        containerModifiedMicrosUtc: identity.modifiedMicrosUtc,
        containerHeaderFingerprint: identity.headerFingerprint,
        updatedMicrosUtc: _nowMicros(),
        status: stageMatches
            ? ToolboxVeraCryptWorkspaceStatus.ready
            : ToolboxVeraCryptWorkspaceStatus.dirty,
        clearPending: true,
      ),
    );
    return _PendingCommitReconciliation(
      manifest: reconciled,
      alreadyCommitted: stageMatches,
      stageMatches: stageMatches,
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _replaceFromSnapshot({
    required ToolboxVeraCryptFat32Volume volume,
    required ToolboxVeraCryptFat32Entry entry,
    required _PreparedWorkspaceSnapshot snapshot,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final reader = await snapshot.file.open(mode: FileMode.read);
    try {
      return await volume.replaceFileContents(
        entry: entry,
        newSize: snapshot.size,
        expectedSha256: snapshot.sha256,
        cancellationToken: cancellationToken,
        readChunk: (offset, length) async {
          cancellationToken?.throwIfCancelled();
          await reader.setPosition(offset);
          final bytes = await reader.read(length);
          if (bytes.length != length) {
            wipeSensitiveListBestEffort(bytes);
            throw const FileSystemException(
              'VeraCrypt workspace snapshot ended unexpectedly.',
            );
          }
          return bytes;
        },
      );
    } finally {
      await reader.close();
    }
  }

  Future<void> _verifyCommittedEntry({
    required ToolboxVeraCryptFat32Volume volume,
    required ToolboxVeraCryptWorkspaceManifest manifest,
    required ToolboxVeraCryptFat32Entry expectedEntry,
    required String expectedSha256,
    required int expectedSize,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final current = await _findCurrentEntry(volume, manifest);
    if (current == null ||
        current.firstCluster != expectedEntry.firstCluster ||
        current.size != expectedSize) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
      );
    }
    await volume.readFileChunks(
      entry: current,
      expectedSha256: expectedSha256,
      cancellationToken: cancellationToken,
      onChunk: (chunk) async {},
    );
  }

  Future<bool> _entryMatchesBaseline(
    ToolboxVeraCryptFat32Volume volume,
    ToolboxVeraCryptFat32Entry entry,
    ToolboxVeraCryptWorkspaceManifest manifest,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    if (entry.size != manifest.baselineSize ||
        entry.firstCluster != manifest.entryFirstCluster) {
      return false;
    }
    try {
      await volume.readFileChunks(
        entry: entry,
        expectedSha256: manifest.baselineSha256,
        cancellationToken: cancellationToken,
        onChunk: (chunk) async {},
      );
      return true;
    } on ToolboxVeraCryptFat32Exception {
      return false;
    }
  }

  Future<ToolboxVeraCryptFat32Entry?> _findCurrentEntry(
    ToolboxVeraCryptFat32Volume volume,
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) async {
    final directory = await volume.listDirectory(
      dirCluster: manifest.directoryCluster,
    );
    for (final entry in directory.entries) {
      if (!entry.isDirectory &&
          entry.location?.shortEntryOffset == manifest.shortEntryOffset &&
          entry.displayName == manifest.displayName &&
          entry.attributes == manifest.entryAttributes) {
        return entry;
      }
    }
    return null;
  }
}

extension _WorkspaceFileMethods on ToolboxVeraCryptWorkspaceManager {
  Future<_StableFileStat> _waitForStableHash(File file) async {
    for (var attempt = 0; attempt < 12; attempt += 1) {
      final snapshot = await _hashStableFile(file);
      await Future<void>.delayed(const Duration(milliseconds: 100));
      final confirmation = await _hashStableFile(file);
      if (snapshot.size == confirmation.size &&
          snapshot.modifiedMicrosUtc == confirmation.modifiedMicrosUtc &&
          snapshot.sha256 == confirmation.sha256) {
        return confirmation;
      }
    }
    throw const _WorkspaceConflict();
  }

  Future<_PreparedWorkspaceSnapshot> _prepareCommitSnapshot(
    ToolboxVeraCryptWorkspaceManifest manifest,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final stage = await _store.stageFile(manifest);
    final before = await _stableFileStat(stage);
    if (before.size > veracryptMaxFat32ReadBytes) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.unsupportedMutation,
      );
    }
    final snapshot = await _store.createCommitSnapshot(manifest.workspaceId);
    var adopted = false;
    try {
      RandomAccessFile? source;
      RandomAccessFile? target;
      final digestSink = _WorkspaceDigestSink();
      final digestInput = crypto.sha256.startChunkedConversion(digestSink);
      var length = 0;
      var digestClosed = false;
      try {
        source = await stage.open(mode: FileMode.read);
        target = await snapshot.open(mode: FileMode.append);
        while (length < before.size) {
          cancellationToken?.throwIfCancelled();
          final chunk = await source.read(
            math.min(
              ToolboxVeraCryptWorkspaceManager.ioChunkBytes,
              before.size - length,
            ),
          );
          if (chunk.isEmpty) {
            throw const FileSystemException(
              'VeraCrypt workspace stage ended unexpectedly.',
            );
          }
          try {
            digestInput.add(chunk);
            await target.writeFrom(chunk);
            length += chunk.length;
          } finally {
            wipeSensitiveListBestEffort(chunk);
          }
        }
        await target.flush();
        digestInput.close();
        digestClosed = true;
      } finally {
        try {
          if (!digestClosed) digestInput.close();
        } finally {
          try {
            await source?.close();
          } finally {
            await target?.close();
          }
        }
      }
      final after = await _stableFileStat(stage);
      if (!before.sameAs(after) ||
          length != before.size ||
          await snapshot.length() != length) {
        throw const _WorkspaceConflict();
      }
      final result = _PreparedWorkspaceSnapshot(
        file: snapshot,
        size: length,
        sha256: digestSink.digest.toString(),
      );
      adopted = true;
      return result;
    } finally {
      if (!adopted) {
        await ToolboxVeraCryptWorkspaceManager._deleteRegularFile(snapshot);
      }
    }
  }

  Future<_StableFileStat> _hashStableFile(File file) async {
    final before = await _stableFileStat(file);
    if (before.size > veracryptMaxFat32ReadBytes) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.unsupportedMutation,
      );
    }
    final handle = await file.open(mode: FileMode.read);
    final digestSink = _WorkspaceDigestSink();
    final digestInput = crypto.sha256.startChunkedConversion(digestSink);
    var read = 0;
    var digestClosed = false;
    try {
      while (read < before.size) {
        final chunk = await handle.read(
          math.min(
            ToolboxVeraCryptWorkspaceManager.ioChunkBytes,
            before.size - read,
          ),
        );
        if (chunk.isEmpty) {
          throw const FileSystemException(
            'VeraCrypt workspace file ended unexpectedly.',
          );
        }
        try {
          digestInput.add(chunk);
          read += chunk.length;
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
      digestInput.close();
      digestClosed = true;
    } finally {
      if (!digestClosed) digestInput.close();
      await handle.close();
    }
    final after = await _stableFileStat(file);
    if (!before.sameAs(after) || read != before.size) {
      throw const _WorkspaceConflict();
    }
    return _StableFileStat(
      size: read,
      modifiedMicrosUtc: after.modifiedMicrosUtc,
      sha256: digestSink.digest.toString(),
    );
  }

  Future<_StableFileStat> _stableFileStat(File file) async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const FileSystemException(
        'VeraCrypt workspace file is unavailable.',
      );
    }
    final stat = await file.stat();
    if (stat.size < 0 || stat.size > veracryptMaxFat32ReadBytes) {
      throw const FileSystemException(
        'VeraCrypt workspace file size is invalid.',
      );
    }
    return _StableFileStat(
      size: stat.size,
      modifiedMicrosUtc: stat.modified.toUtc().microsecondsSinceEpoch,
      sha256: '',
    );
  }

  Future<_ContainerIdentity> _captureContainerIdentity(
    File file,
    ToolboxVeraCryptHeaderWindowKind headerWindowKind,
  ) async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const FileSystemException('VeraCrypt container is unavailable.');
    }
    final statBefore = await file.stat();
    final offset = _headerOffset(headerWindowKind, statBefore.size);
    if (offset == null) {
      throw const FileSystemException('VeraCrypt header offset is invalid.');
    }
    final handle = await file.open(mode: FileMode.read);
    Uint8List? salt;
    try {
      await handle.setPosition(offset);
      salt = await handle.read(veracryptSaltSize);
      if (salt.length != veracryptSaltSize) {
        throw const FileSystemException('VeraCrypt header read was short.');
      }
      final fingerprint = crypto.sha256.convert(salt).toString();
      final statAfter = await file.stat();
      if (!_sameFileStat(statBefore, statAfter)) {
        throw const FileSystemException(
          'VeraCrypt container changed while reading its identity.',
        );
      }
      return _ContainerIdentity(
        size: statAfter.size,
        modifiedMicrosUtc: statAfter.modified.toUtc().microsecondsSinceEpoch,
        headerFingerprint: fingerprint,
      );
    } finally {
      wipeSensitiveListBestEffort(salt);
      await handle.close();
    }
  }

  Future<_ContainerIdentity> _captureLeasedContainerIdentity(
    VeraCryptContainerAccessLease lease,
    ToolboxVeraCryptHeaderWindowKind headerWindowKind,
  ) async {
    final before = await lease.captureState();
    final offset = _headerOffset(headerWindowKind, before.length);
    if (offset == null ||
        offset < 0 ||
        offset > before.length ||
        veracryptSaltSize > before.length - offset) {
      throw const FileSystemException('VeraCrypt header offset is invalid.');
    }
    Uint8List? salt;
    try {
      salt = await lease.readAt(offset, veracryptSaltSize);
      if (salt.length != veracryptSaltSize) {
        throw const FileSystemException('VeraCrypt header read was short.');
      }
      final fingerprint = crypto.sha256.convert(salt).toString();
      final after = await lease.captureState();
      if (before.identity != after.identity ||
          before.length != after.length ||
          before.modifiedMicrosUtc != after.modifiedMicrosUtc) {
        throw const FileSystemException(
          'VeraCrypt leased container changed while reading its identity.',
        );
      }
      return _ContainerIdentity(
        size: after.length,
        modifiedMicrosUtc: after.modifiedMicrosUtc,
        headerFingerprint: fingerprint,
      );
    } finally {
      wipeSensitiveListBestEffort(salt);
    }
  }
}

final class _ContainerIdentity {
  const _ContainerIdentity({
    required this.size,
    required this.modifiedMicrosUtc,
    required this.headerFingerprint,
  });

  final int size;
  final int modifiedMicrosUtc;
  final String headerFingerprint;

  bool sameAs(_ContainerIdentity other) {
    return size == other.size &&
        modifiedMicrosUtc == other.modifiedMicrosUtc &&
        headerFingerprint == other.headerFingerprint;
  }
}

final class _WorkspaceContainerBaseline {
  const _WorkspaceContainerBaseline({
    required this.containerKey,
    required this.generation,
  });

  final String containerKey;
  final int generation;
}

final class _WorkspaceCommitAttempt {
  _WorkspaceCommitAttempt({required this.manifest})
    : commitMarkerWritten = manifest.hasPendingCommit;

  ToolboxVeraCryptWorkspaceManifest manifest;
  _PreparedWorkspaceSnapshot? snapshot;
  ToolboxVeraCryptUnlockedSession? session;
  bool commitMarkerWritten;
}

final class _WorkspaceCommitReadiness {
  const _WorkspaceCommitReadiness({this.entry, this.completedResult});

  final ToolboxVeraCryptFat32Entry? entry;
  final ToolboxVeraCryptWorkspaceCommitResult? completedResult;
}

final class _StableFileStat {
  const _StableFileStat({
    required this.size,
    required this.modifiedMicrosUtc,
    required this.sha256,
  });

  final int size;
  final int modifiedMicrosUtc;
  final String sha256;

  bool sameAs(_StableFileStat other) {
    return size == other.size && modifiedMicrosUtc == other.modifiedMicrosUtc;
  }
}

final class _PreparedWorkspaceSnapshot {
  const _PreparedWorkspaceSnapshot({
    required this.file,
    required this.size,
    required this.sha256,
  });

  final File file;
  final int size;
  final String sha256;

  Future<void> dispose() =>
      ToolboxVeraCryptWorkspaceManager._deleteRegularFile(file);
}

final class _PendingCommitReconciliation {
  const _PendingCommitReconciliation({
    required this.manifest,
    required this.alreadyCommitted,
    required this.stageMatches,
  });

  final ToolboxVeraCryptWorkspaceManifest manifest;
  final bool alreadyCommitted;
  final bool stageMatches;
}

final class _WorkspaceDigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _digest;

  crypto.Digest get digest => _digest!;

  @override
  void add(crypto.Digest data) {
    _digest = data;
  }

  @override
  void close() {}
}

final class _WorkspaceConflict implements Exception {
  const _WorkspaceConflict();
}
