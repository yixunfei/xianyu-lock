import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import '../../../../core/security/sensitive_bytes.dart';
import '../fat32/veracrypt_fat32_entries.dart';
import '../fat32/veracrypt_fat32_errors.dart';
import '../fat32/veracrypt_fat32_export.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_policy.dart';
import 'veracrypt_secure_cleanup.dart';
import 'veracrypt_workspace_models.dart';
import 'veracrypt_workspace_platform.dart';
import 'veracrypt_workspace_store.dart';

const Duration veracryptWorkspaceDefaultTimeToLive = Duration(hours: 1);
const Duration veracryptWorkspaceMaximumTimeToLive = Duration(hours: 24);

void validateVeraCryptWorkspaceTimeToLive(Duration value) {
  if (value <= Duration.zero || value > veracryptWorkspaceMaximumTimeToLive) {
    throw ArgumentError.value(value, 'timeToLive');
  }
}

/// Owns plaintext staging, export verification, and provider publication.
@internal
final class ToolboxVeraCryptWorkspaceStagingCoordinator {
  const ToolboxVeraCryptWorkspaceStagingCoordinator({
    required this.store,
    required this.platform,
    required this.clock,
  });

  final ToolboxVeraCryptWorkspaceStore store;
  final ToolboxVeraCryptWorkspacePlatform platform;
  final DateTime Function() clock;

  Future<ToolboxVeraCryptWorkspace> stageFile({
    required File containerFile,
    required ToolboxVeraCryptUnlockedSession session,
    required ToolboxVeraCryptFat32Entry entry,
    required List<String> pathSegments,
    required String? mimeType,
    required bool publishToPlatformProvider,
    required Duration timeToLive,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
    required void Function(String workspaceId, File containerFile)
    rememberWorkspaceContainer,
  }) async {
    _validateStageRequest(entry, timeToLive);
    cancellationToken?.throwIfCancelled();
    await store.rootDirectory();
    final allocation = await store.allocateWorkspaceDirectory();
    final stageFileName = _stageFileName(entry.safeExportName);
    final stage = File(path.join(allocation.directory.path, stageFileName));
    var completed = false;
    try {
      final staged = await _exportWorkspaceEntry(
        containerFile: containerFile,
        session: session,
        entry: entry,
        stage: stage,
        cancellationToken: cancellationToken,
      );
      final capabilities = await platform.capabilities();
      var manifest = _buildStageManifest(
        workspaceId: allocation.workspaceId,
        stageFileName: stageFileName,
        entry: entry,
        pathSegments: pathSegments,
        mimeType: mimeType,
        timeToLive: timeToLive,
        session: session,
        staged: staged,
        providerEnabled:
            publishToPlatformProvider && capabilities.supportsExternalEditing,
      );
      manifest = await store.save(manifest);
      manifest = await publishStagedWorkspace(manifest);
      rememberWorkspaceContainer(manifest.workspaceId, containerFile);
      completed = true;
      return ToolboxVeraCryptWorkspace(
        manifest: manifest,
        stagePath: stage.path,
      );
    } finally {
      if (!completed) {
        try {
          await platform.revokeWorkspace(allocation.workspaceId);
        } finally {
          await _discardFailedAllocation(allocation.directory, stage);
        }
      }
    }
  }

  Future<ToolboxVeraCryptStagedWorkspaceEntry> _exportWorkspaceEntry({
    required File containerFile,
    required ToolboxVeraCryptUnlockedSession session,
    required ToolboxVeraCryptFat32Entry entry,
    required File stage,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final headerKind = session.headerUnlockResult.headerWindowKind;
    final identityBefore = await _captureContainerIdentity(
      containerFile,
      headerKind,
    );
    if (identityBefore.size != session.fileSize) {
      throw const FileSystemException(
        'VeraCrypt container identity changed before staging.',
      );
    }
    final volume = await session.openFat32Volume(
      cancellationToken: cancellationToken,
    );
    final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: stage,
    );
    try {
      final streamed = await volume.readFileChunks(
        entry: entry,
        cancellationToken: cancellationToken,
        onChunk: transaction.writeChunk,
      );
      if (streamed.truncated || streamed.bytesRead != entry.size) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
          'workspace staging cannot use a truncated FAT file',
        );
      }
      await transaction.commit(
        expectedLength: streamed.bytesRead,
        cancellationToken: cancellationToken,
      );
      final identityAfter = await _captureContainerIdentity(
        containerFile,
        headerKind,
      );
      if (!identityBefore.sameAs(identityAfter)) {
        throw const FileSystemException(
          'VeraCrypt container changed while staging a workspace.',
        );
      }
      return ToolboxVeraCryptStagedWorkspaceEntry(
        sha256: streamed.sha256,
        containerIdentity: identityAfter,
      );
    } finally {
      await transaction.abort();
    }
  }

  ToolboxVeraCryptWorkspaceManifest _buildStageManifest({
    required String workspaceId,
    required String stageFileName,
    required ToolboxVeraCryptFat32Entry entry,
    required List<String> pathSegments,
    required String? mimeType,
    required Duration timeToLive,
    required ToolboxVeraCryptUnlockedSession session,
    required ToolboxVeraCryptStagedWorkspaceEntry staged,
    required bool providerEnabled,
  }) {
    final now = clock().toUtc();
    final location = entry.location!;
    final headerKind = session.headerUnlockResult.headerWindowKind;
    final identity = staged.containerIdentity;
    final manifest = ToolboxVeraCryptWorkspaceManifest(
      workspaceId: workspaceId,
      generation: 0,
      stageFileName: stageFileName,
      displayName: entry.displayName,
      mimeType: mimeType ?? _mimeTypeFor(entry.safeExportName),
      pathSegments: List<String>.unmodifiable(pathSegments),
      directoryCluster: location.directoryCluster,
      shortEntryOffset: location.shortEntryOffset,
      slotOffsets: List<int>.unmodifiable(location.slotOffsets),
      entryAttributes: entry.attributes,
      entryFirstCluster: entry.firstCluster,
      baselineSize: entry.size,
      baselineSha256: staged.sha256,
      containerSize: identity.size,
      containerModifiedMicrosUtc: identity.modifiedMicrosUtc,
      containerHeaderFingerprint: identity.headerFingerprint,
      headerWindowKind: headerKind,
      volumeTarget: _targetFor(headerKind),
      createdMicrosUtc: now.microsecondsSinceEpoch,
      updatedMicrosUtc: now.microsecondsSinceEpoch,
      expiresMicrosUtc: now.add(timeToLive).microsecondsSinceEpoch,
      status: ToolboxVeraCryptWorkspaceStatus.ready,
      providerEnabled: providerEnabled,
    );
    manifest.validate();
    return manifest;
  }

  Future<ToolboxVeraCryptWorkspaceManifest> publishStagedWorkspace(
    ToolboxVeraCryptWorkspaceManifest manifest,
  ) async {
    if (!manifest.providerEnabled) {
      return manifest;
    }
    final published = await platform.publishWorkspace(
      workspaceId: manifest.workspaceId,
      displayName: manifest.displayName,
      mimeType: manifest.mimeType,
      stageFileName: manifest.stageFileName,
      expiresMicrosUtc: manifest.expiresMicrosUtc,
    );
    if (published) {
      return manifest;
    }
    return store.save(
      manifest.copyWith(
        updatedMicrosUtc: clock().toUtc().microsecondsSinceEpoch,
        providerEnabled: false,
      ),
    );
  }

  Future<ToolboxVeraCryptStagingContainerIdentity> _captureContainerIdentity(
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
      return ToolboxVeraCryptStagingContainerIdentity(
        size: statAfter.size,
        modifiedMicrosUtc: statAfter.modified.toUtc().microsecondsSinceEpoch,
        headerFingerprint: fingerprint,
      );
    } finally {
      wipeSensitiveListBestEffort(salt);
      await handle.close();
    }
  }

  void _validateStageRequest(
    ToolboxVeraCryptFat32Entry entry,
    Duration timeToLive,
  ) {
    if (entry.isDirectory || entry.isReadOnly || entry.location == null) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.unsupportedMutation,
      );
    }
    validateVeraCryptWorkspaceTimeToLive(timeToLive);
  }

  String _stageFileName(String safeName) {
    final extension = path.extension(safeName);
    final normalizedExtension =
        RegExp(r'^\.[A-Za-z0-9]{1,16}$').hasMatch(extension)
        ? extension
        : '.bin';
    return 'content$normalizedExtension';
  }

  String _mimeTypeFor(String fileName) {
    return switch (path.extension(fileName).toLowerCase()) {
      '.txt' || '.log' || '.md' || '.csv' => 'text/plain',
      '.json' => 'application/json',
      '.pdf' => 'application/pdf',
      '.png' => 'image/png',
      '.jpg' || '.jpeg' => 'image/jpeg',
      '.gif' => 'image/gif',
      '.webp' => 'image/webp',
      '.docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      '.xlsx' =>
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      '.pptx' => 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      _ => 'application/octet-stream',
    };
  }

  Future<void> _discardFailedAllocation(Directory directory, File stage) async {
    try {
      await _deleteRegularFile(stage);
      if (await directory.exists()) {
        await for (final entity in directory.list(followLinks: false)) {
          if (await FileSystemEntity.type(entity.path, followLinks: false) ==
              FileSystemEntityType.file) {
            await entity.delete();
          }
        }
        await directory.delete();
      }
    } on Object {
      // Stale plaintext cleanup is retried by expiry recovery.
    }
  }

  Future<void> _deleteRegularFile(File file) async {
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

  ToolboxVeraCryptVolumeTarget _targetFor(
    ToolboxVeraCryptHeaderWindowKind kind,
  ) {
    return switch (kind) {
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate ||
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate =>
        ToolboxVeraCryptVolumeTarget.hidden,
      ToolboxVeraCryptHeaderWindowKind.primary ||
      ToolboxVeraCryptHeaderWindowKind.backup =>
        ToolboxVeraCryptVolumeTarget.normal,
    };
  }

  bool _sameFileStat(FileStat left, FileStat right) {
    return left.type == FileSystemEntityType.file &&
        right.type == FileSystemEntityType.file &&
        left.size == right.size &&
        left.modified.toUtc() == right.modified.toUtc();
  }
}

@internal
final class ToolboxVeraCryptStagingContainerIdentity {
  const ToolboxVeraCryptStagingContainerIdentity({
    required this.size,
    required this.modifiedMicrosUtc,
    required this.headerFingerprint,
  });

  final int size;
  final int modifiedMicrosUtc;
  final String headerFingerprint;

  bool sameAs(ToolboxVeraCryptStagingContainerIdentity other) {
    return size == other.size &&
        modifiedMicrosUtc == other.modifiedMicrosUtc &&
        headerFingerprint == other.headerFingerprint;
  }
}

@internal
final class ToolboxVeraCryptStagedWorkspaceEntry {
  const ToolboxVeraCryptStagedWorkspaceEntry({
    required this.sha256,
    required this.containerIdentity,
  });

  final String sha256;
  final ToolboxVeraCryptStagingContainerIdentity containerIdentity;
}
