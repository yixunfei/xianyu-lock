import 'package:meta/meta.dart';

import '../access/veracrypt_container_access.dart';
import '../fat32/veracrypt_directory_index.dart';
import '../fat32/veracrypt_fat32_entries.dart';
import '../fat32/veracrypt_fat32_types.dart';
import '../fat32/veracrypt_fat32_volume.dart';
import '../service/veracrypt_contracts.dart';
import 'veracrypt_management_diagnostics.dart';
import 'veracrypt_mutation_journal_models.dart';
import 'veracrypt_mutation_journal_store.dart';
import 'veracrypt_management_source.dart';
import 'veracrypt_management_models.dart';

@internal
final class ToolboxVeraCryptManagementTransaction {
  ToolboxVeraCryptManagementTransaction({
    required this.volume,
    required this.lease,
    required this.identity,
    required this.journalStore,
    required this.cancellationToken,
    required this.trace,
  });

  final ToolboxVeraCryptFat32Volume volume;
  final VeraCryptContainerAccessLease lease;
  final ToolboxVeraCryptContainerIdentity identity;
  final ToolboxVeraCryptMutationJournalStore journalStore;
  final ToolboxVeraCryptCancellationToken? cancellationToken;
  final ToolboxVeraCryptManagementTrace trace;
  int _confirmedMutations = 0;

  Future<ToolboxVeraCryptFat32DirectoryResult> listDirectory(
    int directoryCluster,
  ) async {
    trace.event(phase: 'directory_listing', status: 'started');
    final result = await volume.listDirectory(
      dirCluster: directoryCluster,
      cancellationToken: cancellationToken,
    );
    trace.event(
      phase: 'directory_listing',
      status: 'completed',
      data: <String, Object?>{'entryCount': result.entries.length},
    );
    return result;
  }

  Future<ToolboxVeraCryptFat32MutationResult> createFile({
    required int parentDirectoryCluster,
    required String name,
    required ToolboxVeraCryptImportSource source,
  }) async {
    await _checkIndexBudget(parentDirectoryCluster);
    return _runJournaled(
      kind: ToolboxVeraCryptMutationKind.create,
      parentDirectoryCluster: parentDirectoryCluster,
      contentLength: source.size,
      contentSha256: source.expectedSha256,
      mutate: () => volume.createFile(
        parentDirectoryCluster: parentDirectoryCluster,
        name: name,
        size: source.size,
        expectedSha256: source.expectedSha256,
        readChunk: source.readChunk,
        cancellationToken: cancellationToken,
      ),
      verify: _verifyWrittenFile,
    );
  }

  /// Replaces [entry] content with [source] and syncs the entry name to the
  /// source file name so a replaced file no longer keeps its previous name.
  Future<ToolboxVeraCryptFat32MutationResult> replaceFile({
    required ToolboxVeraCryptFat32Entry entry,
    required ToolboxVeraCryptImportSource source,
  }) {
    return _runJournaled(
      kind: ToolboxVeraCryptMutationKind.replace,
      parentDirectoryCluster: _parentCluster(entry),
      oldEntryOffsets: _entryOffsets(entry),
      firstCluster: entry.firstCluster,
      contentLength: source.size,
      contentSha256: source.expectedSha256,
      mutate: () => volume.replaceFileContents(
        entry: entry,
        newSize: source.size,
        expectedSha256: source.expectedSha256,
        newName: source.name,
        readChunk: source.readChunk,
        cancellationToken: cancellationToken,
      ),
      verify: _verifyWrittenFile,
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> createDirectory({
    required int parentDirectoryCluster,
    required String name,
  }) async {
    await _checkIndexBudget(parentDirectoryCluster, directory: true);
    // Reject invalid names and both long/short-name conflicts under this
    // write lease. FAT rechecks the plan inside its serialized mutation.
    final directory = await listDirectory(parentDirectoryCluster);
    volume.veracryptPlanUniqueName(name, directory.entries);
    return _runJournaled(
      kind: ToolboxVeraCryptMutationKind.createDirectory,
      parentDirectoryCluster: parentDirectoryCluster,
      mutate: () => volume.createDirectory(
        parentDirectoryCluster: parentDirectoryCluster,
        name: name,
        cancellationToken: cancellationToken,
      ),
      verify: _verifyPublishedEntry,
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> renameEntry({
    required ToolboxVeraCryptFat32Entry entry,
    required String newName,
  }) async {
    final parent = _parentCluster(entry);
    await _preflightRelocation(entry, parent, newName);
    return _runJournaled(
      kind: ToolboxVeraCryptMutationKind.rename,
      parentDirectoryCluster: parent,
      oldEntryOffsets: _entryOffsets(entry),
      firstCluster: entry.firstCluster,
      mutate: () => volume.renameEntry(
        entry: entry,
        newName: newName,
        cancellationToken: cancellationToken,
      ),
      verify: (result) => _verifyRelocatedEntry(result, entry),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> moveEntry({
    required ToolboxVeraCryptFat32Entry entry,
    required int targetDirectoryCluster,
    String? newName,
  }) async {
    await _preflightRelocation(
      entry,
      targetDirectoryCluster,
      newName ?? entry.displayName,
    );
    return _runJournaled(
      kind: ToolboxVeraCryptMutationKind.move,
      parentDirectoryCluster: _parentCluster(entry),
      destinationParentDirectoryCluster: targetDirectoryCluster,
      oldEntryOffsets: _entryOffsets(entry),
      firstCluster: entry.firstCluster,
      mutate: () => volume.moveEntry(
        entry: entry,
        targetDirectoryCluster: targetDirectoryCluster,
        newName: newName,
        cancellationToken: cancellationToken,
      ),
      verify: (result) => _verifyRelocatedEntry(result, entry),
    );
  }

  // Rebuild under the write lease so earlier mutations in a batch count too.
  Future<void> _checkIndexBudget(
    int parent, {
    bool directory = false,
    ToolboxVeraCryptFat32Entry? moving,
  }) async {
    final index = await ToolboxVeraCryptDirectoryIndex.build(
      volume: volume,
      cancellationToken: cancellationToken,
    );
    index.checkPlacement(parent, directory: directory, moving: moving);
  }

  Future<void> _preflightRelocation(
    ToolboxVeraCryptFat32Entry entry,
    int target,
    String name,
  ) async {
    final source = volume.veracryptRequireMutableLocation(entry);
    await volume.veracryptVerifyEntryUnchanged(entry, cancellationToken);
    final sameDirectory = source.directoryCluster == target;
    if (!sameDirectory) await _checkIndexBudget(target, moving: entry);
    if (entry.isDirectory && !sameDirectory) {
      await volume.veracryptRejectMoveIntoOwnTree(
        entry.firstCluster,
        target,
        cancellationToken,
      );
    }
    final directory = await listDirectory(target);
    final siblings = directory.entries.where(
      (candidate) =>
          !sameDirectory ||
          candidate.location?.shortEntryOffset != source.shortEntryOffset,
    );
    volume.veracryptPlanUniqueName(name, siblings);
  }

  Future<ToolboxVeraCryptFat32MutationResult> deleteEntry({
    required ToolboxVeraCryptFat32Entry entry,
    bool recursive = false,
  }) {
    final isDirectory = entry.isDirectory;
    return _runJournaled(
      kind: isDirectory
          ? ToolboxVeraCryptMutationKind.deleteDirectory
          : ToolboxVeraCryptMutationKind.delete,
      parentDirectoryCluster: _parentCluster(entry),
      oldEntryOffsets: _entryOffsets(entry),
      firstCluster: entry.firstCluster,
      contentLength: isDirectory ? null : entry.size,
      mutate: () async {
        if (!isDirectory) {
          return volume.deleteFile(
            entry: entry,
            cancellationToken: cancellationToken,
          );
        }
        if (!recursive) {
          return volume.deleteEmptyDirectory(
            entry: entry,
            cancellationToken: cancellationToken,
          );
        }
        return _deleteDirectoryTree(entry);
      },
      verify: (result) => _verifyEntryAbsent(entry),
    );
  }

  Future<ToolboxVeraCryptFat32MutationResult> _runJournaled({
    required ToolboxVeraCryptMutationKind kind,
    required int parentDirectoryCluster,
    required Future<ToolboxVeraCryptFat32MutationResult> Function() mutate,
    required Future<void> Function(ToolboxVeraCryptFat32MutationResult result)
    verify,
    int? destinationParentDirectoryCluster,
    List<int> oldEntryOffsets = const <int>[],
    int? firstCluster,
    int? contentLength,
    String? contentSha256,
  }) async {
    var phase = 'mutation_preflight';
    final confirmedBefore = _confirmedMutations;
    try {
      cancellationToken?.throwIfCancelled();
      final preflightData = <String, Object?>{'mutationKind': kind};
      if (contentLength != null) {
        preflightData['contentBytes'] = contentLength;
      }
      trace.event(phase: phase, status: 'completed', data: preflightData);
      phase = 'mutation_journal_prepare';
      trace.event(phase: phase, status: 'started');
      var journal = await journalStore.begin(
        identity: identity,
        kind: kind,
        parentDirectoryCluster: parentDirectoryCluster,
        destinationParentDirectoryCluster: destinationParentDirectoryCluster,
        oldEntryOffsets: oldEntryOffsets,
        firstCluster: firstCluster,
        contentLength: contentLength,
        contentSha256: contentSha256,
      );
      trace.event(phase: phase, status: 'completed');
      phase = 'mutation_journal_committing';
      journal = await journalStore.update(
        journal.operationId,
        status: ToolboxVeraCryptMutationStatus.committing,
      );
      trace.event(phase: phase, status: 'completed');
      phase = 'fat32_mutation';
      trace.event(phase: phase, status: 'started');
      final result = await mutate();
      if (result.committed) _confirmedMutations++;
      trace.event(
        phase: phase,
        status: 'completed',
        data: <String, Object?>{
          'committed': result.committed,
          'bytesWritten': result.bytesWritten,
          'allocatedClusters': result.allocatedClusters,
          'releasedClusters': result.releasedClusters,
          'cleanupPending': result.cleanupPending,
        },
      );
      phase = 'mutation_journal_verification_required';
      final publishedEntry = result.entry;
      journal = await journalStore.update(
        journal.operationId,
        status: ToolboxVeraCryptMutationStatus.verificationRequired,
        newEntryOffsets: publishedEntry == null
            ? const <int>[]
            : _entryOffsets(publishedEntry),
        firstCluster: publishedEntry?.firstCluster ?? firstCluster,
        contentLength: contentLength,
        contentSha256: contentSha256,
      );
      trace.event(phase: phase, status: 'completed');
      phase = 'post_mutation_identity_verify';
      await lease.verifyIdentity();
      trace.event(phase: phase, status: 'completed');
      phase = 'post_mutation_content_verify';
      trace.event(phase: phase, status: 'started');
      await verify(result);
      trace.event(phase: phase, status: 'completed');
      if (result.cleanupPending) return result;
      phase = 'mutation_journal_complete';
      await journalStore.complete(
        journal.operationId,
        verificationSucceeded: true,
      );
      trace.event(phase: phase, status: 'completed');
      return result;
    } on Object catch (error) {
      trace.error(phase, error);
      final confirmed = _confirmedMutations - confirmedBefore;
      if (confirmed > 0) {
        throw ToolboxVeraCryptPartialMutationException(
          cause: error,
          partialResult: ToolboxVeraCryptManagementResult(
            committed: confirmed,
            skipped: 0,
            cleanupPending: true,
          ),
          failedSourceIndex: null,
        );
      }
      rethrow;
    }
  }

  Future<void> _verifyWrittenFile(
    ToolboxVeraCryptFat32MutationResult result,
  ) async {
    final entry = result.entry;
    if (!result.committed || entry == null || entry.isDirectory) {
      throw StateError('VeraCrypt file mutation was not committed.');
    }
    await volume.readFileChunks(
      entry: entry,
      expectedSha256: result.sha256,
      cancellationToken: cancellationToken,
      onChunk: (_) async {},
    );
  }

  Future<void> _verifyPublishedEntry(
    ToolboxVeraCryptFat32MutationResult result,
  ) async {
    final expected = result.entry;
    if (!result.committed || expected?.location == null) {
      throw StateError('VeraCrypt entry mutation was not committed.');
    }
    final listing = await listDirectory(_parentCluster(expected!));
    final found = listing.entries.where(
      (entry) =>
          entry.location?.shortEntryOffset ==
          expected.location!.shortEntryOffset,
    );
    if (found.length != 1 ||
        found.single.firstCluster != expected.firstCluster ||
        found.single.displayName != expected.displayName) {
      throw StateError('VeraCrypt published entry verification failed.');
    }
  }

  Future<void> _verifyEntryAbsent(ToolboxVeraCryptFat32Entry removed) async {
    final listing = await listDirectory(_parentCluster(removed));
    if (listing.entries.any(
      (entry) =>
          entry.location?.shortEntryOffset ==
          removed.location!.shortEntryOffset,
    )) {
      throw StateError('VeraCrypt deleted entry is still reachable.');
    }
  }

  Future<void> _verifyRelocatedEntry(
    ToolboxVeraCryptFat32MutationResult result,
    ToolboxVeraCryptFat32Entry original,
  ) async {
    await _verifyPublishedEntry(result);
    await _verifyEntryAbsent(original);
  }

  Future<ToolboxVeraCryptFat32MutationResult> _deleteDirectoryTree(
    ToolboxVeraCryptFat32Entry root,
  ) async {
    var releasedClusters = 0;
    var cleanupPending = false;
    final listing = await listDirectory(root.firstCluster);
    trace.event(
      phase: 'recursive_delete_directory',
      status: 'scanned',
      data: <String, Object?>{'childCount': listing.entries.length},
    );
    for (final child in listing.entries) {
      cancellationToken?.throwIfCancelled();
      // Every child has its own durable intent before its first FAT write.
      final result = await deleteEntry(
        entry: child,
        recursive: child.isDirectory,
      );
      releasedClusters += result.releasedClusters;
      cleanupPending = cleanupPending || result.cleanupPending;
    }
    final deleted = await volume.deleteEmptyDirectory(
      entry: root,
      cancellationToken: cancellationToken,
    );
    return ToolboxVeraCryptFat32MutationResult(
      kind: ToolboxVeraCryptFat32MutationKind.delete,
      committed: deleted.committed,
      bytesWritten: 0,
      allocatedClusters: 0,
      releasedClusters: releasedClusters + deleted.releasedClusters,
      sha256: deleted.sha256,
      cleanupPending: cleanupPending || deleted.cleanupPending,
    );
  }

  int _parentCluster(ToolboxVeraCryptFat32Entry entry) {
    final location = entry.location;
    if (location == null) {
      throw StateError('VeraCrypt entry location is unavailable.');
    }
    return location.directoryCluster;
  }

  List<int> _entryOffsets(ToolboxVeraCryptFat32Entry entry) {
    final offsets = List<int>.of(entry.location?.slotOffsets ?? const <int>[])
      ..sort();
    return List<int>.unmodifiable(offsets);
  }
}
