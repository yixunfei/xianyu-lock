import '../fat32/veracrypt_fat32_entries.dart';
import '../fat32/veracrypt_fat32_errors.dart';
import '../fat32/veracrypt_fat_name.dart';
import 'veracrypt_management_diagnostics.dart';
import 'veracrypt_management_models.dart';
import 'veracrypt_management_source.dart';
import 'veracrypt_management_transaction.dart';

final class ToolboxVeraCryptImportCoordinator {
  const ToolboxVeraCryptImportCoordinator();

  static const int maximumSources = 4096;
  static const int maximumDirectories = 4096;

  Future<ToolboxVeraCryptManagementResult> import({
    required ToolboxVeraCryptManagementTransaction transaction,
    required int parentDirectoryCluster,
    required List<ToolboxVeraCryptImportSource> sources,
    required ToolboxVeraCryptNameConflictPolicy conflictPolicy,
    List<List<String>> relativeDirectories = const <List<String>>[],
  }) async {
    final trace = transaction.trace;
    trace.event(
      phase: 'import_batch',
      status: 'started',
      data: <String, Object?>{
        'sourceCount': sources.length,
        'directoryCount': relativeDirectories.length,
        'conflictPolicy': conflictPolicy,
      },
    );
    var committed = 0;
    var skipped = 0;
    var cleanupPending = false;
    var sourceIndex = 0;
    Object? failure;
    StackTrace? failureStack;
    try {
      _validateBatch(sources, relativeDirectories);
      final directoryClusters = await _ensureDirectories(
        transaction: transaction,
        rootCluster: parentDirectoryCluster,
        sources: sources,
        relativeDirectories: relativeDirectories,
        onCreated: () => committed++,
      );
      trace.event(
        phase: 'import_directories',
        status: 'completed',
        data: <String, Object?>{'createdCount': directoryClusters.createdCount},
      );
      for (final source in sources) {
        final parent =
            directoryClusters.byPath[_pathKey(source.relativeParentSegments)]!;
        final outcome = await _importSource(
          transaction: transaction,
          parentDirectoryCluster: parent,
          source: source,
          conflictPolicy: conflictPolicy,
        );
        committed += outcome.committed;
        skipped += outcome.skipped;
        cleanupPending = cleanupPending || outcome.cleanupPending;
        sourceIndex++;
      }
      trace.event(
        phase: 'import_batch',
        status: 'completed',
        data: <String, Object?>{
          'committed': committed,
          'skipped': skipped,
          'cleanupPending': cleanupPending,
        },
      );
    } on Object catch (error, stack) {
      failure = error;
      failureStack = stack;
    }
    final cleanupErrors = await _closeSources(sources, trace);
    final partial = ToolboxVeraCryptManagementResult(
      committed: committed,
      skipped: skipped,
      cleanupPending: cleanupPending,
    );
    if (failure != null || cleanupErrors.isNotEmpty) {
      final primary = failure ?? cleanupErrors.first;
      if (committed == 0 && skipped == 0 && cleanupErrors.isEmpty) {
        Error.throwWithStackTrace(primary, failureStack!);
      }
      Error.throwWithStackTrace(
        ToolboxVeraCryptPartialMutationException(
          cause: primary,
          partialResult: primary is ToolboxVeraCryptPartialMutationException
              ? mergeVeraCryptPartialFailure(
                  primary,
                  partial,
                  sourceIndex,
                ).partialResult
              : partial,
          failedSourceIndex: failure == null ? null : sourceIndex,
          cleanupErrors: cleanupErrors,
        ),
        failureStack ?? StackTrace.current,
      );
    }
    return partial;
  }

  Future<List<Object>> _closeSources(
    List<ToolboxVeraCryptImportSource> sources,
    ToolboxVeraCryptManagementTrace trace,
  ) async {
    final failures = <Object>[];
    trace.event(
      phase: 'import_source_cleanup',
      status: 'started',
      data: {'sourceCount': sources.length},
    );
    for (final source in sources) {
      try {
        await source.close();
      } on Object catch (error) {
        failures.add(error);
      }
    }
    trace.event(
      phase: 'import_source_cleanup',
      status: failures.isEmpty ? 'completed' : 'failed',
      data: {'sourceCount': sources.length, 'failureCount': failures.length},
    );
    return failures;
  }

  Future<_DirectoryClusterMap> _ensureDirectories({
    required ToolboxVeraCryptManagementTransaction transaction,
    required int rootCluster,
    required List<ToolboxVeraCryptImportSource> sources,
    required List<List<String>> relativeDirectories,
    required void Function() onCreated,
  }) async {
    final requiredPaths = _collectDirectoryPaths(sources, relativeDirectories);
    transaction.trace.event(
      phase: 'import_directories',
      status: 'planned',
      data: <String, Object?>{'requiredCount': requiredPaths.length},
    );
    final byPath = <String, int>{'': rootCluster};
    var created = 0;
    for (final path in requiredPaths) {
      final parentPath = path.sublist(0, path.length - 1);
      final parentCluster = byPath[_pathKey(parentPath)]!;
      final listing = await transaction.listDirectory(parentCluster);
      final existing = _findByName(listing.entries, path.last);
      if (existing != null) {
        if (!existing.isDirectory ||
            existing.displayName.toUpperCase() != path.last.toUpperCase()) {
          throw const ToolboxVeraCryptFat32Exception(
            ToolboxVeraCryptFat32ErrorCode.nameConflict,
          );
        }
        byPath[_pathKey(path)] = existing.firstCluster;
        transaction.trace.event(
          phase: 'import_directory',
          status: 'reused',
          data: <String, Object?>{'relativeDepth': path.length},
        );
        continue;
      }
      final result = await transaction.createDirectory(
        parentDirectoryCluster: parentCluster,
        name: path.last,
      );
      final entry = result.entry!;
      byPath[_pathKey(path)] = entry.firstCluster;
      created += 1;
      onCreated();
      transaction.trace.event(
        phase: 'import_directory',
        status: 'created',
        data: <String, Object?>{'relativeDepth': path.length},
      );
    }
    return _DirectoryClusterMap(byPath: byPath, createdCount: created);
  }

  Future<ToolboxVeraCryptManagementResult> _importSource({
    required ToolboxVeraCryptManagementTransaction transaction,
    required int parentDirectoryCluster,
    required ToolboxVeraCryptImportSource source,
    required ToolboxVeraCryptNameConflictPolicy conflictPolicy,
  }) async {
    final trace = transaction.trace;
    trace.event(
      phase: 'import_source',
      status: 'started',
      data: <String, Object?>{
        'sourceIndex': source.sourceIndex,
        'sourceBytes': source.size,
      },
    );
    final listing = await transaction.listDirectory(parentDirectoryCluster);
    final existing = _findByName(listing.entries, source.name);
    if (existing == null) {
      trace.event(
        phase: 'import_conflict_resolution',
        status: 'create_new',
        data: <String, Object?>{'sourceIndex': source.sourceIndex},
      );
      final result = await transaction.createFile(
        parentDirectoryCluster: parentDirectoryCluster,
        name: source.name,
        source: source,
      );
      final outcome = _resultForMutation(result.cleanupPending);
      _reportSourceOutcome(trace, source, outcome, 'created');
      return outcome;
    }
    // An 8.3 alias is reserved but does not identify a replacement target.
    final aliasOnly =
        existing.displayName.toUpperCase() != source.name.toUpperCase();
    if (existing.isDirectory ||
        (aliasOnly &&
            conflictPolicy == ToolboxVeraCryptNameConflictPolicy.replace)) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.nameConflict,
      );
    }
    trace.event(
      phase: 'import_conflict_resolution',
      status: 'conflict_detected',
      data: <String, Object?>{
        'sourceIndex': source.sourceIndex,
        'conflictPolicy': conflictPolicy,
      },
    );
    final outcome = switch (conflictPolicy) {
      ToolboxVeraCryptNameConflictPolicy.fail =>
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.nameConflict,
        ),
      ToolboxVeraCryptNameConflictPolicy.skip =>
        const ToolboxVeraCryptManagementResult(
          committed: 0,
          skipped: 1,
          cleanupPending: false,
        ),
      ToolboxVeraCryptNameConflictPolicy.replace => await (() async {
        final result = await transaction.replaceFile(
          entry: existing,
          source: source,
        );
        return _resultForMutation(result.cleanupPending);
      })(),
      ToolboxVeraCryptNameConflictPolicy.keepBoth => await (() async {
        final uniqueName = _keepBothName(source.name, listing.entries);
        final result = await transaction.createFile(
          parentDirectoryCluster: parentDirectoryCluster,
          name: uniqueName,
          source: source,
        );
        return _resultForMutation(result.cleanupPending);
      })(),
    };
    _reportSourceOutcome(
      trace,
      source,
      outcome,
      outcome.skipped > 0 ? 'skipped' : conflictPolicy.name,
    );
    return outcome;
  }

  void _reportSourceOutcome(
    ToolboxVeraCryptManagementTrace trace,
    ToolboxVeraCryptImportSource source,
    ToolboxVeraCryptManagementResult result,
    String outcome,
  ) {
    trace.event(
      phase: 'import_source',
      status: 'completed',
      data: <String, Object?>{
        'sourceIndex': source.sourceIndex,
        'outcome': outcome,
        'committed': result.committed,
        'skipped': result.skipped,
        'cleanupPending': result.cleanupPending,
      },
    );
  }

  ToolboxVeraCryptManagementResult _resultForMutation(bool cleanupPending) =>
      ToolboxVeraCryptManagementResult(
        committed: 1,
        skipped: 0,
        cleanupPending: cleanupPending,
      );

  List<List<String>> _collectDirectoryPaths(
    List<ToolboxVeraCryptImportSource> sources,
    List<List<String>> explicitDirectories,
  ) {
    final byKey = <String, List<String>>{};
    void addPrefixes(List<String> path) {
      for (var length = 1; length <= path.length; length += 1) {
        final prefix = List<String>.unmodifiable(path.sublist(0, length));
        byKey.putIfAbsent(_pathKey(prefix), () => prefix);
      }
    }

    for (final directory in explicitDirectories) {
      addPrefixes(directory);
    }
    for (final source in sources) {
      addPrefixes(source.relativeParentSegments);
    }
    final paths = byKey.values.toList(growable: false)
      ..sort((left, right) => left.length.compareTo(right.length));
    return paths;
  }

  ToolboxVeraCryptFat32Entry? _findByName(
    List<ToolboxVeraCryptFat32Entry> entries,
    String name,
  ) {
    final folded = name.toUpperCase();
    for (final entry in entries) {
      if (entry.displayName.toUpperCase() == folded ||
          entry.name.toUpperCase() == folded) {
        return entry;
      }
    }
    return null;
  }

  String _keepBothName(
    String requested,
    List<ToolboxVeraCryptFat32Entry> entries,
  ) {
    return veracryptAllocateUniqueDisplayName(
      requested,
      entries
          .expand(
            (entry) => [
              entry.displayName.toUpperCase(),
              entry.name.toUpperCase(),
            ],
          )
          .toSet(),
    );
  }

  void _validateBatch(
    List<ToolboxVeraCryptImportSource> sources,
    List<List<String>> directories,
  ) {
    if (sources.length > maximumSources ||
        directories.length > maximumDirectories) {
      throw const FormatException('VeraCrypt import batch is too large.');
    }
    for (final path in directories) {
      if (!path.every(ToolboxVeraCryptImportSource.validComponent)) {
        throw const FormatException('VeraCrypt directory name is invalid.');
      }
    }
  }
}

final class _DirectoryClusterMap {
  const _DirectoryClusterMap({
    required this.byPath,
    required this.createdCount,
  });

  final Map<String, int> byPath;
  final int createdCount;
}

String _pathKey(List<String> segments) =>
    segments.map((segment) => segment.toUpperCase()).join('\u0000');
