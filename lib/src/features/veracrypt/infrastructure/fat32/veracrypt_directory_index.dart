import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_volume.dart';

final class ToolboxVeraCryptDirectoryIndexNode {
  const ToolboxVeraCryptDirectoryIndexNode({
    required this.pathSegments,
    required this.directoryCluster,
    required this.entry,
  });

  final List<String> pathSegments;
  final int directoryCluster;
  final ToolboxVeraCryptFat32Entry? entry;

  bool get isRoot => entry == null;
}

/// Unlock-time, metadata-only FAT directory index.
///
/// File bodies never enter the index. Canonical path and directory-cluster
/// maps provide constant-time lookup while the existing FAT parser continues
/// to enforce per-directory, cluster-chain, and byte budgets.
final class ToolboxVeraCryptDirectoryIndex {
  ToolboxVeraCryptDirectoryIndex._({
    required this._entriesByPath,
    required this._childrenByCluster,
    required this._directoriesByCluster,
  });

  static const int maximumIndexedEntries = 65536;
  static const int maximumDirectoryDepth = 64;

  final Map<String, ToolboxVeraCryptFat32Entry> _entriesByPath;
  final Map<int, List<ToolboxVeraCryptFat32Entry>> _childrenByCluster;
  final Map<int, ToolboxVeraCryptDirectoryIndexNode> _directoriesByCluster;

  int get entryCount => _entriesByPath.length;
  int get directoryCount => _directoriesByCluster.length;
  List<ToolboxVeraCryptDirectoryIndexNode> get directories {
    final nodes = _directoriesByCluster.values.toList(growable: false)
      ..sort((left, right) {
        final depth = left.pathSegments.length.compareTo(
          right.pathSegments.length,
        );
        return depth != 0
            ? depth
            : _canonicalPath(left.pathSegments)
                  .compareTo(_canonicalPath(right.pathSegments));
      });
    return List.unmodifiable(nodes);
  }

  static Future<ToolboxVeraCryptDirectoryIndex> build({
    required ToolboxVeraCryptFat32Volume volume,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final entriesByPath = <String, ToolboxVeraCryptFat32Entry>{};
    final childrenByCluster = <int, List<ToolboxVeraCryptFat32Entry>>{};
    final directoriesByCluster = <int, ToolboxVeraCryptDirectoryIndexNode>{};
    final pending = <ToolboxVeraCryptDirectoryIndexNode>[
      ToolboxVeraCryptDirectoryIndexNode(
        pathSegments: const <String>[],
        directoryCluster: volume.rootCluster,
        entry: null,
      ),
    ];
    final visitedClusters = <int>{};
    while (pending.isNotEmpty) {
      cancellationToken?.throwIfCancelled();
      final node = pending.removeLast();
      if (!visitedClusters.add(node.directoryCluster)) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.fatChainCycle,
          'directory graph contains a repeated cluster',
        );
      }
      directoriesByCluster[node.directoryCluster] = node;
      final listing = await volume.listDirectory(
        dirCluster: node.directoryCluster,
        cancellationToken: cancellationToken,
      );
      if (entriesByPath.length + listing.entries.length >
          maximumIndexedEntries) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
          'directory index exceeds the global entry budget',
        );
      }
      childrenByCluster[node.directoryCluster] = List.unmodifiable(
        listing.entries,
      );
      _indexChildren(
        node: node,
        entries: listing.entries,
        entriesByPath: entriesByPath,
        pending: pending,
      );
    }
    return ToolboxVeraCryptDirectoryIndex._(
      entriesByPath: Map.unmodifiable(entriesByPath),
      childrenByCluster: Map.unmodifiable(childrenByCluster),
      directoriesByCluster: Map.unmodifiable(directoriesByCluster),
    );
  }

  void checkPlacement(
    int parent, {
    bool directory = false,
    ToolboxVeraCryptFat32Entry? moving,
  }) {
    const tooLarge = ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
    );
    final destination = directoryByCluster(parent);
    if (destination == null ||
        (moving == null && entryCount >= maximumIndexedEntries) ||
        childrenOfCluster(parent).length >= veracryptMaxFat32DirectoryEntries) {
      throw tooLarge;
    }
    if (!directory && moving?.isDirectory != true) return;
    final depth = destination.pathSegments.length + 1;
    if (depth > maximumDirectoryDepth) throw tooLarge;
    if (moving == null) return;
    final source = directoryByCluster(moving.firstCluster);
    if (source == null) throw tooLarge;
    final prefix = '${_canonicalPath(source.pathSegments)}\u0000';
    for (final node in _directoriesByCluster.values) {
      if (node.pathSegments.length - source.pathSegments.length + depth >
              maximumDirectoryDepth &&
          _canonicalPath(node.pathSegments).startsWith(prefix)) {
        throw tooLarge;
      }
    }
  }

  List<ToolboxVeraCryptFat32Entry> childrenOfCluster(int directoryCluster) {
    final children = _childrenByCluster[directoryCluster];
    if (children == null) {
      throw ArgumentError.value(directoryCluster, 'directoryCluster');
    }
    return children;
  }

  ToolboxVeraCryptFat32Entry? find(List<String> pathSegments) {
    if (pathSegments.isEmpty) {
      return null;
    }
    return _entriesByPath[_canonicalPath(pathSegments)];
  }

  ToolboxVeraCryptDirectoryIndexNode? directoryByCluster(int cluster) =>
      _directoriesByCluster[cluster];

  List<int> clusterPathFor(ToolboxVeraCryptDirectoryIndexNode node) {
    final root = _directoriesByCluster.values.firstWhere((item) => item.isRoot);
    final clusters = <int>[root.directoryCluster];
    final path = <String>[];
    for (final segment in node.pathSegments) {
      path.add(segment);
      final entry = find(path);
      if (entry == null || !entry.isDirectory) {
        throw StateError('VeraCrypt directory index path is inconsistent.');
      }
      clusters.add(entry.firstCluster);
    }
    return clusters;
  }
}

void _indexChildren({
  required ToolboxVeraCryptDirectoryIndexNode node,
  required List<ToolboxVeraCryptFat32Entry> entries,
  required Map<String, ToolboxVeraCryptFat32Entry> entriesByPath,
  required List<ToolboxVeraCryptDirectoryIndexNode> pending,
}) {
  for (final entry in entries) {
    final pathSegments = <String>[...node.pathSegments, entry.displayName];
    final key = _canonicalPath(pathSegments);
    if (entriesByPath.containsKey(key)) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
        'FAT directory contains a canonical path collision',
      );
    }
    entriesByPath[key] = entry;
    if (!entry.isDirectory) {
      continue;
    }
    if (pathSegments.length >
            ToolboxVeraCryptDirectoryIndex.maximumDirectoryDepth ||
        entry.firstCluster < 2 ||
        entry.firstCluster > veracryptMaxFat32ClusterCount + 1) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
      );
    }
    pending.add(
      ToolboxVeraCryptDirectoryIndexNode(
        pathSegments: List.unmodifiable(pathSegments),
        directoryCluster: entry.firstCluster,
        entry: entry,
      ),
    );
  }
}

String _canonicalPath(List<String> pathSegments) =>
    pathSegments.map((segment) => segment.toUpperCase()).join('\u0000');
