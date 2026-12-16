import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../service/veracrypt_contracts.dart'
    show
        ToolboxVeraCryptCancellationToken,
        ToolboxVeraCryptOperationCancelledException;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';

@internal
abstract class VeraCryptFat32Access extends VeraCryptFat32VolumeBase {
  VeraCryptFat32Access({
    required super.session,
    required super.fatType,
    required super.bytesPerSector,
    required super.sectorsPerCluster,
    required super.reservedSectorCount,
    required super.numFats,
    required super.sectorsPerFat,
    required super.rootEntryCount,
    required super.rootDirectorySectors,
    required super.rootCluster,
    required super.clusterCount,
    required super.bytesPerCluster,
    required super.veracryptFatSectorCacheBudgetBytes,
    required super.veracryptMaxFatSectorReadsPerOperation,
    required super.veracryptMaxExtentReadsPerOperation,
    required super.veracryptMaxExtentReadBytes,
  });

  Future<Uint8List> veracryptReadFatSector(
    int sectorIndex, {
    required VeraCryptFatReadBudget budget,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    veracryptEnsureUsable();
    cancellationToken?.throwIfCancelled();
    if (sectorIndex < 0 || sectorIndex >= sectorsPerFat) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.clusterOutOfRange,
      );
    }
    final cached = veracryptFatSectorCache.remove(sectorIndex);
    if (cached != null) {
      veracryptFatSectorCache[sectorIndex] = cached;
      veracryptFatSectorCacheHits += 1;
      return cached;
    }

    budget.recordSectorMiss();
    veracryptFatSectorCacheMisses += 1;
    final offset = fat0Offset + sectorIndex * bytesPerSector;
    final sector = session.hasByteSource
        ? session.readDataAreaBytesSync(
            offsetInDataArea: offset,
            length: bytesPerSector,
          )
        : await session.readDataAreaBytes(
            offsetInDataArea: offset,
            length: bytesPerSector,
          );
    if (veracryptDisposed || session.isClosed) {
      wipeSensitiveListBestEffort(sector);
      throw StateError('VeraCrypt FAT volume is closed');
    }
    if (cancellationToken?.isCancelled ?? false) {
      wipeSensitiveListBestEffort(sector);
      throw const ToolboxVeraCryptOperationCancelledException();
    }
    if (sector.length != bytesPerSector) {
      wipeSensitiveListBestEffort(sector);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'short FAT sector read',
      );
    }
    final concurrentWinner = veracryptFatSectorCache.remove(sectorIndex);
    if (concurrentWinner != null) {
      veracryptFatSectorCache[sectorIndex] = concurrentWinner;
      veracryptFatSectorCacheHits += 1;
      veracryptFatSectorCacheRaceDiscards += 1;
      wipeSensitiveListBestEffort(sector);
      return concurrentWinner;
    }
    while (veracryptFatSectorCache.isNotEmpty &&
        veracryptFatSectorCacheBytes + sector.length >
            veracryptFatSectorCacheBudgetBytes) {
      final oldestKey = veracryptFatSectorCache.keys.first;
      final evicted = veracryptFatSectorCache.remove(oldestKey)!;
      veracryptFatSectorCacheBytes -= evicted.length;
      wipeSensitiveListBestEffort(evicted);
    }
    veracryptFatSectorCache[sectorIndex] = sector;
    veracryptFatSectorCacheBytes += sector.length;
    return sector;
  }

  Future<Uint8List> veracryptReadFatBytes({
    required int offsetInFirstFat,
    required int length,
    required VeraCryptFatReadBudget budget,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final fatByteLength = sectorsPerFat * bytesPerSector;
    if (offsetInFirstFat < 0 ||
        length <= 0 ||
        offsetInFirstFat + length > fatByteLength) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.clusterOutOfRange,
      );
    }
    final output = Uint8List(length);
    var written = 0;
    while (written < length) {
      final absoluteOffset = offsetInFirstFat + written;
      final sectorIndex = absoluteOffset ~/ bytesPerSector;
      final offsetInSector = absoluteOffset % bytesPerSector;
      final sector = await veracryptReadFatSector(
        sectorIndex,
        budget: budget,
        cancellationToken: cancellationToken,
      );
      final copyLength = math.min(
        length - written,
        bytesPerSector - offsetInSector,
      );
      output.setRange(written, written + copyLength, sector, offsetInSector);
      written += copyLength;
    }
    return output;
  }

  /// Reads the FAT entry for [cluster] using the active FAT12/16/32 packing.
  Future<int> veracryptFatEntry(
    int cluster, {
    required VeraCryptFatReadBudget budget,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    cancellationToken?.throwIfCancelled();
    final (offset, length) = switch (fatType) {
      ToolboxVeraCryptFatType.fat12 => (cluster + (cluster ~/ 2), 2),
      ToolboxVeraCryptFatType.fat16 => (cluster * 2, 2),
      ToolboxVeraCryptFatType.fat32 => (cluster * 4, 4),
    };
    final raw = await veracryptReadFatBytes(
      offsetInFirstFat: offset,
      length: length,
      budget: budget,
      cancellationToken: cancellationToken,
    );
    if (raw.length < length) {
      wipeSensitiveListBestEffort(raw);
      throw ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'short FAT read for cluster $cluster',
      );
    }
    try {
      return switch (fatType) {
        ToolboxVeraCryptFatType.fat12 =>
          cluster.isEven
              ? (raw[0] | (raw[1] << 8)) & 0x0fff
              : ((raw[0] | (raw[1] << 8)) >> 4) & 0x0fff,
        ToolboxVeraCryptFatType.fat16 => raw[0] | (raw[1] << 8),
        ToolboxVeraCryptFatType.fat32 =>
          (raw[0] | (raw[1] << 8) | (raw[2] << 16) | (raw[3] << 24)) &
              0x0fffffff,
      };
    } finally {
      wipeSensitiveListBestEffort(raw);
    }
  }

  bool veracryptIsEndOfChain(int entry) {
    final masked = entry & fatType.entryMask;
    return masked >= fatType.endOfChainMin && masked <= fatType.entryMask;
  }

  /// Follows a cluster chain starting at [firstCluster], returning the list of
  /// cluster numbers in walk order. Defensive against cycles and overlong
  /// chains.
  Future<List<int>> veracryptFollowChain(
    int firstCluster, {
    int maxClusters = veracryptMaxFat32ClusterChain,
    bool returnPartialAtLimit = false,
    ToolboxVeraCryptFat32ErrorCode limitErrorCode =
        ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
    required VeraCryptFatReadBudget budget,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    veracryptEnsureUsable();
    cancellationToken?.throwIfCancelled();
    if (maxClusters <= 0 || maxClusters > veracryptMaxFat32ClusterChain) {
      throw ToolboxVeraCryptFat32Exception(limitErrorCode);
    }
    if (firstCluster < 2 || firstCluster - 2 >= clusterCount) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.clusterOutOfRange,
      );
    }
    final chain = <int>[firstCluster];
    final visited = <int>{firstCluster};
    var current = firstCluster;
    while (true) {
      cancellationToken?.throwIfCancelled();
      final next =
          (await veracryptFatEntry(
            current,
            budget: budget,
            cancellationToken: cancellationToken,
          )) &
          fatType.entryMask;
      cancellationToken?.throwIfCancelled();
      if (next == fatType.badClusterValue) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.badCluster,
        );
      }
      if (veracryptIsEndOfChain(next)) {
        return chain;
      }
      if (chain.length >= maxClusters) {
        if (returnPartialAtLimit) {
          return chain;
        }
        throw ToolboxVeraCryptFat32Exception(limitErrorCode);
      }
      if (next < 2 || next - 2 >= clusterCount) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.clusterOutOfRange,
        );
      }
      if (!visited.add(next)) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.fatChainCycle,
        );
      }
      chain.add(next);
      current = next;
    }
  }

  List<VeraCryptFat32ReadExtent> veracryptBuildReadExtents({
    required List<int> chain,
    required int byteLength,
  }) {
    if (byteLength < 0 || byteLength > chain.length * bytesPerCluster) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'declared byte length exceeds cluster-chain capacity',
      );
    }
    final extents = <VeraCryptFat32ReadExtent>[];
    var chainIndex = 0;
    var remaining = byteLength;
    final maxClustersPerRead = math.max(
      1,
      veracryptMaxExtentReadBytes ~/ bytesPerCluster,
    );
    while (chainIndex < chain.length && remaining > 0) {
      var contiguousClusters = 1;
      while (chainIndex + contiguousClusters < chain.length &&
          chain[chainIndex + contiguousClusters] ==
              chain[chainIndex + contiguousClusters - 1] + 1) {
        contiguousClusters += 1;
      }
      var consumedFromRun = 0;
      while (consumedFromRun < contiguousClusters && remaining > 0) {
        final clusterCount = math.min(
          maxClustersPerRead,
          contiguousClusters - consumedFromRun,
        );
        final capacity = clusterCount * bytesPerCluster;
        final extentLength = math.min(capacity, remaining);
        extents.add(
          VeraCryptFat32ReadExtent(
            firstCluster: chain[chainIndex + consumedFromRun],
            clusterCount: clusterCount,
            byteLength: extentLength,
          ),
        );
        if (extents.length > veracryptMaxExtentReadsPerOperation) {
          throw const ToolboxVeraCryptFat32Exception(
            ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
            'fragmented FAT extent-read work budget exceeded',
          );
        }
        consumedFromRun += clusterCount;
        remaining -= extentLength;
      }
      chainIndex += contiguousClusters;
    }
    if (remaining != 0) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'cluster chain ended before the declared byte length',
      );
    }
    return extents;
  }

  Future<Uint8List> veracryptReadExtent(
    VeraCryptFat32ReadExtent extent, {
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    veracryptEnsureUsable();
    cancellationToken?.throwIfCancelled();
    if (extent.clusterCount <= 0 ||
        extent.byteLength <= 0 ||
        extent.byteLength > extent.clusterCount * bytesPerCluster) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'invalid FAT read extent',
      );
    }
    final offset = clusterToDataAreaOffset(extent.firstCluster);
    if (offset < 0 ||
        offset + extent.byteLength > session.encryptedAreaLength) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.clusterOutOfRange,
      );
    }
    final Uint8List chunk;
    try {
      chunk = session.hasByteSource
          ? session.readDataAreaBytesSync(
              offsetInDataArea: offset,
              length: extent.byteLength,
            )
          : await session.readDataAreaBytes(
              offsetInDataArea: offset,
              length: extent.byteLength,
            );
    } on ToolboxVeraCryptFat32Exception {
      rethrow;
    } on Object {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'failed to read FAT data extent',
      );
    }
    if (veracryptDisposed || session.isClosed) {
      wipeSensitiveListBestEffort(chunk);
      throw StateError('VeraCrypt FAT volume is closed');
    }
    if (cancellationToken?.isCancelled ?? false) {
      wipeSensitiveListBestEffort(chunk);
      throw const ToolboxVeraCryptOperationCancelledException();
    }
    if (chunk.length != extent.byteLength) {
      wipeSensitiveListBestEffort(chunk);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'short FAT data extent read',
      );
    }
    veracryptDataExtentReads += 1;
    return chunk;
  }

  Future<void> veracryptCopyExtentsInto({
    required List<VeraCryptFat32ReadExtent> extents,
    required Uint8List output,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    var written = 0;
    try {
      for (final extent in extents) {
        cancellationToken?.throwIfCancelled();
        final chunk = await veracryptReadExtent(
          extent,
          cancellationToken: cancellationToken,
        );
        try {
          output.setRange(written, written + chunk.length, chunk);
          written += chunk.length;
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
      if (written != output.length) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
          'FAT data extents ended before the declared length',
        );
      }
    } on Object {
      wipeSensitiveListBestEffort(output);
      rethrow;
    }
  }

  /// Lists the contents of the directory whose first cluster is [dirCluster].
  /// Pass [rootCluster] to list the root. For FAT12/16, [rootCluster] is 0 and
  /// maps to the fixed root-directory area outside the cluster region.
}
