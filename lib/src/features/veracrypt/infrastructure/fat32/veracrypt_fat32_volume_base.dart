import 'dart:async';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import 'veracrypt_data_area_session.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';

class VeraCryptFatDigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _digest;

  crypto.Digest get digest => _digest!;

  @override
  void add(crypto.Digest data) {
    _digest = data;
  }

  @override
  void close() {}
}

class VeraCryptFatReadBudget {
  VeraCryptFatReadBudget(this.maxSectorMisses);

  final int maxSectorMisses;
  int sectorMisses = 0;

  void recordSectorMiss() {
    sectorMisses += 1;
    if (sectorMisses > maxSectorMisses) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
        'FAT sector-read work budget exceeded',
      );
    }
  }
}

class VeraCryptFat32ReadExtent {
  const VeraCryptFat32ReadExtent({
    required this.firstCluster,
    required this.clusterCount,
    required this.byteLength,
  });

  final int firstCluster;
  final int clusterCount;
  final int byteLength;
}

/// FAT volume view over an unlocked VeraCrypt session.
///
/// The volume reads sectors/clusters through the parent session's
/// decrypt-on-read primitives. Writable sessions may also overwrite existing
/// file content without resizing the file or allocating clusters. FAT12/16 use
/// the fixed root-directory area, while FAT32 uses the root cluster from the
/// BPB. FAT chain following, long file name (LFN) reconstruction and directory
/// traversal are bounded by the VeraCrypt policy limits to prevent damaged or
/// hostile containers from consuming unbounded CPU or memory.

abstract class VeraCryptFat32VolumeBase {
  /// Plaintext FAT-sector cache budget. A 64 KiB bound holds 128 512-byte
  /// sectors or 16 4-KiB sectors, enough for sequential chains without keeping
  /// a large plaintext FAT resident on low-memory devices.
  static const int defaultFatSectorCacheBudgetBytes = 64 * 1024;

  /// Maximum cache misses permitted while resolving one chain. Sequential
  /// FAT32 chains cover up to 524,288 entries within this budget at 512-byte
  /// sectors; deliberately scattered chains fail closed before causing tens of
  /// thousands of random reads and XTS decryptions.
  static const int defaultMaxFatSectorReadsPerOperation = 4096;

  /// Maximum physical extents read for a single directory/file operation.
  static const int defaultMaxExtentReadsPerOperation = 8192;

  /// Maximum plaintext allocation used for one coalesced extent read.
  static const int defaultMaxExtentReadBytes = 1024 * 1024;

  VeraCryptFat32VolumeBase({
    required this.session,
    required this.fatType,
    required this.bytesPerSector,
    required this.sectorsPerCluster,
    required this.reservedSectorCount,
    required this.numFats,
    required this.sectorsPerFat,
    required this.rootEntryCount,
    required this.rootDirectorySectors,
    required this.rootCluster,
    required this.clusterCount,
    required this.bytesPerCluster,
    required this.veracryptFatSectorCacheBudgetBytes,
    required this.veracryptMaxFatSectorReadsPerOperation,
    required this.veracryptMaxExtentReadsPerOperation,
    required this.veracryptMaxExtentReadBytes,
  });

  final VeraCryptDataAreaSession session;
  final ToolboxVeraCryptFatType fatType;
  final int bytesPerSector;
  final int sectorsPerCluster;
  final int reservedSectorCount;
  final int numFats;
  final int sectorsPerFat;
  final int rootEntryCount;
  final int rootDirectorySectors;
  final int rootCluster;
  final int clusterCount;
  final int bytesPerCluster;
  final int veracryptFatSectorCacheBudgetBytes;
  final int veracryptMaxFatSectorReadsPerOperation;
  final int veracryptMaxExtentReadsPerOperation;
  final int veracryptMaxExtentReadBytes;
  final Map<int, Uint8List> veracryptFatSectorCache = <int, Uint8List>{};
  int veracryptFatSectorCacheBytes = 0;
  int veracryptFatSectorCacheHits = 0;
  int veracryptFatSectorCacheMisses = 0;
  int veracryptFatSectorCacheRaceDiscards = 0;
  int veracryptDataExtentReads = 0;
  bool veracryptDisposed = false;
  Future<void> _veracryptMutationTail = Future<void>.value();
  bool _writeIndeterminate = false;

  /// Overridden by the integrity scanner; runs inside the mutation lock.
  Future<void> veracryptValidateForMutation();

  void veracryptMarkWriteIndeterminate() {
    _writeIndeterminate = true;
    veracryptInvalidateFatCache();
  }

  Future<ToolboxVeraCryptDataWriteResult> veracryptWriteDataAreaBytes({
    required int offsetInDataArea,
    required Uint8List bytes,
  }) async {
    veracryptRequireDeterminateWrites();
    try {
      return await session.writeDataAreaBytes(
        offsetInDataArea: offsetInDataArea,
        bytes: bytes,
      );
    } on Object {
      // A failed flush can follow a successful write. Never issue compensating
      // writes or recycle clusters until a separate recovery verifies them.
      veracryptMarkWriteIndeterminate();
      rethrow;
    }
  }

  void veracryptRequireDeterminateWrites() {
    if (_writeIndeterminate) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
        'write outcome is unknown; reopen read-only for recovery',
      );
    }
  }

  @visibleForTesting
  int get fatSectorCacheBytesForTesting => veracryptFatSectorCacheBytes;

  @visibleForTesting
  int get fatSectorCacheEntryCountForTesting => veracryptFatSectorCache.length;

  @visibleForTesting
  int get fatSectorCacheHitsForTesting => veracryptFatSectorCacheHits;

  @visibleForTesting
  int get fatSectorCacheMissesForTesting => veracryptFatSectorCacheMisses;

  @visibleForTesting
  int get fatSectorCacheRaceDiscardsForTesting =>
      veracryptFatSectorCacheRaceDiscards;

  @visibleForTesting
  int get dataExtentReadsForTesting => veracryptDataExtentReads;

  @visibleForTesting
  List<Uint8List> get cachedFatSectorsForTesting =>
      List<Uint8List>.unmodifiable(veracryptFatSectorCache.values);

  /// Backward-compatible FAT32 BPB field exposure. FAT12/16 return 0 because
  /// their BPB stores the value in the 16-bit sectors-per-FAT field.
  int get sectorsPerFat32 =>
      fatType == ToolboxVeraCryptFatType.fat32 ? sectorsPerFat : 0;

  /// Offset (within the FAT volume / encrypted data area) where the first
  /// FAT begins.
  int get fat0Offset => reservedSectorCount * bytesPerSector;

  /// Offset of the fixed root directory area used by FAT12/16.
  int get rootDirectoryOffset =>
      (reservedSectorCount + numFats * sectorsPerFat) * bytesPerSector;

  /// Offset where the cluster region begins (cluster 2 lives here).
  int get clusterRegionOffset =>
      (reservedSectorCount + numFats * sectorsPerFat + rootDirectorySectors) *
      bytesPerSector;

  /// Converts a cluster number to its byte offset within the data area.
  int clusterToDataAreaOffset(int cluster) {
    return clusterRegionOffset + (cluster - 2) * bytesPerCluster;
  }

  bool get isWritable => session.isWritable;

  Future<T> veracryptSerializeMutation<T>(Future<T> Function() action) {
    final previous = _veracryptMutationTail;
    final finished = Completer<void>();
    _veracryptMutationTail = finished.future;
    try {
      return session.veracryptRunLifecycleScope(() async {
        await previous;
        try {
          veracryptEnsureUsable();
          if (!session.isWritable) {
            throw StateError('VeraCrypt FAT volume is read-only');
          }
          veracryptRequireDeterminateWrites();
          await veracryptValidateForMutation();
          try {
            return await action();
          } on Object {
            veracryptRequireDeterminateWrites();
            rethrow;
          }
        } finally {
          finished.complete();
        }
      });
    } on Object {
      if (!finished.isCompleted) {
        finished.complete();
      }
      rethrow;
    }
  }

  void veracryptInvalidateFatCache() {
    for (final sector in veracryptFatSectorCache.values) {
      wipeSensitiveListBestEffort(sector);
    }
    veracryptFatSectorCache.clear();
    veracryptFatSectorCacheBytes = 0;
  }

  void veracryptEnsureUsable() {
    if (veracryptDisposed) {
      throw StateError('VeraCrypt FAT volume is closed');
    }
    session.veracryptEnsureLifecycleAccess();
  }

  void veracryptDisposeFromSession() {
    if (veracryptDisposed) {
      return;
    }
    veracryptDisposed = true;
    veracryptInvalidateFatCache();
  }
}
