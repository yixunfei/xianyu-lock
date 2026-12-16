import 'dart:typed_data';

import 'veracrypt_fat32_entries.dart';

/// Returns an owned plaintext chunk. The mutation consumes and overwrites the
/// returned buffer before requesting the next chunk; callers must return a
/// fresh buffer for every invocation.
typedef ToolboxVeraCryptFat32ChunkReader = Future<Uint8List> Function(
  int offset,
  int length,
);

enum ToolboxVeraCryptSessionStatus {
  resourceLimited,
  success,
  missingHeader,
  missingMaterial,
  invalidPim,
  unsupportedMaterial,
  unlockFailed,
}

/// Outcome of a low-level encrypted data-area write.
class ToolboxVeraCryptDataWriteResult {
  const ToolboxVeraCryptDataWriteResult({
    required this.offsetInDataArea,
    required this.bytesWritten,
    required this.sectorSize,
    required this.sectorStart,
    required this.sectorCount,
  });

  final int offsetInDataArea;
  final int bytesWritten;
  final int sectorSize;
  final int sectorStart;
  final int sectorCount;
}

enum ToolboxVeraCryptFat32MutationKind { replace, create, rename, move, delete }

class ToolboxVeraCryptFat32MutationResult {
  const ToolboxVeraCryptFat32MutationResult({
    required this.kind,
    required this.committed,
    required this.bytesWritten,
    required this.allocatedClusters,
    required this.releasedClusters,
    required this.sha256,
    this.entry,
    this.cleanupPending = false,
  });

  final ToolboxVeraCryptFat32MutationKind kind;
  final bool committed;
  final int bytesWritten;
  final int allocatedClusters;
  final int releasedClusters;
  final String sha256;
  final ToolboxVeraCryptFat32Entry? entry;

  /// True when the new directory entry is committed but best-effort cleanup of
  /// the previous cluster chain could not be completed. The file remains
  /// readable; a later repair pass may reclaim leaked clusters.
  final bool cleanupPending;
}

enum ToolboxVeraCryptFatType { fat12, fat16, fat32 }

extension ToolboxVeraCryptFatTypeInfo on ToolboxVeraCryptFatType {
  int get entryMask {
    return switch (this) {
      ToolboxVeraCryptFatType.fat12 => 0x0fff,
      ToolboxVeraCryptFatType.fat16 => 0xffff,
      ToolboxVeraCryptFatType.fat32 => 0x0fffffff,
    };
  }

  int get endOfChainMin {
    return switch (this) {
      ToolboxVeraCryptFatType.fat12 => 0x0ff8,
      ToolboxVeraCryptFatType.fat16 => 0xfff8,
      ToolboxVeraCryptFatType.fat32 => 0x0ffffff8,
    };
  }

  int get badClusterValue {
    return switch (this) {
      ToolboxVeraCryptFatType.fat12 => 0x0ff7,
      ToolboxVeraCryptFatType.fat16 => 0xfff7,
      ToolboxVeraCryptFatType.fat32 => 0x0ffffff7,
    };
  }
}

extension ToolboxVeraCryptSessionStatusInfo on ToolboxVeraCryptSessionStatus {
  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptSessionStatus.resourceLimited =>
        'toolbox.crypto.veracrypt.note.resource_limited',
      ToolboxVeraCryptSessionStatus.success =>
        'toolbox.crypto.veracrypt.session_status_success',
      ToolboxVeraCryptSessionStatus.missingHeader =>
        'toolbox.crypto.veracrypt.session_status_missing_header',
      ToolboxVeraCryptSessionStatus.missingMaterial =>
        'toolbox.crypto.veracrypt.session_status_missing_material',
      ToolboxVeraCryptSessionStatus.invalidPim =>
        'toolbox.crypto.veracrypt.session_status_invalid_pim',
      ToolboxVeraCryptSessionStatus.unsupportedMaterial =>
        'toolbox.crypto.veracrypt.session_status_unsupported_material',
      ToolboxVeraCryptSessionStatus.unlockFailed =>
        'toolbox.crypto.veracrypt.session_status_unlock_failed',
    };
  }
}

/// A stateful session over an unlocked VeraCrypt container.
///
/// The session retains either an open [RandomAccessFile] (on-disk containers)
/// or an in-memory byte buffer (test containers), plus the data-area master
/// key. It exposes byte-range read primitives and, when explicitly opened as
/// writable, bounded write primitives. FAT32 structure is handled by
/// [ToolboxVeraCryptFat32Volume]. Master key material is never returned to
