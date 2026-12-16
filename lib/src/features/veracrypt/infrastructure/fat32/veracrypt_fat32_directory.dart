import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../service/veracrypt_contracts.dart'
    show
        ToolboxVeraCryptCancellationToken,
        ToolboxVeraCryptOperationCancelledException;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';

class _FatLfnState {
  final List<String> parts = <String>[];
  final List<int> slotOffsets = <int>[];
  int checksum = 0;
  int expectedOrdinal = 0;
  bool sequenceValid = false;

  void reset() {
    parts.clear();
    slotOffsets.clear();
    checksum = 0;
    expectedOrdinal = 0;
    sequenceValid = false;
  }
}

class _FatDirectoryImage {
  const _FatDirectoryImage({required this.bytes, required this.slotOffsets});

  final Uint8List bytes;
  final List<int> slotOffsets;
}

@internal
mixin VeraCryptFat32Directory on VeraCryptFat32Access {
  Future<ToolboxVeraCryptFat32DirectoryResult> listDirectory({
    required int dirCluster,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    veracryptEnsureUsable();
    cancellationToken?.throwIfCancelled();
    final image = _isFixedRootDirectory(dirCluster)
        ? await _readFixedRootDirectoryImage(
            cancellationToken: cancellationToken,
          )
        : await _readClusterChainImage(
            dirCluster,
            cancellationToken: cancellationToken,
          );
    final bytes = image.bytes;
    try {
      cancellationToken?.throwIfCancelled();
      final entries = _parseDirectoryBytes(
        bytes,
        directoryCluster: dirCluster,
        slotOffsets: image.slotOffsets,
      );
      return ToolboxVeraCryptFat32DirectoryResult(
        entries: entries,
        notes: const <String>[
          'toolbox.crypto.veracrypt.fs.note.directory_access',
        ],
      );
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  bool _isFixedRootDirectory(int dirCluster) {
    return fatType != ToolboxVeraCryptFatType.fat32 &&
        dirCluster == rootCluster;
  }

  Future<_FatDirectoryImage> _readFixedRootDirectoryImage({
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final length = rootEntryCount * 32;
    if (length > veracryptMaxFat32DirectoryBytes) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
      );
    }
    cancellationToken?.throwIfCancelled();
    final chunk = session.hasByteSource
        ? session.readDataAreaBytesSync(
            offsetInDataArea: rootDirectoryOffset,
            length: length,
          )
        : await session.readDataAreaBytes(
            offsetInDataArea: rootDirectoryOffset,
            length: length,
          );
    if (veracryptDisposed || session.isClosed) {
      wipeSensitiveListBestEffort(chunk);
      throw StateError('VeraCrypt FAT volume is closed');
    }
    if (cancellationToken?.isCancelled ?? false) {
      wipeSensitiveListBestEffort(chunk);
      throw const ToolboxVeraCryptOperationCancelledException();
    }
    if (chunk.length != length) {
      wipeSensitiveListBestEffort(chunk);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
      );
    }
    final slotOffsets = <int>[
      for (var offset = 0; offset < length; offset += 32)
        rootDirectoryOffset + offset,
    ];
    return _FatDirectoryImage(bytes: chunk, slotOffsets: slotOffsets);
  }

  Future<_FatDirectoryImage> _readClusterChainImage(
    int firstCluster, {
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final maxBytes = veracryptMaxFat32DirectoryBytes;
    if (bytesPerCluster > maxBytes) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
      );
    }
    final maxClustersForDirectory = math.min(
      veracryptMaxFat32ClusterChain,
      maxBytes ~/ bytesPerCluster,
    );
    final chain = await veracryptFollowChain(
      firstCluster,
      maxClusters: maxClustersForDirectory,
      limitErrorCode: ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
      budget: VeraCryptFatReadBudget(veracryptMaxFatSectorReadsPerOperation),
      cancellationToken: cancellationToken,
    );
    final out = Uint8List(chain.length * bytesPerCluster);
    final extents = veracryptBuildReadExtents(
      chain: chain,
      byteLength: out.length,
    );
    await veracryptCopyExtentsInto(
      extents: extents,
      output: out,
      cancellationToken: cancellationToken,
    );
    final slotOffsets = <int>[];
    for (final cluster in chain) {
      final clusterOffset = clusterToDataAreaOffset(cluster);
      for (var offset = 0; offset < bytesPerCluster; offset += 32) {
        slotOffsets.add(clusterOffset + offset);
      }
    }
    return _FatDirectoryImage(bytes: out, slotOffsets: slotOffsets);
  }

  List<ToolboxVeraCryptFat32Entry> _parseDirectoryBytes(
    Uint8List bytes, {
    required int directoryCluster,
    required List<int> slotOffsets,
  }) {
    final entries = <ToolboxVeraCryptFat32Entry>[];
    final lfn = _FatLfnState();
    final maxEntries = veracryptMaxFat32DirectoryEntries;
    for (
      var offset = 0;
      offset + 32 <= bytes.length && entries.length < maxEntries;
      offset += 32
    ) {
      final first = bytes[offset];
      if (first == 0x00) {
        // End-of-directory marker; no further entries exist.
        break;
      }
      if (first == 0xe5) {
        lfn.reset();
        continue;
      }
      final slotIndex = offset ~/ 32;
      final physicalOffset = slotIndex < slotOffsets.length
          ? slotOffsets[slotIndex]
          : null;
      final attr = bytes[offset + 11];
      if (attr == 0x0f) {
        _consumeLfnSlot(bytes, offset, lfn, physicalOffset);
        continue;
      }
      final entry = _parseDirectoryEntry(
        bytes,
        offset,
        attr,
        lfn,
        directoryCluster: directoryCluster,
        physicalOffset: physicalOffset,
      );
      if (entry != null) {
        entries.add(entry);
      }
    }
    if (entries.length >= maxEntries) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
      );
    }
    return entries;
  }

  void _consumeLfnSlot(
    Uint8List bytes,
    int offset,
    _FatLfnState state,
    int? physicalOffset,
  ) {
    final first = bytes[offset];
    final ordinal = first & 0x1f;
    final isLastLongEntry = (first & 0x40) != 0;
    final slotChecksum = bytes[offset + 13] & 0xff;
    if (ordinal == 0 || ordinal > veracryptMaxFat32LongFileNameSlots) {
      state.reset();
      return;
    }
    if (isLastLongEntry) {
      state.reset();
      state
        ..checksum = slotChecksum
        ..expectedOrdinal = ordinal
        ..sequenceValid = true;
    } else if (!state.sequenceValid ||
        state.parts.isEmpty ||
        slotChecksum != state.checksum ||
        ordinal != state.expectedOrdinal - 1) {
      state.reset();
      return;
    }
    state.parts.insert(0, _decodeLfnEntry(bytes, offset));
    if (physicalOffset != null) {
      state.slotOffsets.add(physicalOffset);
    }
    state.expectedOrdinal = ordinal;
  }

  ToolboxVeraCryptFat32Entry? _parseDirectoryEntry(
    Uint8List bytes,
    int offset,
    int attributes,
    _FatLfnState lfn, {
    required int directoryCluster,
    required int? physicalOffset,
  }) {
    if ((attributes & 0x08) != 0) {
      lfn.reset();
      return null;
    }
    final name = _decodeShortName(bytes, offset);
    if (name.isEmpty || name == '.' || name == '..') {
      lfn.reset();
      return null;
    }
    final lfnComplete =
        lfn.sequenceValid &&
        lfn.parts.isNotEmpty &&
        lfn.expectedOrdinal == 1 &&
        lfn.checksum == _shortNameChecksum(bytes, offset);
    if (!lfnComplete) {
      lfn.reset();
    }
    final firstClusterHigh = bytes[offset + 20] | (bytes[offset + 21] << 8);
    final firstClusterLow = bytes[offset + 26] | (bytes[offset + 27] << 8);
    final firstCluster = fatType == ToolboxVeraCryptFatType.fat32
        ? (firstClusterHigh << 16) | firstClusterLow
        : firstClusterLow;
    final size =
        bytes[offset + 28] |
        (bytes[offset + 29] << 8) |
        (bytes[offset + 30] << 16) |
        (bytes[offset + 31] << 24);
    final longName = _joinLfn(lfn.parts);
    final location = physicalOffset == null
        ? null
        : ToolboxVeraCryptFat32EntryLocation(
            directoryCluster: directoryCluster,
            shortEntryOffset: physicalOffset,
            slotOffsets: <int>[...lfn.slotOffsets, physicalOffset],
          );
    lfn.reset();
    final isDirectory = (attributes & 0x10) != 0;
    return ToolboxVeraCryptFat32Entry(
      name: name,
      longName: longName,
      isDirectory: isDirectory,
      size: isDirectory ? 0 : size,
      firstCluster: firstCluster,
      attributes: attributes,
      location: location,
    );
  }

  /// FAT32 long-file-name checksum over the 11-byte 8.3 field at [offset].
  /// Algorithm per Microsoft FAT spec (the same one VeraCrypt's keyfile code is
  /// unrelated to; this is the directory-entry LFN checksum).
  int _shortNameChecksum(Uint8List bytes, int offset) {
    var sum = 0;
    for (var i = 0; i < 11; i += 1) {
      // (sum >> 1) + (sum << 7) on 8 bits; the & 0xff keeps it in a byte.
      sum = (((sum & 1) << 7) | (sum >> 1)) + bytes[offset + i];
      sum &= 0xff;
    }
    return sum;
  }

  String _decodeShortName(Uint8List bytes, int offset) {
    final nameBytes = bytes.sublist(offset, offset + 8);
    final extBytes = bytes.sublist(offset + 8, offset + 11);
    // Offset +12 is the NT/Reserved "case info" byte. Bit 0x08 = base name
    // lowercased, bit 0x10 = extension lowercased. Only meaningful for NT-generated
    // volumes; ignored when a long name is present (LFN path is authoritative).
    final caseInfo = bytes[offset + 12];
    final baseLower = (caseInfo & 0x08) != 0;
    final extLower = (caseInfo & 0x10) != 0;
    String trimTrailing(Uint8List region) {
      final cut = region.indexWhere((b) => b == 0x20);
      final end = cut < 0 ? region.length : cut;
      return String.fromCharCodes(
        region.sublist(0, end).where((b) => b != 0).toList(growable: false),
      );
    }

    final base = trimTrailing(nameBytes);
    final ext = trimTrailing(extBytes);
    if (base.isEmpty) {
      return '';
    }
    final baseFinal = baseLower ? base.toLowerCase() : base;
    final extFinal = ext.isEmpty ? '' : (extLower ? ext.toLowerCase() : ext);
    return extFinal.isEmpty ? baseFinal : '$baseFinal.$extFinal';
  }

  String _decodeLfnEntry(Uint8List bytes, int offset) {
    // LFN entry layout: chars at [1..5], [14..17], [28..31], each 2 bytes LE.
    int readChar(int pos) {
      return bytes[pos] | (bytes[pos + 1] << 8);
    }

    final units = <int>[];
    for (var i = 1; i <= 9; i += 2) {
      final ch = readChar(offset + i);
      if (ch == 0 || ch == 0xffff) {
        return String.fromCharCodes(units);
      }
      units.add(ch);
    }
    for (var i = 14; i <= 24; i += 2) {
      final ch = readChar(offset + i);
      if (ch == 0 || ch == 0xffff) {
        return String.fromCharCodes(units);
      }
      units.add(ch);
    }
    for (var i = 28; i <= 30; i += 2) {
      final ch = readChar(offset + i);
      if (ch == 0 || ch == 0xffff) {
        return String.fromCharCodes(units);
      }
      units.add(ch);
    }
    return String.fromCharCodes(units);
  }

  String _joinLfn(List<String> parts) {
    if (parts.isEmpty) {
      return '';
    }
    final joined = parts.join();
    // Strip trailing 0/0xffff sentinels that may survive concatenation.
    final normalized = joined.replaceAll(RegExp(r'[\x00\uffff]'), '');
    return normalized.length > veracryptMaxFat32LongFileNameUnits
        ? ''
        : normalized;
  }

  /// Reads up to [veracryptMaxFat32ReadBytes] bytes of the file
  /// described by [entry]. If the file is larger, the result is truncated and
}
