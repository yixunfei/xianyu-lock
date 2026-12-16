import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import '../service/veracrypt_policy.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_directory.dart';
import 'veracrypt_fat32_entries.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';
import 'veracrypt_fat_mutation_primitives.dart';
import 'veracrypt_fat_name.dart';
import 'veracrypt_fat_integrity.dart';

class _MutableDirectoryImage {
  const _MutableDirectoryImage({
    required this.bytes,
    required this.slotOffsets,
    required this.chain,
  });

  final Uint8List bytes;
  final List<int> slotOffsets;
  final List<int> chain;
}

@internal
final class VeraCryptFatDirectorySlotReservation {
  const VeraCryptFatDirectorySlotReservation({
    required this.slots,
    this.appendedClusters = const <int>[],
    this.previousLastCluster,
  });

  final List<int> slots;
  final List<int> appendedClusters;
  final int? previousLastCluster;
}

@internal
mixin VeraCryptFatDirectoryMutation
    on
        VeraCryptFat32Access,
        VeraCryptFat32Directory,
        VeraCryptFatIntegrity,
        VeraCryptFatMutationPrimitives {
  Future<VeraCryptFatDirectorySlotReservation> veracryptAllocateDirectorySlots(
    int directoryCluster,
    int count,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    // A stale directory cluster can now belong to a regular file. Only the
    // rooted graph freshly scanned under the mutation lock grants authority.
    if (!veracryptVerifiedParents.containsKey(directoryCluster)) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.entryChanged,
        'mutation target is no longer a reachable directory',
      );
    }
    final image = await _readMutableDirectoryImage(
      directoryCluster,
      cancellationToken,
    );
    try {
      final existing = _findFreeSlotRun(image, count);
      if (existing != null) {
        await _preserveDirectoryEnd(image, existing);
        return VeraCryptFatDirectorySlotReservation(slots: existing);
      }
      if (_isFixedRoot(directoryCluster)) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.directoryFull,
        );
      }
      return await _extendDirectoryForSlots(image, count, cancellationToken);
    } finally {
      wipeSensitiveListBestEffort(image.bytes);
    }
  }

  Future<void> _preserveDirectoryEnd(
    _MutableDirectoryImage image,
    List<int> slots,
  ) async {
    final first = image.slotOffsets.indexOf(slots.first);
    final next = first + slots.length;
    final consumesEnd = List.generate(
      slots.length,
      (index) => image.bytes[(first + index) * 32],
    ).contains(0);
    if (!consumesEnd || next == image.slotOffsets.length) return;
    // Establish the new boundary before publishing over the old marker.
    // Bytes beyond the old marker are unspecified and may contain old entries.
    await veracryptWriteDataAreaBytes(
      offsetInDataArea: image.slotOffsets[next],
      bytes: Uint8List(1),
    );
  }

  Future<VeraCryptFatDirectorySlotReservation> _extendDirectoryForSlots(
    _MutableDirectoryImage image,
    int count,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    final trailing = _trailingFreeSlots(image);
    final neededSlots = count - trailing.length;
    final slotsPerCluster = bytesPerCluster ~/ 32;
    final clustersNeeded =
        (neededSlots + slotsPerCluster - 1) ~/ slotsPerCluster;
    final appended = await _appendDirectoryClusters(
      image.chain,
      clustersNeeded,
      cancellationToken,
    );
    final combined = <int>[...trailing, ...appended.slots];
    if (count > combined.length) {
      await veracryptRollbackDirectoryReservation(appended);
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryFull,
      );
    }
    return VeraCryptFatDirectorySlotReservation(
      slots: combined.sublist(0, count),
      appendedClusters: appended.appendedClusters,
      previousLastCluster: appended.previousLastCluster,
    );
  }

  List<int>? _findFreeSlotRun(_MutableDirectoryImage image, int count) {
    var runStart = -1;
    var runLength = 0;
    var reachedEnd = false;
    for (var index = 0; index < image.slotOffsets.length; index += 1) {
      final first = image.bytes[index * 32];
      reachedEnd = reachedEnd || first == 0;
      final free = reachedEnd || first == 0xe5;
      if (!free) {
        runStart = -1;
        runLength = 0;
        continue;
      }
      runStart = runStart < 0 ? index : runStart;
      runLength += 1;
      if (runLength == count) {
        return image.slotOffsets.sublist(runStart, runStart + count);
      }
    }
    return null;
  }

  List<int> _trailingFreeSlots(_MutableDirectoryImage image) {
    var start = image.slotOffsets.length;
    var reachedEnd = false;
    for (var index = 0; index < image.slotOffsets.length; index += 1) {
      final first = image.bytes[index * 32];
      reachedEnd = reachedEnd || first == 0;
      if (reachedEnd || first == 0xe5) {
        start = start == image.slotOffsets.length ? index : start;
      } else {
        start = image.slotOffsets.length;
      }
    }
    return image.slotOffsets.sublist(start);
  }

  bool _isFixedRoot(int directoryCluster) {
    return fatType != ToolboxVeraCryptFatType.fat32 &&
        directoryCluster == rootCluster;
  }

  Future<_MutableDirectoryImage> _readMutableDirectoryImage(
    int directoryCluster,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    if (_isFixedRoot(directoryCluster)) {
      return _readFixedRootImage();
    }
    final chain = await veracryptFollowChain(
      directoryCluster,
      budget: VeraCryptFatReadBudget(veracryptMaxFatSectorReadsPerOperation),
      cancellationToken: cancellationToken,
    );
    if (chain.length * bytesPerCluster > veracryptMaxFat32DirectoryBytes) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
      );
    }
    final bytes = Uint8List(chain.length * bytesPerCluster);
    await veracryptCopyExtentsInto(
      extents: veracryptBuildReadExtents(
        chain: chain,
        byteLength: bytes.length,
      ),
      output: bytes,
      cancellationToken: cancellationToken,
    );
    return _MutableDirectoryImage(
      bytes: bytes,
      slotOffsets: _clusterSlotOffsets(chain),
      chain: chain,
    );
  }

  Future<_MutableDirectoryImage> _readFixedRootImage() async {
    final length = rootEntryCount * 32;
    final bytes = await session.readDataAreaBytes(
      offsetInDataArea: rootDirectoryOffset,
      length: length,
    );
    return _MutableDirectoryImage(
      bytes: bytes,
      slotOffsets: <int>[
        for (var offset = 0; offset < length; offset += 32)
          rootDirectoryOffset + offset,
      ],
      chain: const <int>[],
    );
  }

  List<int> _clusterSlotOffsets(List<int> chain) => <int>[
    for (final cluster in chain)
      for (var offset = 0; offset < bytesPerCluster; offset += 32)
        clusterToDataAreaOffset(cluster) + offset,
  ];

  Future<VeraCryptFatDirectorySlotReservation> _appendDirectoryClusters(
    List<int> directoryChain,
    int count,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  ) async {
    _validateDirectoryExtension(directoryChain, count);
    final clusters = await veracryptFindFreeClusters(
      count,
      cancellationToken: cancellationToken,
    );
    try {
      await _initializeExtensionClusters(clusters);
      await veracryptLinkClusterChain(
        clusters,
        cancellationToken: cancellationToken,
      );
      cancellationToken?.throwIfCancelled();
      await veracryptWriteFatEntryMirrored(directoryChain.last, clusters.first);
    } on Object {
      await veracryptReleaseChainBestEffort(clusters);
      rethrow;
    }
    return VeraCryptFatDirectorySlotReservation(
      slots: _clusterSlotOffsets(clusters),
      appendedClusters: clusters,
      previousLastCluster: directoryChain.last,
    );
  }

  void _validateDirectoryExtension(List<int> directoryChain, int count) {
    if (directoryChain.isEmpty ||
        count <= 0 ||
        (directoryChain.length + count) * bytesPerCluster >
            veracryptMaxFat32DirectoryBytes) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.directoryFull,
      );
    }
  }

  Future<void> _initializeExtensionClusters(List<int> clusters) async {
    for (final cluster in clusters) {
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: clusterToDataAreaOffset(cluster),
        bytes: Uint8List(bytesPerCluster),
      );
    }
  }

  Future<void> veracryptRollbackDirectoryReservation(
    VeraCryptFatDirectorySlotReservation reservation,
  ) async {
    await veracryptDeleteSlotsBestEffort(reservation.slots);
    final previousLast = reservation.previousLastCluster;
    if (reservation.appendedClusters.isEmpty || previousLast == null) {
      return;
    }
    try {
      await veracryptWriteFatEntryMirrored(previousLast, fatType.entryMask);
      await veracryptReleaseChainBestEffort(reservation.appendedClusters);
    } on Object {
      // Best effort: preserving the parent chain takes priority over reclaiming
      // an empty directory-extension cluster after an interrupted mutation.
    }
  }

  Future<ToolboxVeraCryptFat32Entry> veracryptPublishEntry({
    required List<int> slots,
    required VeraCryptFatNamePlan namePlan,
    required int firstCluster,
    required int size,
    required int attributes,
    required int directoryCluster,
    Uint8List? shortEntryTemplate,
  }) async {
    final lfnSlots = veracryptFatEncodeLfnSlots(namePlan);
    for (var index = 0; index < lfnSlots.length; index += 1) {
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: slots[index],
        bytes: lfnSlots[index],
      );
    }
    final shortEntry = _buildShortEntry(
      namePlan: namePlan,
      firstCluster: firstCluster,
      size: size,
      attributes: attributes,
      template: shortEntryTemplate,
    );
    try {
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: slots.last,
        bytes: shortEntry,
      );
    } finally {
      wipeSensitiveListBestEffort(shortEntry);
    }
    return _publishedEntry(
      slots: slots,
      namePlan: namePlan,
      firstCluster: firstCluster,
      size: size,
      attributes: attributes,
      directoryCluster: directoryCluster,
    );
  }

  Uint8List _buildShortEntry({
    required VeraCryptFatNamePlan namePlan,
    required int firstCluster,
    required int size,
    required int attributes,
    required Uint8List? template,
  }) {
    final entry = template == null
        ? Uint8List(32)
        : Uint8List.fromList(template);
    entry.setRange(0, 11, namePlan.shortNameBytes);
    entry[11] = attributes;
    entry[12] = 0;
    veracryptWriteLe16(entry, 26, firstCluster & 0xffff);
    veracryptWriteLe16(
      entry,
      20,
      fatType == ToolboxVeraCryptFatType.fat32 ? firstCluster >> 16 : 0,
    );
    veracryptWriteLe32(entry, 28, size);
    return entry;
  }

  ToolboxVeraCryptFat32Entry _publishedEntry({
    required List<int> slots,
    required VeraCryptFatNamePlan namePlan,
    required int firstCluster,
    required int size,
    required int attributes,
    required int directoryCluster,
  }) {
    final isDirectory = (attributes & 0x10) != 0;
    return ToolboxVeraCryptFat32Entry(
      name: namePlan.shortDisplayName,
      longName: namePlan.hasLongName ? namePlan.displayName : '',
      isDirectory: isDirectory,
      size: isDirectory ? 0 : size,
      firstCluster: firstCluster,
      attributes: attributes,
      location: ToolboxVeraCryptFat32EntryLocation(
        directoryCluster: directoryCluster,
        shortEntryOffset: slots.last,
        slotOffsets: List<int>.unmodifiable(slots),
      ),
    );
  }

  Future<void> veracryptInitializeDirectoryCluster(
    int cluster,
    int parentCluster,
  ) async {
    final bytes = Uint8List(bytesPerCluster);
    _writeDotEntry(bytes, 0, '.', cluster);
    _writeDotEntry(
      bytes,
      32,
      '..',
      parentCluster == rootCluster ? 0 : parentCluster,
    );
    try {
      await veracryptWriteDataAreaBytes(
        offsetInDataArea: clusterToDataAreaOffset(cluster),
        bytes: bytes,
      );
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  void _writeDotEntry(Uint8List bytes, int offset, String name, int cluster) {
    bytes.fillRange(offset, offset + 11, 0x20);
    bytes[offset] = 0x2e;
    if (name == '..') bytes[offset + 1] = 0x2e;
    bytes[offset + 11] = 0x10;
    veracryptWriteLe16(bytes, offset + 26, cluster & 0xffff);
    if (fatType == ToolboxVeraCryptFatType.fat32) {
      veracryptWriteLe16(bytes, offset + 20, cluster >> 16);
    }
  }

  Future<void> veracryptMarkEntryDeleted(
    ToolboxVeraCryptFat32Entry entry,
  ) async {
    final success = await veracryptDeleteSlotsBestEffort(
      entry.location!.slotOffsets,
    );
    if (!success) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
      );
    }
  }

  Future<bool> veracryptDeleteSlotsBestEffort(List<int> offsets) async {
    try {
      for (final offset in offsets) {
        await veracryptWriteDataAreaBytes(
          offsetInDataArea: offset,
          bytes: Uint8List.fromList(const <int>[0xe5]),
        );
      }
      return true;
    } on Object {
      return false;
    }
  }
}
