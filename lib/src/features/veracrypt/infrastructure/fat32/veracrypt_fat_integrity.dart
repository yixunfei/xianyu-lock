import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';
import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_directory.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume_base.dart';

/// Bounded, fresh ownership scan before every mutation. Nothing is repaired
/// implicitly: malformed volumes remain readable through the existing reader.
mixin VeraCryptFatIntegrity on VeraCryptFat32Access, VeraCryptFat32Directory {
  final Map<int, int> veracryptVerifiedParents = <int, int>{};

  @override
  Future<void> veracryptValidateForMutation() => _scan();

  Future<void> veracryptValidateForRecovery() =>
      _scan(requireNoLostChains: true);

  Future<void> _scan({bool requireNoLostChains = false}) async {
    veracryptInvalidateFatCache();
    await _verifyMirrors();
    veracryptVerifiedParents.clear();
    final owned = <int>{};
    final pending = <(int, int, int)>[(rootCluster, rootCluster, 0)];
    final budget = VeraCryptFatReadBudget(
      veracryptMaxFatSectorReadsPerOperation,
    );
    var entriesSeen = 0;
    while (pending.isNotEmpty) {
      final (directory, parent, depth) = pending.removeLast();
      if (depth > 64 || veracryptVerifiedParents.containsKey(directory)) {
        _invalid('directory graph is cyclic or exceeds the depth budget');
      }
      veracryptVerifiedParents[directory] = parent;
      if (directory != rootCluster ||
          fatType == ToolboxVeraCryptFatType.fat32) {
        await _claimChain(directory, 0, owned, budget);
      }
      if (directory != rootCluster) {
        await _verifyDotEntries(directory, parent);
      }
      final listing = await listDirectory(dirCluster: directory);
      entriesSeen += listing.entries.length;
      if (entriesSeen > 65536) {
        _invalid('global directory entry budget exceeded');
      }
      final names = <String, int>{};
      for (final entry in listing.entries) {
        final identity = entry.location!.shortEntryOffset;
        for (final name in [entry.name, entry.displayName]) {
          final previous = names[name.toUpperCase()];
          if (previous != null && previous != identity) {
            _invalid('directory contains a display or short name collision');
          }
          names[name.toUpperCase()] = identity;
        }
        if (entry.isDirectory) {
          pending.add((entry.firstCluster, directory, depth + 1));
        } else if (entry.firstCluster != 0) {
          await _claimChain(entry.firstCluster, entry.size, owned, budget);
        } else if (entry.size != 0) {
          _invalid('nonempty file has no cluster chain');
        }
      }
    }
    if (requireNoLostChains) {
      for (var cluster = 2; cluster < clusterCount + 2; cluster++) {
        final value = await veracryptFatEntry(cluster, budget: budget);
        if (value != 0 &&
            value != fatType.badClusterValue &&
            !owned.contains(cluster)) {
          _invalid('unreferenced allocated chain requires explicit recovery');
        }
      }
    }
  }

  Future<void> _verifyMirrors() async {
    if (numFats <= 1) return;
    // Sequential mirror verification has a separate byte budget from random
    // chain traversal. Reusing the latter made otherwise ordinary large FATs
    // unwritable even when their directory graph was small.
    if (sectorsPerFat * bytesPerSector > 64 * 1024 * 1024) {
      _invalid('FAT mirror verification exceeds the read budget');
    }
    final fatBytes = sectorsPerFat * bytesPerSector;
    for (var offset = 0; offset < fatBytes; offset += 65536) {
      final length = (fatBytes - offset).clamp(0, 65536);
      final first = await session.readDataAreaBytes(
        offsetInDataArea: fat0Offset + offset,
        length: length,
      );
      try {
        if (first.length != length) _invalid('short FAT mirror read');
        for (var copy = 1; copy < numFats; copy++) {
          final mirror = await session.readDataAreaBytes(
            offsetInDataArea: fat0Offset + copy * fatBytes + offset,
            length: length,
          );
          try {
            if (mirror.length != first.length) {
              _invalid('short FAT mirror read');
            }
            for (var index = 0; index < length; index++) {
              if (first[index] != mirror[index]) {
                _invalid('FAT mirrors disagree');
              }
            }
          } finally {
            wipeSensitiveListBestEffort(mirror);
          }
        }
      } finally {
        wipeSensitiveListBestEffort(first);
      }
    }
  }

  Future<void> _claimChain(
    int first,
    int size,
    Set<int> owned,
    VeraCryptFatReadBudget budget,
  ) async {
    final chain = await veracryptFollowChain(first, budget: budget);
    if (chain.length * bytesPerCluster < size) {
      _invalid('file size exceeds its chain');
    }
    for (final cluster in chain) {
      if (!owned.add(cluster)) _invalid('overlapping file or directory chains');
      if (owned.length > 1048576) _invalid('ownership scan budget exceeded');
    }
  }

  Future<void> _verifyDotEntries(int directory, int parent) async {
    final bytes = await session.readDataAreaBytes(
      offsetInDataArea: clusterToDataAreaOffset(directory),
      length: 64,
    );
    try {
      if (bytes.length != 64) _invalid('short directory dot entries');
      _verifyDot(bytes, 0, directory, false);
      _verifyDot(bytes, 32, parent, true);
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  void _verifyDot(Uint8List bytes, int offset, int cluster, bool parent) {
    final nameLength = parent ? 2 : 1;
    final data = ByteData.sublistView(bytes);
    var actual = data.getUint16(offset + 26, Endian.little);
    if (fatType == ToolboxVeraCryptFatType.fat32) {
      actual |= data.getUint16(offset + 20, Endian.little) << 16;
    }
    // FAT defines '..' pointing at the root as zero, including FAT32. Accept
    // the root cluster too, as previously generated project volumes used it.
    final matchesRoot = parent && cluster == rootCluster && actual == 0;
    if (bytes[offset] != 0x2e ||
        (parent && bytes[offset + 1] != 0x2e) ||
        bytes.sublist(offset + nameLength, offset + 11).any((b) => b != 0x20) ||
        bytes[offset + 11] != 0x10 ||
        data.getUint32(offset + 28, Endian.little) != 0 ||
        (actual != cluster && !matchesRoot)) {
      _invalid('directory dot entries disagree with the rooted parent graph');
    }
  }

  Never _invalid(String message) => throw ToolboxVeraCryptFat32Exception(
    ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    message,
  );
}
